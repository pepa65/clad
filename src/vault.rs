//! Ansible Vault decryption (format 1.1, AES256).
//!
//! Decrypts files encrypted with `ansible-vault encrypt`.
//! Format: `$ANSIBLE_VAULT;1.1;AES256` header followed by hex-encoded payload.

use aes::Aes256;
use anyhow::{Context, Result};
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type Aes256Ctr = ctr::Ctr128BE<Aes256>;
type HmacSha256 = Hmac<Sha256>;

const VAULT_HEADER: &str = "$ANSIBLE_VAULT;1.1;AES256";
const KEY_LENGTH: usize = 32;
const IV_LENGTH: usize = 16;
const HMAC_LENGTH: usize = 32;

/// Check if file content is ansible-vault encrypted.
pub fn is_vault_encrypted(content: &str) -> bool {
    content.trim_start().starts_with(VAULT_HEADER)
}

/// Decrypt an ansible-vault encrypted string.
///
/// The vault format (1.1;AES256):
/// 1. Header line: `$ANSIBLE_VAULT;1.1;AES256`
/// 2. Hex-encoded payload (may span multiple lines, each 80 chars)
///
/// The hex payload decodes to 3 newline-separated hex strings:
/// - salt (32 bytes)
/// - hmac (32 bytes)
/// - ciphertext (variable length)
///
/// Key derivation: PBKDF2-HMAC-SHA256 with 10000 iterations on the password+salt,
/// producing 80 bytes split into: key (32) + hmac_key (32) + iv (16).
pub fn decrypt(content: &str, password: &str) -> Result<String> {
    let lines: Vec<&str> = content.lines().collect();
    if lines.is_empty() || !lines[0].trim().starts_with(VAULT_HEADER) {
        anyhow::bail!("Not an ansible-vault encrypted file");
    }

    // Join all hex lines after the header
    let hex_payload: String = lines[1..]
        .iter()
        .map(|l| l.trim())
        .collect::<Vec<_>>()
        .join("");

    // Decode the outer hex layer
    let payload = hex::decode(&hex_payload).context("Failed to decode vault hex payload")?;

    // The payload is 3 newline-separated hex strings
    let payload_str = String::from_utf8(payload).context("Vault payload is not valid UTF-8")?;
    let parts: Vec<&str> = payload_str.split('\n').collect();
    if parts.len() < 3 {
        anyhow::bail!("Invalid vault payload: expected 3 parts (salt, hmac, ciphertext)");
    }

    let salt = hex::decode(parts[0].trim()).context("Failed to decode vault salt")?;
    let expected_hmac = hex::decode(parts[1].trim()).context("Failed to decode vault HMAC")?;
    let ciphertext = hex::decode(parts[2].trim()).context("Failed to decode vault ciphertext")?;

    // Derive keys using PBKDF2-HMAC-SHA256
    let mut derived = [0u8; KEY_LENGTH + HMAC_LENGTH + IV_LENGTH]; // 80 bytes
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, 10000, &mut derived);

    let cipher_key = &derived[..KEY_LENGTH];
    let hmac_key = &derived[KEY_LENGTH..KEY_LENGTH + HMAC_LENGTH];
    let iv = &derived[KEY_LENGTH + HMAC_LENGTH..];

    // Verify HMAC
    let mut mac =
        HmacSha256::new_from_slice(hmac_key).map_err(|e| anyhow::anyhow!("HMAC key error: {e}"))?;
    mac.update(&ciphertext);
    mac.verify_slice(&expected_hmac)
        .map_err(|_| anyhow::anyhow!("Vault HMAC verification failed — wrong password?"))?;

    // Decrypt with AES-256-CTR
    let mut plaintext = ciphertext.clone();
    let mut cipher = Aes256Ctr::new(cipher_key.into(), iv.into());
    cipher.apply_keystream(&mut plaintext);

    // Remove PKCS7 padding
    let pad_len = *plaintext.last().unwrap_or(&0) as usize;
    if pad_len > 0 && pad_len <= 16 && plaintext.len() >= pad_len {
        let padding_start = plaintext.len() - pad_len;
        if plaintext[padding_start..]
            .iter()
            .all(|&b| b as usize == pad_len)
        {
            plaintext.truncate(padding_start);
        }
    }

    String::from_utf8(plaintext).context("Decrypted vault content is not valid UTF-8")
}

/// Get the vault password from:
/// 1. `CLAD_VAULT_PASSWORD` environment variable
/// 2. `--vault-password-file` CLI argument (file content)
/// 3. `ANSIBLE_VAULT_PASSWORD_FILE` environment variable
pub fn get_password(vault_password_file: Option<&str>) -> Result<Option<String>> {
    // Check env var first
    if let Ok(pw) = std::env::var("CLAD_VAULT_PASSWORD") {
        if !pw.is_empty() {
            return Ok(Some(pw));
        }
    }

    // Check CLI-provided file
    if let Some(path) = vault_password_file {
        let pw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read vault password file: {path}"))?;
        return Ok(Some(pw.trim().to_string()));
    }

    // Check Ansible's env var
    if let Ok(path) = std::env::var("ANSIBLE_VAULT_PASSWORD_FILE") {
        if !path.is_empty() {
            let pw = std::fs::read_to_string(&path)
                .with_context(|| format!("Failed to read vault password file: {path}"))?;
            return Ok(Some(pw.trim().to_string()));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_vault_encrypted() {
        assert!(is_vault_encrypted("$ANSIBLE_VAULT;1.1;AES256\nhex..."));
        assert!(!is_vault_encrypted("---\nfoo: bar"));
    }

    #[test]
    fn test_decrypt_wrong_password() {
        // A minimal vault payload (will fail HMAC check with wrong password)
        let vault = "$ANSIBLE_VAULT;1.1;AES256\n\
            3030303030303030303030303030303030303030303030303030303030303030\
            0a3030303030303030303030303030303030303030303030303030303030303030\
            30303030303030303030303030303030303030303030303030303030303030300a\
            3030303030303030303030303030303030303030303030303030303030303030";
        let result = decrypt(vault, "wrong");
        assert!(result.is_err());
    }
}
