use anyhow::{anyhow, Context, Result};
use russh::keys::load_secret_key;
use russh::{client, ChannelMsg};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::debug;

#[derive(Debug)]
pub struct CommandResult {
    pub exit_code: u32,
    pub stdout: String,
    pub stderr: String,
}

impl CommandResult {
    pub fn success(&self) -> bool {
        self.exit_code == 0
    }
}

pub struct Session {
    session: client::Handle<Handler>,
    pub host: String,
}

struct Handler;

#[async_trait::async_trait]
impl client::Handler for Handler {
    type Error = anyhow::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh_keys::PublicKey,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

impl Session {
    pub async fn connect(address: &str, port: u16, user: &str, key_path: &str) -> Result<Self> {
        let key_path_expanded = shellexpand(key_path);
        let passphrase = std::env::var("CLAD_SSH_PASSPHRASE").ok();
        let pass_ref = passphrase.as_deref();

        // Collect all available keys: explicit path + fallbacks
        let mut keys_to_try: Vec<(String, Arc<russh_keys::PrivateKey>)> = Vec::new();

        // 1. Try explicit key file
        match load_secret_key(&key_path_expanded, pass_ref) {
            Ok(key) => {
                debug!(path = %key_path_expanded, "Loaded key file");
                keys_to_try.push((key_path_expanded.clone(), Arc::new(key)));
            }
            Err(e) => {
                let msg = format!("{e}");
                if msg.contains("encrypted")
                    || msg.contains("passphrase")
                    || msg.contains("decrypt")
                {
                    tracing::warn!(path = %key_path_expanded, "Key is passphrase-protected. Set CLAD_SSH_PASSPHRASE env var or use an unencrypted key");
                } else {
                    debug!(path = %key_path_expanded, error = %e, "Failed to load key file");
                }
            }
        }

        // 2. Try common key paths as fallback
        for fallback in &["~/.ssh/id_ed25519", "~/.ssh/id_ecdsa", "~/.ssh/id_rsa"] {
            let path = shellexpand(fallback);
            if path == key_path_expanded {
                continue;
            }
            if !std::path::Path::new(&path).exists() {
                continue;
            }
            match load_secret_key(&path, pass_ref) {
                Ok(key) => {
                    debug!(path = %path, "Loaded fallback key");
                    keys_to_try.push((path, Arc::new(key)));
                }
                Err(e) => {
                    let msg = format!("{e}");
                    if msg.contains("encrypted")
                        || msg.contains("passphrase")
                        || msg.contains("decrypt")
                    {
                        debug!(path = %path, "Skipping passphrase-protected fallback key");
                    } else {
                        debug!(path = %path, error = %e, "Failed to load fallback key");
                    }
                }
            }
        }

        if keys_to_try.is_empty() {
            return Err(anyhow!("No SSH keys available. Tried {key_path_expanded} and ~/.ssh/id_{{ed25519,ecdsa,rsa}}. If keys are passphrase-protected, set CLAD_SSH_PASSPHRASE env var."));
        }

        debug!(count = keys_to_try.len(), "Keys to try for {address}");

        let delays = [2, 4, 8];
        let mut last_err = None;

        for attempt in 0..=3 {
            if attempt > 0 {
                let delay = delays[attempt - 1];
                tracing::warn!(
                    "SSH connect to {address}:{port} failed, retrying in {delay}s (attempt {}/3)...",
                    attempt
                );
                tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            }

            let config = Arc::new(client::Config {
                inactivity_timeout: Some(std::time::Duration::from_secs(300)),
                ..Default::default()
            });

            let mut session = match client::connect(config, (address, port), Handler).await {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(format!("Connection failed: {e}"));
                    continue;
                }
            };

            // Try each key until one works
            let mut authed = false;
            for (label, key) in &keys_to_try {
                // For RSA keys, modern OpenSSH (9.x) rejects ssh-rsa (SHA-1).
                // Must use rsa-sha2-256 or rsa-sha2-512.
                let is_rsa = key.algorithm().is_rsa();
                debug!(key = %label, is_rsa = is_rsa, "Trying key");
                let hash_alg = if is_rsa {
                    Some(russh_keys::HashAlg::Sha256)
                } else {
                    None
                };
                debug!(hash_alg = ?hash_alg, "Hash algorithm selected");

                let key_with_hash =
                    match russh_keys::key::PrivateKeyWithHashAlg::new(key.clone(), hash_alg) {
                        Ok(k) => k,
                        Err(e) => {
                            debug!(key = %label, error = %e, "Key hash wrap failed");
                            continue;
                        }
                    };

                match session.authenticate_publickey(user, key_with_hash).await {
                    Ok(true) => {
                        debug!(key = %label, "Auth success");
                        authed = true;
                        break;
                    }
                    Ok(false) => {
                        debug!(key = %label, "Auth rejected");
                        // Server may allow more attempts, try next key
                    }
                    Err(e) => {
                        debug!(key = %label, error = %e, "Auth error");
                        last_err = Some(format!("Auth failed with {label}: {e}"));
                        break; // connection broken, retry outer loop
                    }
                }
            }

            if authed {
                return Ok(Session {
                    session,
                    host: address.to_string(),
                });
            }

            // If all keys rejected on first attempt with no errors, don't retry
            if attempt == 0 && last_err.is_none() {
                return Err(anyhow!(
                    "SSH auth rejected by {address} (tried {} keys)",
                    keys_to_try.len()
                ));
            }
        }

        Err(anyhow!(
            "SSH connect to {address}:{port} failed after retries: {}",
            last_err.unwrap_or_else(|| "all keys rejected".into())
        ))
    }

    #[allow(dead_code)]
    fn _old_connect() {
        // Removed — kept as marker for git history
    }

    pub async fn connect_no_retry(
        address: &str,
        port: u16,
        user: &str,
        key_path: &str,
    ) -> Result<Self> {
        let key_path = shellexpand(key_path);
        let passphrase = std::env::var("CLAD_SSH_PASSPHRASE").ok();
        let key = load_secret_key(&key_path, passphrase.as_deref())
            .with_context(|| format!("Failed to load SSH key: {key_path}. If passphrase-protected, set CLAD_SSH_PASSPHRASE env var."))?;

        let config = Arc::new(client::Config {
            inactivity_timeout: Some(std::time::Duration::from_secs(300)),
            ..Default::default()
        });

        let mut session = client::connect(config, (address, port), Handler)
            .await
            .with_context(|| format!("Failed to connect to {address}:{port}"))?;

        let hash_alg = if key.algorithm().is_rsa() {
            Some(russh_keys::HashAlg::Sha256)
        } else {
            None
        };
        let key_with_hash = russh_keys::key::PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg)?;

        let auth_result = session
            .authenticate_publickey(user, key_with_hash)
            .await
            .context("SSH authentication failed")?;

        if !auth_result {
            return Err(anyhow!("SSH auth rejected by {address}"));
        }

        Ok(Session {
            session,
            host: address.to_string(),
        })
    }

    pub async fn exec(&self, cmd: &str) -> Result<CommandResult> {
        let mut channel = self.session.channel_open_session().await?;
        channel.exec(true, cmd).await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = 0u32;

        while let Some(msg) = channel.wait().await {
            match msg {
                ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                ChannelMsg::ExtendedData { data, ext } if ext == 1 => {
                    stderr.extend_from_slice(&data)
                }
                ChannelMsg::ExitStatus { exit_status } => exit_code = exit_status,
                _ => {}
            }
        }

        Ok(CommandResult {
            exit_code,
            stdout: String::from_utf8_lossy(&stdout).to_string(),
            stderr: String::from_utf8_lossy(&stderr).to_string(),
        })
    }

    pub async fn exec_ok(&self, cmd: &str) -> Result<String> {
        let result = self.exec(cmd).await?;
        if result.success() {
            Ok(result.stdout)
        } else {
            Err(anyhow!(
                "Command failed (exit {}): {}\nstderr: {}",
                result.exit_code,
                cmd,
                result.stderr.trim()
            ))
        }
    }

    pub async fn check(&self, cmd: &str) -> Result<bool> {
        let result = self.exec(cmd).await?;
        Ok(result.success())
    }

    pub async fn upload(&self, data: &[u8], dest: &str) -> Result<()> {
        let mut channel = self.session.channel_open_session().await?;
        channel.exec(true, format!("cat > '{dest}'")).await?;
        channel.data(&data[..]).await?;
        channel.eof().await?;

        let mut exit_code = 0u32;
        while let Some(msg) = channel.wait().await {
            if let ChannelMsg::ExitStatus { exit_status } = msg {
                exit_code = exit_status;
            }
        }

        if exit_code != 0 {
            return Err(anyhow!("Failed to upload to {dest} (exit {exit_code})"));
        }

        // Verify upload integrity
        let local_hash = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(data))
        };
        let remote_hash = self.remote_sha256(dest).await?;
        if local_hash != remote_hash {
            return Err(anyhow!(
                "Upload verification failed for {dest}: local={} remote={}",
                &local_hash[..12],
                &remote_hash[..12.min(remote_hash.len())]
            ));
        }

        Ok(())
    }

    pub async fn upload_file(&self, local: &str, dest: &str) -> Result<()> {
        let data =
            std::fs::read(local).with_context(|| format!("Failed to read local file: {local}"))?;
        self.upload(&data, dest).await
    }

    pub async fn remote_sha256(&self, path: &str) -> Result<String> {
        let result = self
            .exec(&format!("sha256sum '{path}' 2>/dev/null | cut -d' ' -f1"))
            .await?;
        Ok(result.stdout.trim().to_string())
    }

    /// Batch SHA-256 hash check — returns a map of path → hash for all files.
    /// Missing files get an empty string. Single SSH round-trip.
    pub async fn batch_sha256(&self, paths: &[&str]) -> Result<HashMap<String, String>> {
        if paths.is_empty() {
            return Ok(HashMap::new());
        }

        // sha256sum outputs: "hash  filename" (64-char hex hash, two spaces, filename)
        // For missing files: "path MISSING"
        let checks: Vec<String> = paths
            .iter()
            .map(|p| format!("sha256sum '{p}' 2>/dev/null || echo 'MISSING  {p}'"))
            .collect();
        let cmd = checks.join(" ; ");

        let result = self.exec(&cmd).await?;
        let mut map = HashMap::new();

        for line in result.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.len() < 3 {
                continue;
            }

            // sha256sum format: 64-char hex hash + two spaces + path
            // MISSING format: "MISSING  path"
            if let Some(rest) = trimmed.strip_prefix("MISSING  ") {
                map.insert(rest.to_string(), String::new());
            } else if trimmed.len() > 66 && trimmed.as_bytes()[64] == b' ' {
                let hash = &trimmed[..64];
                let path = trimmed[64..].trim();
                // Verify it's actually a hex hash
                if hash.chars().all(|c| c.is_ascii_hexdigit()) {
                    map.insert(path.to_string(), hash.to_string());
                }
            }
        }

        Ok(map)
    }

    /// Batch file stat — returns mode and owner for each path.
    /// Single SSH round-trip. Missing files return empty strings.
    pub async fn batch_stat(&self, paths: &[&str]) -> Result<HashMap<String, (String, String)>> {
        if paths.is_empty() {
            return Ok(HashMap::new());
        }

        let cmds: Vec<String> = paths
            .iter()
            .map(|p| format!("stat -c '%a %U:%G' '{p}' 2>/dev/null || echo 'MISSING MISSING'"))
            .collect();
        // Prefix each output with the path for identification
        let cmd_with_paths: Vec<String> = paths
            .iter()
            .zip(cmds.iter())
            .map(|(p, c)| format!("echo 'STATPATH {p}'; {c}"))
            .collect();
        let cmd = cmd_with_paths.join(" ; ");

        let result = self.exec(&cmd).await?;
        let mut map = HashMap::new();
        let mut current_path = String::new();

        for line in result.stdout.lines() {
            let trimmed = line.trim();
            if let Some(path) = trimmed.strip_prefix("STATPATH ") {
                current_path = path.to_string();
            } else if !current_path.is_empty() {
                let parts: Vec<&str> = trimmed.splitn(2, ' ').collect();
                if parts.len() == 2 && parts[0] != "MISSING" {
                    map.insert(
                        current_path.clone(),
                        (parts[0].to_string(), parts[1].to_string()),
                    );
                }
                current_path.clear();
            }
        }

        Ok(map)
    }

    /// Batch existence check — returns a map of path → exists.
    /// Single SSH round-trip.
    pub async fn batch_exists(&self, checks: &[(&str, &str)]) -> Result<HashMap<String, bool>> {
        if checks.is_empty() {
            return Ok(HashMap::new());
        }

        // Build a single command: for each path, test and echo result
        let cmds: Vec<String> = checks
            .iter()
            .map(|(path, kind)| {
                let test = match *kind {
                    "dir" => format!("test -d '{path}'"),
                    "file" => format!("test -f '{path}'"),
                    "link" => format!("test -L '{path}'"),
                    _ => format!("test -e '{path}'"),
                };
                format!("{test} && echo 'Y {path}' || echo 'N {path}'")
            })
            .collect();
        let cmd = cmds.join(" ; ");

        let result = self.exec(&cmd).await?;
        let mut map = HashMap::new();

        for line in result.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.len() > 2 {
                let exists = trimmed.starts_with('Y');
                let path = trimmed[2..].trim();
                map.insert(path.to_string(), exists);
            }
        }

        Ok(map)
    }

    /// Batch package check — returns a map of package → installed.
    /// Single SSH round-trip.
    pub async fn batch_packages(&self, packages: &[&str]) -> Result<HashMap<String, bool>> {
        if packages.is_empty() {
            return Ok(HashMap::new());
        }

        // Detect package manager on remote host
        let is_rpm = self
            .check("command -v rpm >/dev/null 2>&1")
            .await
            .unwrap_or(false);
        let is_apk = self
            .check("command -v apk >/dev/null 2>&1")
            .await
            .unwrap_or(false);
        let pkg_list = packages
            .iter()
            .map(|p| format!("'{p}'"))
            .collect::<Vec<_>>()
            .join(" ");

        let (cmd, parse_mode) = if is_apk {
            (format!("apk info -e {pkg_list} 2>/dev/null; true"), "apk")
        } else if is_rpm {
            (format!("rpm -q {pkg_list} 2>/dev/null; true"), "rpm")
        } else {
            (
                format!(
                    "dpkg-query -W -f='${{Status}} ${{Package}}\\n' {pkg_list} 2>/dev/null || true"
                ),
                "dpkg",
            )
        };

        let result = self.exec(&cmd).await?;
        let mut map: HashMap<String, bool> =
            packages.iter().map(|p| (p.to_string(), false)).collect();

        match parse_mode {
            "dpkg" => {
                for line in result.stdout.lines() {
                    if line.contains("install ok installed") {
                        if let Some(pkg) = line.split_whitespace().last() {
                            map.insert(pkg.to_string(), true);
                        }
                    }
                }
            }
            "rpm" => {
                for line in result.stdout.lines() {
                    if !line.contains("is not installed") && !line.contains("not installed") {
                        for pkg in packages {
                            if line.starts_with(pkg) {
                                map.insert(pkg.to_string(), true);
                            }
                        }
                    }
                }
            }
            "apk" => {
                for line in result.stdout.lines() {
                    let name = line.trim();
                    if !name.is_empty() {
                        map.insert(name.to_string(), true);
                    }
                }
            }
            _ => {}
        }

        Ok(map)
    }

    /// Batch service status check — returns a map of service → is_active.
    /// Single SSH round-trip.
    pub async fn batch_services(&self, services: &[&str]) -> Result<HashMap<String, (bool, bool)>> {
        if services.is_empty() {
            return Ok(HashMap::new());
        }

        // Check both active and enabled in one command
        let cmds: Vec<String> = services
            .iter()
            .map(|s| format!(
                "A=$(systemctl is-active '{s}' 2>/dev/null); E=$(systemctl is-enabled '{s}' 2>/dev/null); echo \"{s} $A $E\""
            ))
            .collect();
        let cmd = cmds.join(" ; ");

        let result = self.exec(&cmd).await?;
        let mut map = HashMap::new();

        for line in result.stdout.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                let name = parts[0];
                let active = parts[1] == "active";
                let enabled = parts[2] == "enabled";
                map.insert(name.to_string(), (active, enabled));
            }
        }

        Ok(map)
    }

    pub async fn close(self) -> Result<()> {
        self.session
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await?;
        Ok(())
    }
}

fn shellexpand(path: &str) -> String {
    if path.starts_with("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/hakob".to_string());
        format!("{}{}", home, &path[1..])
    } else {
        path.to_string()
    }
}
