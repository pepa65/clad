# Changelog

## 0.3.0 (2026-04-11)

### Added
- **Multi-distro package management** — auto-detects apt, dnf, yum, apk, zypper. No longer Debian-only.
- **ECDSA SSH key support** — added `~/.ssh/id_ecdsa` to fallback key paths.
- **Passphrase-protected SSH keys** — set `CLAD_SSH_PASSPHRASE` env var for encrypted keys.
- **`batch_stat()` SSH method** — checks file permissions and ownership in a single round-trip.
- **Circular include protection** — `include_tasks` recursion is now capped at 20 levels with cycle detection.

### Fixed
- **Drift detection: SHA-256 path parsing** — files with spaces in paths no longer cause false positives.
- **Ansible import: explicit warnings** — Docker, database, pip, firewall, and include_role modules now produce clear warnings instead of silent skips.
- **Rollback: distro-aware** — package rollback uses the correct package manager, not hardcoded apt-get.

## 0.2.0 (2026-04-10)

### Fixed
- **SSH: RSA key auth with OpenSSH 9.x** — RSA keys now use `rsa-sha2-256` instead of deprecated `ssh-rsa` (SHA-1). Fixes "auth rejected" errors on modern servers.
- **SSH: Key fallback** — Tries explicit key path, then `~/.ssh/id_ed25519`, then `~/.ssh/id_rsa`. No more silent failures when the configured key doesn't work.

## 0.1.0 (2026-04-06)

Initial release.
- Plan/apply workflow with automatic rollback
- Drift detection via SHA-256 hash comparison
- 20+ supported actions (packages, services, files, templates, binaries, users, crons, sysctl, firewall)
- Shapes for reusable service patterns
- Ansible and Salt import
- Ansible Vault decryption
- Parallel host execution with batched SSH commands
- Saved plans (JSON) for CI/CD
- Lock files to prevent concurrent applies
- Audit log (JSONL)
