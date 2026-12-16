// Module declarations — each action type maps to logic in plan.rs and executor.rs
// This file serves as the module index and shared helpers

/// Generate a systemd unit file from parameters
pub fn generate_unit(
    description: &str,
    exec_start: &str,
    working_dir: &str,
    env_file: Option<&str>,
    env_vars: &[(String, String)],
    after: &[String],
    user: &str,
    read_write_paths: &[String],
) -> String {
    let after_str = if after.is_empty() {
        "network.target".to_string()
    } else {
        format!("network.target {}", after.join(" "))
    };

    let env_file_line = env_file
        .map(|f| format!("EnvironmentFile={f}"))
        .unwrap_or_default();

    let env_lines: String = env_vars
        .iter()
        .map(|(k, v)| format!("Environment=\"{k}={v}\""))
        .collect::<Vec<_>>()
        .join("\n");

    let rwp = if read_write_paths.is_empty() {
        String::new()
    } else {
        format!("ReadWritePaths={}", read_write_paths.join(" "))
    };

    format!(
        r#"[Unit]
Description={description}
After={after_str}

[Service]
Type=simple
User={user}
Group={user}
ExecStart={exec_start}
WorkingDirectory={working_dir}
{env_file_line}
{env_lines}
Restart=on-failure
RestartSec=3s
WatchdogSec=60s

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier={description}

# Security hardening
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
{rwp}

[Install]
WantedBy=multi-user.target
"#
    )
    .lines()
    .filter(|_| true) // keep all lines including empty (preserves structure)
    .collect::<Vec<_>>()
    .join("\n")
}
