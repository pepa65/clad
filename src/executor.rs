use crate::config::{Action, State};
use crate::plan::{Change, ChangeAction};
use crate::ssh::Session;
use anyhow::Result;
use colored::Colorize;
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PkgManager {
    Apt,
    Dnf,
    Yum,
    Apk,
    Zypper,
}

impl PkgManager {
    pub async fn detect(session: &Session) -> Self {
        // Check which package manager is available
        if session
            .check("command -v apt-get >/dev/null 2>&1")
            .await
            .unwrap_or(false)
        {
            PkgManager::Apt
        } else if session
            .check("command -v dnf >/dev/null 2>&1")
            .await
            .unwrap_or(false)
        {
            PkgManager::Dnf
        } else if session
            .check("command -v yum >/dev/null 2>&1")
            .await
            .unwrap_or(false)
        {
            PkgManager::Yum
        } else if session
            .check("command -v apk >/dev/null 2>&1")
            .await
            .unwrap_or(false)
        {
            PkgManager::Apk
        } else if session
            .check("command -v zypper >/dev/null 2>&1")
            .await
            .unwrap_or(false)
        {
            PkgManager::Zypper
        } else {
            PkgManager::Apt // fallback
        }
    }

    pub fn install_cmd(&self, name: &str) -> String {
        match self {
            PkgManager::Apt => {
                format!("sudo DEBIAN_FRONTEND=noninteractive apt-get install -y '{name}'")
            }
            PkgManager::Dnf => format!("sudo dnf install -y '{name}'"),
            PkgManager::Yum => format!("sudo yum install -y '{name}'"),
            PkgManager::Apk => format!("sudo apk add '{name}'"),
            PkgManager::Zypper => format!("sudo zypper install -y '{name}'"),
        }
    }

    pub fn remove_cmd(&self, name: &str) -> String {
        match self {
            PkgManager::Apt => format!("sudo apt-get remove -y '{name}'"),
            PkgManager::Dnf => format!("sudo dnf remove -y '{name}'"),
            PkgManager::Yum => format!("sudo yum remove -y '{name}'"),
            PkgManager::Apk => format!("sudo apk del '{name}'"),
            PkgManager::Zypper => format!("sudo zypper remove -y '{name}'"),
        }
    }

    pub fn update_cmd(&self) -> &'static str {
        match self {
            PkgManager::Apt => "sudo apt-get update",
            PkgManager::Dnf => "sudo dnf makecache",
            PkgManager::Yum => "sudo yum makecache",
            PkgManager::Apk => "sudo apk update",
            PkgManager::Zypper => "sudo zypper refresh",
        }
    }

    pub fn query_cmd(&self, packages: &[&str]) -> String {
        match self {
            PkgManager::Apt => format!(
                "dpkg-query -W -f='${{Status}} ${{Package}}\\n' {} 2>/dev/null || true",
                packages
                    .iter()
                    .map(|p| format!("'{p}'"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            PkgManager::Dnf | PkgManager::Yum => format!(
                "rpm -q {} 2>/dev/null; true",
                packages
                    .iter()
                    .map(|p| format!("'{p}'"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            PkgManager::Apk => format!(
                "apk info -e {} 2>/dev/null; true",
                packages
                    .iter()
                    .map(|p| format!("'{p}'"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
            PkgManager::Zypper => format!(
                "rpm -q {} 2>/dev/null; true",
                packages
                    .iter()
                    .map(|p| format!("'{p}'"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ),
        }
    }

    pub fn parse_installed(
        &self,
        output: &str,
        packages: &[&str],
    ) -> std::collections::HashMap<String, bool> {
        let mut map: std::collections::HashMap<String, bool> =
            packages.iter().map(|p| (p.to_string(), false)).collect();
        match self {
            PkgManager::Apt => {
                for line in output.lines() {
                    if line.contains("install ok installed") {
                        if let Some(pkg) = line.split_whitespace().last() {
                            map.insert(pkg.to_string(), true);
                        }
                    }
                }
            }
            PkgManager::Dnf | PkgManager::Yum | PkgManager::Zypper => {
                for line in output.lines() {
                    // rpm -q outputs "package-version" for installed, "package is not installed" for missing
                    if !line.contains("is not installed") && !line.contains("not installed") {
                        for pkg in packages {
                            if line.starts_with(pkg) {
                                map.insert(pkg.to_string(), true);
                            }
                        }
                    }
                }
            }
            PkgManager::Apk => {
                for line in output.lines() {
                    let name = line.trim();
                    if !name.is_empty() {
                        map.insert(name.to_string(), true);
                    }
                }
            }
        }
        map
    }
}

/// Global interrupt flag — set by Ctrl+C handler.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Install the Ctrl+C handler. Call once at startup.
pub fn install_signal_handler() {
    let _ = ctrlc::set_handler(move || {
        if INTERRUPTED.load(Ordering::Relaxed) {
            // Second Ctrl+C — force exit
            eprintln!("\nForce exit.");
            std::process::exit(1);
        }
        INTERRUPTED.store(true, Ordering::Relaxed);
        eprintln!("\n\nInterrupt received — finishing current task, then rolling back...");
    });
}

fn is_interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

/// A rollback action — the inverse of a completed change.
#[derive(Debug)]
enum RollbackAction {
    RestoreFile { path: String, backup: String },
    RemoveFile(String),
    StopService(String),
    StartService(String),
    RemovePackage(String),
    InstallPackage(String),
    RemoveDirectory(String),
    RestoreBinary { path: String, backup: String },
}

pub async fn apply(state: &State, changes: &[Change], dry_run: bool) -> Result<()> {
    if dry_run {
        println!("{}", "DRY RUN — no changes applied.".yellow().bold());
        return Ok(());
    }

    let hosts: Vec<String> = {
        let mut seen = Vec::new();
        for c in changes {
            if !seen.contains(&c.host) {
                seen.push(c.host.clone());
            }
        }
        seen
    };

    if hosts.len() <= 1 {
        // Single host — run directly
        for host_name in &hosts {
            let host = state.hosts.get(host_name).unwrap();
            let host_changes: Vec<&Change> =
                changes.iter().filter(|c| &c.host == host_name).collect();
            apply_host(host_name, host, state, &host_changes).await?;
        }
    } else {
        // Multiple hosts — run in parallel, buffer output per host
        let mut handles = Vec::new();

        for host_name in &hosts {
            let host = state.hosts.get(host_name).unwrap().clone();
            let hn = host_name.clone();
            let st = state.clone();
            let host_changes: Vec<Change> = changes
                .iter()
                .filter(|c| &c.host == host_name)
                .map(|c| Change {
                    host: c.host.clone(),
                    role: c.role.clone(),
                    task_name: c.task_name.clone(),
                    action: c.action.clone(),
                    notify: c.notify.clone(),
                    task_idx: c.task_idx,
                    loop_item: c.loop_item.clone(),
                })
                .collect();

            handles.push(tokio::spawn(async move {
                let refs: Vec<&Change> = host_changes.iter().collect();
                apply_host_buffered(&hn, &host, &st, &refs).await
            }));
        }

        let mut errors = Vec::new();
        for handle in handles {
            match handle
                .await
                .map_err(|e| anyhow::anyhow!("Task join error: {e}"))?
            {
                Ok(output) => print!("{output}"),
                Err(e) => errors.push(e),
            }
        }

        if !errors.is_empty() {
            let msgs: Vec<String> = errors.iter().map(|e| format!("{e}")).collect();
            return Err(anyhow::anyhow!(
                "Apply failed on {} host(s):\n  {}",
                errors.len(),
                msgs.join("\n  ")
            ));
        }
    }

    // Write audit log
    write_audit_log(changes);

    println!("\n{}", "Apply complete.".green().bold());
    Ok(())
}

/// Write an audit log entry to .clad/audit.jsonl
fn write_audit_log(changes: &[Change]) {
    let log_dir = ".clad";
    let _ = std::fs::create_dir_all(log_dir);
    let log_path = format!("{log_dir}/audit.jsonl");

    let hosts: Vec<String> = {
        let mut seen = Vec::new();
        for c in changes {
            if !seen.contains(&c.host) {
                seen.push(c.host.clone());
            }
        }
        seen
    };

    let entry = serde_json::json!({
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "user": whoami(),
        "hostname": hostname(),
        "hosts": hosts,
        "changes": changes.len(),
        "roles": changes.iter().map(|c| c.role.clone()).collect::<std::collections::HashSet<_>>(),
        "actions": changes.iter().map(|c| format!("{}", c.action)).collect::<Vec<_>>(),
    });

    if let Ok(line) = serde_json::to_string(&entry) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            let _ = writeln!(f, "{line}");
        }
    }
}

/// Apply changes to a single host — connects, applies sequentially, rolls back on failure.
async fn apply_host(
    host_name: &str,
    host: &crate::config::Host,
    state: &State,
    host_changes: &[&Change],
) -> Result<()> {
    let session = Session::connect(&host.address, host.port, &host.user, &host.ssh_key).await?;

    // Acquire lock — prevent concurrent apply to the same host
    let lock_path = format!("/tmp/clad-{}.lock", host_name);
    let lock_info = format!("{}@{} pid={}", whoami(), hostname(), std::process::id());
    let lock_check = session
        .exec(&format!("cat '{}' 2>/dev/null", lock_path))
        .await?;
    if lock_check.exit_code == 0 && !lock_check.stdout.trim().is_empty() {
        let holder = lock_check.stdout.trim();
        session.close().await?;
        return Err(anyhow::anyhow!(
            "Host '{host_name}' is locked by: {holder}\nIf this is stale, remove {lock_path} on the remote host."
        ));
    }
    session
        .exec_ok(&format!("echo '{}' > '{}'", lock_info, lock_path))
        .await?;

    let mut services_to_restart: HashSet<String> = HashSet::new();
    let mut rollback_stack: Vec<RollbackAction> = Vec::new();
    let mut backup_files: Vec<String> = Vec::new();
    let total = host_changes.len();
    let mut failed = false;

    // Detect package manager once per host
    let pkg_mgr = PkgManager::detect(&session).await;
    tracing::debug!(host = host_name, pkg_mgr = ?pkg_mgr, "Detected package manager");

    println!(
        "\n{} {} ({} changes)",
        "Applying to:".bold(),
        host_name.cyan(),
        total
    );

    for (i, change) in host_changes.iter().enumerate() {
        print!("  [{}/{}] {} ... ", i + 1, total, change.task_name.white());

        let rollback = snapshot_for_rollback(&session, change).await;

        let result = apply_change(&session, state, change, pkg_mgr).await;
        match result {
            Ok(true) => {
                println!("{}", "changed".green().bold());
                if let Some(ref svc) = change.notify {
                    services_to_restart.insert(svc.clone());
                }
                if let Some(rb) = rollback {
                    // Track backup files for cleanup
                    match &rb {
                        RollbackAction::RestoreFile { backup, .. }
                        | RollbackAction::RestoreBinary { backup, .. } => {
                            backup_files.push(backup.clone());
                        }
                        _ => {}
                    }
                    rollback_stack.push(rb);
                }
            }
            Ok(false) => {
                println!("{}", "ok".dimmed());
            }
            Err(e) => {
                println!("{}: {}", "FAILED".red().bold(), e);
                failed = true;

                do_rollback(&session, &mut rollback_stack, pkg_mgr).await;
                break;
            }
        }

        // Check for Ctrl+C after each task
        if is_interrupted() {
            println!(
                "\n  {} Interrupted after task {}/{}",
                "!!".yellow().bold(),
                i + 1,
                total
            );
            failed = true;
            do_rollback(&session, &mut rollback_stack, pkg_mgr).await;
            break;
        }
    }

    if !failed {
        for svc in &services_to_restart {
            print!("  {} restarting {} ... ", "=>".yellow(), svc);
            match session
                .exec_ok(&format!("sudo systemctl restart '{svc}'"))
                .await
            {
                Ok(_) => println!("{}", "ok".green().bold()),
                Err(e) => println!("{}: {}", "FAILED".red().bold(), e),
            }
        }

        // Clean up backup files (no rollback needed)
        for backup in &backup_files {
            let _ = session.exec(&format!("sudo rm -f '{backup}'")).await;
        }
    }

    // Release lock
    let _ = session.exec(&format!("rm -f '{lock_path}'")).await;

    session.close().await?;

    if failed {
        return Err(anyhow::anyhow!(
            "Apply failed on host '{host_name}' — changes rolled back"
        ));
    }

    Ok(())
}

/// Same as apply_host but buffers output to a String (for parallel execution).
async fn apply_host_buffered(
    host_name: &str,
    host: &crate::config::Host,
    state: &State,
    host_changes: &[&Change],
) -> Result<String> {
    use std::fmt::Write;
    let mut out = String::new();

    let session = Session::connect(&host.address, host.port, &host.user, &host.ssh_key).await?;

    let lock_path = format!("/tmp/clad-{}.lock", host_name);
    let lock_info = format!("{}@{} pid={}", whoami(), hostname(), std::process::id());
    let lock_check = session
        .exec(&format!("cat '{}' 2>/dev/null", lock_path))
        .await?;
    if lock_check.exit_code == 0 && !lock_check.stdout.trim().is_empty() {
        let holder = lock_check.stdout.trim();
        session.close().await?;
        return Err(anyhow::anyhow!(
            "Host '{host_name}' is locked by: {holder}\nIf this is stale, remove {lock_path} on the remote host."
        ));
    }
    session
        .exec_ok(&format!("echo '{}' > '{}'", lock_info, lock_path))
        .await?;

    let mut services_to_restart: HashSet<String> = HashSet::new();
    let mut rollback_stack: Vec<RollbackAction> = Vec::new();
    let mut backup_files: Vec<String> = Vec::new();
    let total = host_changes.len();
    let mut failed = false;

    let pkg_mgr = PkgManager::detect(&session).await;

    let _ = writeln!(
        out,
        "\n\x1b[1mApplying to:\x1b[0m \x1b[36m{host_name}\x1b[0m ({total} changes)"
    );

    for (i, change) in host_changes.iter().enumerate() {
        let _ = write!(out, "  [{}/{}] {} ... ", i + 1, total, change.task_name);

        let rollback = snapshot_for_rollback(&session, change).await;
        let result = apply_change(&session, state, change, pkg_mgr).await;
        match result {
            Ok(true) => {
                let _ = writeln!(out, "\x1b[1;32mchanged\x1b[0m");
                if let Some(ref svc) = change.notify {
                    services_to_restart.insert(svc.clone());
                }
                if let Some(rb) = rollback {
                    match &rb {
                        RollbackAction::RestoreFile { backup, .. }
                        | RollbackAction::RestoreBinary { backup, .. } => {
                            backup_files.push(backup.clone());
                        }
                        _ => {}
                    }
                    rollback_stack.push(rb);
                }
            }
            Ok(false) => {
                let _ = writeln!(out, "\x1b[2mok\x1b[0m");
            }
            Err(e) => {
                let _ = writeln!(out, "\x1b[1;31mFAILED\x1b[0m: {e}");
                failed = true;
                // Rollback with output
                if !rollback_stack.is_empty() {
                    let _ = writeln!(
                        out,
                        "\n  \x1b[1;31m!!\x1b[0m Rolling back {} change(s)...",
                        rollback_stack.len()
                    );
                    while let Some(rb) = rollback_stack.pop() {
                        let rb_desc = format!("{rb:?}");
                        let _ = write!(out, "    <- {} ... ", rb_desc);
                        match execute_rollback(&session, rb, pkg_mgr).await {
                            Ok(_) => {
                                let _ = writeln!(out, "\x1b[32mrestored\x1b[0m");
                            }
                            Err(re) => {
                                let _ = writeln!(out, "\x1b[31mrollback failed\x1b[0m: {re}");
                            }
                        }
                    }
                }
                break;
            }
        }

        if is_interrupted() {
            let _ = writeln!(
                out,
                "\n  \x1b[1;33m!!\x1b[0m Interrupted after task {}/{}",
                i + 1,
                total
            );
            failed = true;
            // Rollback
            if !rollback_stack.is_empty() {
                let _ = writeln!(out, "  Rolling back {} change(s)...", rollback_stack.len());
                while let Some(rb) = rollback_stack.pop() {
                    let _ = execute_rollback(&session, rb, pkg_mgr).await;
                }
            }
            break;
        }
    }

    if !failed {
        for svc in &services_to_restart {
            let _ = write!(out, "  => restarting {svc} ... ");
            match session
                .exec_ok(&format!("sudo systemctl restart '{svc}'"))
                .await
            {
                Ok(_) => {
                    let _ = writeln!(out, "\x1b[1;32mok\x1b[0m");
                }
                Err(e) => {
                    let _ = writeln!(out, "\x1b[1;31mFAILED\x1b[0m: {e}");
                }
            }
        }
        for backup in &backup_files {
            let _ = session.exec(&format!("sudo rm -f '{backup}'")).await;
        }
    }

    let _ = session.exec(&format!("rm -f '{lock_path}'")).await;
    session.close().await?;

    if failed {
        // Print buffered output before returning error so user sees what happened
        print!("{out}");
        return Err(anyhow::anyhow!(
            "Apply failed on host '{host_name}' — changes rolled back"
        ));
    }

    Ok(out)
}

fn whoami() -> String {
    std::env::var("USER").unwrap_or_else(|_| "unknown".into())
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .unwrap_or_else(|_| "unknown".into())
        .trim()
        .to_string()
}

async fn do_rollback(
    session: &Session,
    rollback_stack: &mut Vec<RollbackAction>,
    pkg_mgr: PkgManager,
) {
    if rollback_stack.is_empty() {
        return;
    }
    println!(
        "\n  {} Rolling back {} change(s)...",
        "!!".red().bold(),
        rollback_stack.len()
    );
    while let Some(rb) = rollback_stack.pop() {
        let rb_desc = format!("{rb:?}");
        print!("    {} {} ... ", "<-".yellow(), rb_desc.dimmed());
        match execute_rollback(session, rb, pkg_mgr).await {
            Ok(_) => println!("{}", "restored".green()),
            Err(re) => println!("{}: {}", "rollback failed".red(), re),
        }
    }
}

async fn apply_change(
    session: &Session,
    state: &State,
    change: &Change,
    pkg_mgr: PkgManager,
) -> Result<bool> {
    let task = find_task(state, &change.role, &change.task_name);

    match &change.action {
        ChangeAction::PackageInstall(name) => {
            session.exec_ok(&pkg_mgr.install_cmd(name)).await?;
            Ok(true)
        }
        ChangeAction::PackageRemove(name) => {
            session.exec_ok(&pkg_mgr.remove_cmd(name)).await?;
            Ok(true)
        }

        ChangeAction::CreateUser(name) => {
            let mut cmd = "sudo useradd".to_string();
            if let Some(t) = task {
                if let Action::User {
                    system,
                    shell,
                    home,
                    groups,
                    ..
                } = &t.action
                {
                    if *system {
                        cmd.push_str(" --system");
                    }
                    match shell {
                        Some(sh) => cmd.push_str(&format!(" --shell '{sh}'")),
                        None => cmd.push_str(" --shell /usr/sbin/nologin"),
                    }
                    if let Some(h) = home {
                        cmd.push_str(&format!(" --home-dir '{h}' --create-home"));
                    }
                    if !groups.is_empty() {
                        cmd.push_str(&format!(" --groups {}", groups.join(",")));
                    }
                }
            }
            cmd.push_str(&format!(" '{name}'"));
            session.exec_ok(&cmd).await?;
            Ok(true)
        }
        ChangeAction::RemoveUser(name) => {
            session.exec_ok(&format!("sudo userdel '{name}'")).await?;
            Ok(true)
        }
        ChangeAction::CreateGroup(name) => {
            let sys = task
                .map(|t| matches!(&t.action, Action::Group { system: true, .. }))
                .unwrap_or(false);
            let flag = if sys { " --system" } else { "" };
            session
                .exec_ok(&format!("sudo groupadd{flag} '{name}'"))
                .await?;
            Ok(true)
        }

        ChangeAction::CreateDirectory(path) => {
            session.exec_ok(&format!("sudo mkdir -p '{path}'")).await?;
            if let Some(t) = task {
                if let Action::Directory { owner, mode, .. } = &t.action {
                    session
                        .exec_ok(&format!("sudo chmod {mode} '{path}'"))
                        .await?;
                    if let Some(own) = owner {
                        session
                            .exec_ok(&format!("sudo chown {own} '{path}'"))
                            .await?;
                    }
                }
            }
            Ok(true)
        }
        ChangeAction::RemoveDirectory(path) => {
            session.exec_ok(&format!("sudo rm -rf '{path}'")).await?;
            Ok(true)
        }

        ChangeAction::WriteFile { dest, .. } => {
            if let Some(t) = task {
                match &t.action {
                    Action::Template {
                        src,
                        vars,
                        mode,
                        owner,
                        ..
                    } => {
                        let rendered = crate::plan::render_template_with_global_vars(
                            src,
                            vars,
                            &state.vars,
                            change.loop_item.as_deref(),
                        )?;
                        let tmp = tmp_path();
                        session.upload(rendered.as_bytes(), &tmp).await?;
                        session
                            .exec_ok(&format!(
                                "sudo mv '{tmp}' '{dest}' && sudo chmod {mode} '{dest}'"
                            ))
                            .await?;
                        if let Some(own) = owner {
                            session
                                .exec_ok(&format!("sudo chown {own} '{dest}'"))
                                .await?;
                        }
                    }
                    Action::Copy {
                        src, mode, owner, ..
                    } => {
                        let tmp = tmp_path();
                        session.upload_file(src, &tmp).await?;
                        session
                            .exec_ok(&format!(
                                "sudo mv '{tmp}' '{dest}' && sudo chmod {mode} '{dest}'"
                            ))
                            .await?;
                        if let Some(own) = owner {
                            session
                                .exec_ok(&format!("sudo chown {own} '{dest}'"))
                                .await?;
                        }
                    }
                    Action::CopyContent {
                        content,
                        mode,
                        owner,
                        ..
                    } => {
                        let tmp = tmp_path();
                        session.upload(content.as_bytes(), &tmp).await?;
                        session
                            .exec_ok(&format!(
                                "sudo mv '{tmp}' '{dest}' && sudo chmod {mode} '{dest}'"
                            ))
                            .await?;
                        if let Some(own) = owner {
                            session
                                .exec_ok(&format!("sudo chown {own} '{dest}'"))
                                .await?;
                        }
                    }
                    Action::SystemdUnit {
                        template,
                        content,
                        vars,
                        ..
                    } => {
                        let uc = if let Some(tpl) = template {
                            crate::plan::render_template_with_global_vars(
                                tpl,
                                vars,
                                &state.vars,
                                change.loop_item.as_deref(),
                            )?
                        } else {
                            content.clone().unwrap_or_default()
                        };
                        let tmp = tmp_path();
                        session.upload(uc.as_bytes(), &tmp).await?;
                        session
                            .exec_ok(&format!("sudo mv '{tmp}' '{dest}'"))
                            .await?;
                    }
                    _ => {}
                }
            }
            Ok(true)
        }
        ChangeAction::RemoveFile(path) => {
            session.exec_ok(&format!("sudo rm -f '{path}'")).await?;
            Ok(true)
        }

        ChangeAction::DeployBinary { src, dest } => {
            let tmp = tmp_path();
            session.upload_file(src, &tmp).await?;
            session
                .exec_ok(&format!(
                    "sudo test -f '{dest}' && sudo cp '{dest}' '{dest}.prev' || true"
                ))
                .await?;
            session
                .exec_ok(&format!(
                    "sudo mv '{tmp}' '{dest}' && sudo chmod 0755 '{dest}'"
                ))
                .await?;
            if let Some(t) = task {
                if let Action::Binary { owner, .. } = &t.action {
                    if let Some(own) = owner {
                        session
                            .exec_ok(&format!("sudo chown {own} '{dest}'"))
                            .await?;
                    }
                }
            }
            Ok(true)
        }

        ChangeAction::StartService(name) => {
            session
                .exec_ok(&format!("sudo systemctl start '{name}'"))
                .await?;
            Ok(true)
        }
        ChangeAction::StopService(name) => {
            session
                .exec_ok(&format!("sudo systemctl stop '{name}'"))
                .await?;
            Ok(true)
        }
        ChangeAction::EnableService(name) => {
            session
                .exec_ok(&format!("sudo systemctl enable '{name}'"))
                .await?;
            Ok(true)
        }
        ChangeAction::DisableService(name) => {
            session
                .exec_ok(&format!("sudo systemctl disable '{name}'"))
                .await?;
            Ok(true)
        }
        ChangeAction::RestartService(name) => {
            session
                .exec_ok(&format!("sudo systemctl restart '{name}'"))
                .await?;
            Ok(true)
        }
        ChangeAction::ReloadService(name) => {
            session
                .exec_ok(&format!("sudo systemctl reload '{name}'"))
                .await?;
            Ok(true)
        }
        ChangeAction::SystemdReload => {
            session.exec_ok("sudo systemctl daemon-reload").await?;
            Ok(true)
        }

        ChangeAction::RunCommand(cmd) => {
            session.exec_ok(&format!("sudo {cmd}")).await?;
            Ok(true)
        }

        ChangeAction::WriteEnvFile(dest) => {
            if let Some(t) = task {
                if let Action::EnvFile {
                    vars,
                    replace,
                    owner,
                    from,
                    ..
                } = &t.action
                {
                    let content = if let Some(from_path) = from {
                        let mut text = std::fs::read_to_string(from_path)?;
                        for (find, repl) in replace {
                            text = text.replace(find.as_str(), repl.as_str());
                        }
                        for (k, v) in vars {
                            text.push_str(&format!("\n{k}={v}"));
                        }
                        text
                    } else {
                        let mut lines: Vec<String> =
                            vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
                        lines.sort();
                        lines.join("\n") + "\n"
                    };
                    let tmp = tmp_path();
                    session.upload(content.as_bytes(), &tmp).await?;
                    session
                        .exec_ok(&format!(
                            "sudo mv '{tmp}' '{dest}' && sudo chmod 0600 '{dest}'"
                        ))
                        .await?;
                    if let Some(own) = owner {
                        session
                            .exec_ok(&format!("sudo chown {own} '{dest}'"))
                            .await?;
                    }
                }
            }
            Ok(true)
        }

        ChangeAction::LineInFile(path) => {
            if let Some(t) = task {
                if let Action::LineInFile { line, regexp, .. } = &t.action {
                    let escaped = line.replace('\'', "'\\''");
                    if let Some(re) = regexp {
                        let esc_re = re.replace('/', "\\/");
                        session
                            .exec_ok(&format!("sudo sed -i '/{esc_re}/c\\{escaped}' '{path}'"))
                            .await?;
                    } else {
                        session
                            .exec_ok(&format!(
                                "echo '{escaped}' | sudo tee -a '{path}' > /dev/null"
                            ))
                            .await?;
                    }
                }
            }
            Ok(true)
        }
        ChangeAction::RemoveLineInFile(path) => {
            if let Some(t) = task {
                if let Action::LineInFile { line, regexp, .. } = &t.action {
                    let pattern = regexp.as_deref().unwrap_or(line.as_str());
                    let escaped = pattern.replace('/', "\\/");
                    session
                        .exec_ok(&format!("sudo sed -i '/{escaped}/d' '{path}'"))
                        .await?;
                }
            }
            Ok(true)
        }

        ChangeAction::AddAptRepo(filename) => {
            if let Some(t) = task {
                if let Action::AptRepo { repo, key_url, .. } = &t.action {
                    if let Some(key) = key_url {
                        session.exec_ok(&format!(
                            "curl -fsSL '{key}' | sudo gpg --dearmor -o /etc/apt/trusted.gpg.d/{filename}.gpg"
                        )).await?;
                    }
                    let path = format!("/etc/apt/sources.list.d/{filename}.list");
                    session
                        .exec_ok(&format!("echo '{repo}' | sudo tee '{path}' > /dev/null"))
                        .await?;
                    session.exec_ok("sudo apt-get update").await?;
                }
            }
            Ok(true)
        }
        ChangeAction::RemoveAptRepo(filename) => {
            session
                .exec_ok(&format!(
                    "sudo rm -f '/etc/apt/sources.list.d/{filename}.list'"
                ))
                .await?;
            session
                .exec_ok(&format!(
                    "sudo rm -f '/etc/apt/trusted.gpg.d/{filename}.gpg'"
                ))
                .await?;
            session.exec_ok("sudo apt-get update").await?;
            Ok(true)
        }

        ChangeAction::SetSysctl { key, value } => {
            session
                .exec_ok(&format!("sudo sysctl -w '{key}={value}'"))
                .await?;
            session
                .exec_ok(&format!(
                    "grep -q '^{key}' /etc/sysctl.d/99-clad.conf 2>/dev/null && \
                 sudo sed -i 's|^{key}.*|{key}={value}|' /etc/sysctl.d/99-clad.conf || \
                 echo '{key}={value}' | sudo tee -a /etc/sysctl.d/99-clad.conf > /dev/null"
                ))
                .await?;
            Ok(true)
        }

        ChangeAction::AddCron(name) => {
            if let Some(t) = task {
                if let Action::Cron {
                    job,
                    minute,
                    hour,
                    day,
                    month,
                    weekday,
                    user,
                    ..
                } = &t.action
                {
                    let cron_user = user.as_deref().unwrap_or("root");
                    let line =
                        format!("{minute} {hour} {day} {month} {weekday} {job} # clad:{name}");
                    session.exec_ok(&format!(
                        "(sudo crontab -u {cron_user} -l 2>/dev/null; echo '{line}') | sudo crontab -u {cron_user} -"
                    )).await?;
                }
            }
            Ok(true)
        }
        ChangeAction::RemoveCron(name) => {
            session
                .exec_ok(&format!(
                    "sudo crontab -l 2>/dev/null | grep -v '# clad:{name}' | sudo crontab -"
                ))
                .await?;
            Ok(true)
        }

        ChangeAction::WaitForPort { host, port } => {
            let (timeout, interval) = if let Some(t) = task {
                if let Action::WaitFor {
                    timeout, interval, ..
                } = &t.action
                {
                    (*timeout, *interval)
                } else {
                    (30, 2)
                }
            } else {
                (30, 2)
            };
            let iters = timeout / interval.max(1);
            let cmd = format!(
                "for i in $(seq 1 {iters}); do ss -tln | grep -q ':{port} ' && exit 0; sleep {interval}; done; exit 1"
            );
            session.exec_ok(&cmd).await.map_err(|_| {
                anyhow::anyhow!("Timeout waiting for {host}:{port} after {timeout}s")
            })?;
            Ok(true)
        }
        ChangeAction::WaitForCommand(cmd) => {
            let (timeout, interval) = if let Some(t) = task {
                if let Action::WaitFor {
                    timeout, interval, ..
                } = &t.action
                {
                    (*timeout, *interval)
                } else {
                    (30, 2)
                }
            } else {
                (30, 2)
            };
            let iters = timeout / interval.max(1);
            let wait = format!(
                "for i in $(seq 1 {iters}); do {cmd} && exit 0; sleep {interval}; done; exit 1"
            );
            session
                .exec_ok(&wait)
                .await
                .map_err(|_| anyhow::anyhow!("Timeout waiting for command after {timeout}s"))?;
            Ok(true)
        }

        ChangeAction::GitClone { repo, dest } => {
            let version = if let Some(t) = task {
                if let Action::Git { version, .. } = &t.action {
                    version.as_str()
                } else {
                    "main"
                }
            } else {
                "main"
            };
            session
                .exec_ok(&format!(
                    "sudo git clone --branch '{version}' --depth 1 '{repo}' '{dest}'"
                ))
                .await?;
            if let Some(t) = task {
                if let Action::Git { owner, .. } = &t.action {
                    if let Some(own) = owner {
                        session
                            .exec_ok(&format!("sudo chown -R {own} '{dest}'"))
                            .await?;
                    }
                }
            }
            Ok(true)
        }

        ChangeAction::AddFirewallRule(rule) => {
            if let Some(t) = task {
                if let Action::Firewall { chain, table, .. } = &t.action {
                    session
                        .exec_ok(&format!("sudo nft add rule {table} {chain} {rule}"))
                        .await?;
                }
            }
            Ok(true)
        }
        ChangeAction::RemoveFirewallRule(rule) => {
            if let Some(t) = task {
                if let Action::Firewall { chain, table, .. } = &t.action {
                    // Find the rule handle and delete it
                    let find_cmd = format!(
                        "sudo nft -a list chain {table} {chain} 2>/dev/null | grep '{rule}' | grep -oP 'handle \\d+' | head -1"
                    );
                    let result = session.exec(&find_cmd).await?;
                    let handle = result
                        .stdout
                        .trim()
                        .strip_prefix("handle ")
                        .unwrap_or("")
                        .trim();
                    if !handle.is_empty() {
                        session
                            .exec_ok(&format!(
                                "sudo nft delete rule {table} {chain} handle {handle}"
                            ))
                            .await?;
                    }
                }
            }
            Ok(true)
        }

        ChangeAction::ExtractArchive { src, dest } => {
            let fmt = if let Some(t) = task {
                if let Action::Archive { format, .. } = &t.action {
                    format.as_str()
                } else {
                    "tar.gz"
                }
            } else {
                "tar.gz"
            };
            session.exec_ok(&format!("sudo mkdir -p '{dest}'")).await?;
            match fmt {
                "tar.gz" | "tgz" => {
                    session
                        .exec_ok(&format!("sudo tar xzf '{src}' -C '{dest}'"))
                        .await?;
                }
                "tar.bz2" => {
                    session
                        .exec_ok(&format!("sudo tar xjf '{src}' -C '{dest}'"))
                        .await?;
                }
                "zip" => {
                    session
                        .exec_ok(&format!("sudo unzip -o '{src}' -d '{dest}'"))
                        .await?;
                }
                _ => return Err(anyhow::anyhow!("Unsupported archive format: {fmt}")),
            }
            if let Some(t) = task {
                if let Action::Archive { owner, .. } = &t.action {
                    if let Some(own) = owner {
                        session
                            .exec_ok(&format!("sudo chown -R {own} '{dest}'"))
                            .await?;
                    }
                }
            }
            Ok(true)
        }
    }
}

fn find_task<'a>(
    state: &'a State,
    role_name: &str,
    task_name: &str,
) -> Option<&'a crate::config::Task> {
    state
        .roles
        .get(role_name)
        .and_then(|r| r.tasks.iter().find(|t| t.name == task_name))
}

fn tmp_path() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("/tmp/clad-{t:x}")
}

pub async fn status(state: &State, host_filter: Option<&str>) -> Result<()> {
    for (host_name, host) in &state.hosts {
        if let Some(filter) = host_filter {
            if host_name != filter {
                continue;
            }
        }

        let session = Session::connect(&host.address, host.port, &host.user, &host.ssh_key).await?;

        println!("{} {} ({})", "Host:".cyan().bold(), host_name, host.address);

        let uptime = session.exec("uptime -p").await?;
        let mem = session
            .exec("free -h | awk '/^Mem:/{print $3\"/\"$2}'")
            .await?;
        let disk = session
            .exec("df -h / | awk 'NR==2{print $3\"/\"$2\" (\"$5\")\"}'")
            .await?;
        println!(
            "  {} | Mem: {} | Disk: {}",
            uptime.stdout.trim(),
            mem.stdout.trim(),
            disk.stdout.trim()
        );

        for role_name in &host.roles {
            if let Some(role) = state.roles.get(role_name) {
                for task in &role.tasks {
                    let svc_name = match &task.action {
                        Action::SystemdUnit { service, .. } => Some(service.as_str()),
                        Action::Service { name, .. } => Some(name.as_str()),
                        _ => None,
                    };
                    if let Some(svc) = svc_name {
                        let result = session
                            .exec(&format!("systemctl is-active '{svc}' 2>/dev/null"))
                            .await?;
                        let status = result.stdout.trim();
                        let colored = match status {
                            "active" => status.green().to_string(),
                            "inactive" => status.yellow().to_string(),
                            _ => status.red().to_string(),
                        };
                        println!("  {svc:.<45} {colored}");
                    }
                }
            }
        }

        session.close().await?;
    }
    Ok(())
}

/// Snapshot the current state before a change, producing a rollback action.
async fn snapshot_for_rollback(session: &Session, change: &Change) -> Option<RollbackAction> {
    match &change.action {
        ChangeAction::WriteFile { dest, .. } => {
            // Backup existing file
            let backup = format!("{dest}.clad-backup");
            let exists = session
                .check(&format!("test -f '{dest}'"))
                .await
                .unwrap_or(false);
            if exists {
                let _ = session
                    .exec_ok(&format!("sudo cp '{dest}' '{backup}'"))
                    .await;
                Some(RollbackAction::RestoreFile {
                    path: dest.clone(),
                    backup,
                })
            } else {
                Some(RollbackAction::RemoveFile(dest.clone()))
            }
        }
        ChangeAction::WriteEnvFile(dest) => {
            let backup = format!("{dest}.clad-backup");
            let exists = session
                .check(&format!("test -f '{dest}'"))
                .await
                .unwrap_or(false);
            if exists {
                let _ = session
                    .exec_ok(&format!("sudo cp '{dest}' '{backup}'"))
                    .await;
                Some(RollbackAction::RestoreFile {
                    path: dest.clone(),
                    backup,
                })
            } else {
                Some(RollbackAction::RemoveFile(dest.clone()))
            }
        }
        ChangeAction::DeployBinary { dest, .. } => {
            // Binary already keeps .prev via the apply logic
            let backup = format!("{dest}.prev");
            let exists = session
                .check(&format!("test -f '{dest}'"))
                .await
                .unwrap_or(false);
            if exists {
                Some(RollbackAction::RestoreBinary {
                    path: dest.clone(),
                    backup,
                })
            } else {
                Some(RollbackAction::RemoveFile(dest.clone()))
            }
        }
        ChangeAction::PackageInstall(pkg) => Some(RollbackAction::RemovePackage(pkg.clone())),
        ChangeAction::PackageRemove(pkg) => Some(RollbackAction::InstallPackage(pkg.clone())),
        ChangeAction::StartService(svc) => Some(RollbackAction::StopService(svc.clone())),
        ChangeAction::StopService(svc) => Some(RollbackAction::StartService(svc.clone())),
        ChangeAction::CreateDirectory(path) => Some(RollbackAction::RemoveDirectory(path.clone())),
        _ => None, // No rollback for enable/disable, sysctl, cron, etc.
    }
}

/// Execute a rollback action to restore previous state.
async fn execute_rollback(
    session: &Session,
    action: RollbackAction,
    pkg_mgr: PkgManager,
) -> Result<()> {
    match action {
        RollbackAction::RestoreFile { path, backup } => {
            session
                .exec_ok(&format!("sudo mv '{backup}' '{path}'"))
                .await?;
        }
        RollbackAction::RemoveFile(path) => {
            session.exec_ok(&format!("sudo rm -f '{path}'")).await?;
        }
        RollbackAction::StopService(svc) => {
            session
                .exec_ok(&format!("sudo systemctl stop '{svc}'"))
                .await?;
        }
        RollbackAction::StartService(svc) => {
            session
                .exec_ok(&format!("sudo systemctl start '{svc}'"))
                .await?;
        }
        RollbackAction::RemovePackage(pkg) => {
            session.exec_ok(&pkg_mgr.remove_cmd(&pkg)).await?;
        }
        RollbackAction::InstallPackage(pkg) => {
            session.exec_ok(&pkg_mgr.install_cmd(&pkg)).await?;
        }
        RollbackAction::RemoveDirectory(path) => {
            session
                .exec_ok(&format!("sudo rmdir '{path}' 2>/dev/null || true"))
                .await?;
        }
        RollbackAction::RestoreBinary { path, backup } => {
            let has_backup = session
                .check(&format!("test -f '{backup}'"))
                .await
                .unwrap_or(false);
            if has_backup {
                session
                    .exec_ok(&format!("sudo mv '{backup}' '{path}'"))
                    .await?;
            } else {
                session.exec_ok(&format!("sudo rm -f '{path}'")).await?;
            }
        }
    }
    Ok(())
}
