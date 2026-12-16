use crate::config::{Action, State, Task};
use crate::runtime::{Context, RegisteredVar, StatResult};
use crate::ssh::Session;
use anyhow::Result;
use colored::Colorize;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Change {
    pub host: String,
    pub role: String,
    pub task_name: String,
    pub action: ChangeAction,
    pub notify: Option<String>,
    /// Index into the original task list (for applying)
    pub task_idx: usize,
    /// Loop item if this change came from a loop iteration
    pub loop_item: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChangeAction {
    PackageInstall(String),
    PackageRemove(String),
    CreateUser(String),
    RemoveUser(String),
    CreateGroup(String),
    CreateDirectory(String),
    RemoveDirectory(String),
    WriteFile { dest: String, description: String },
    RemoveFile(String),
    DeployBinary { src: String, dest: String },
    StartService(String),
    StopService(String),
    EnableService(String),
    DisableService(String),
    RestartService(String),
    ReloadService(String),
    RunCommand(String),
    WriteEnvFile(String),
    LineInFile(String),
    RemoveLineInFile(String),
    AddAptRepo(String),
    RemoveAptRepo(String),
    SetSysctl { key: String, value: String },
    AddCron(String),
    RemoveCron(String),
    WaitForPort { host: String, port: u16 },
    WaitForCommand(String),
    GitClone { repo: String, dest: String },
    AddFirewallRule(String),
    RemoveFirewallRule(String),
    ExtractArchive { src: String, dest: String },
    SystemdReload,
}

/// A saved plan — serializable to/from JSON for Terraform-style plan/apply.
#[derive(Debug, Serialize, Deserialize)]
pub struct SavedPlan {
    /// Clad version that created this plan
    pub version: String,
    /// Timestamp when the plan was created
    pub created_at: String,
    /// Config file used to generate this plan
    pub config_file: String,
    /// The planned changes
    pub changes: Vec<Change>,
}

impl SavedPlan {
    pub fn new(config_file: &str, changes: Vec<Change>) -> Self {
        Self {
            version: env!("CARGO_PKG_VERSION").to_string(),
            created_at: chrono::Utc::now().to_rfc3339(),
            config_file: config_file.to_string(),
            changes,
        }
    }

    pub fn save(&self, path: &str) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| anyhow::anyhow!("Failed to serialize plan: {e}"))?;
        std::fs::write(path, json)
            .map_err(|e| anyhow::anyhow!("Failed to write plan file: {e}"))?;
        Ok(())
    }

    pub fn load(path: &str) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read plan file: {e}"))?;
        let plan: Self = serde_json::from_str(&content)
            .map_err(|e| anyhow::anyhow!("Failed to parse plan file: {e}"))?;
        Ok(plan)
    }
}

impl std::fmt::Display for ChangeAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PackageInstall(p) => write!(f, "install package: {p}"),
            Self::PackageRemove(p) => write!(f, "remove package: {p}"),
            Self::CreateUser(u) => write!(f, "create user: {u}"),
            Self::RemoveUser(u) => write!(f, "remove user: {u}"),
            Self::CreateGroup(g) => write!(f, "create group: {g}"),
            Self::CreateDirectory(d) => write!(f, "create directory: {d}"),
            Self::RemoveDirectory(d) => write!(f, "remove directory: {d}"),
            Self::WriteFile { dest, description } => write!(f, "write {description} -> {dest}"),
            Self::RemoveFile(p) => write!(f, "remove file: {p}"),
            Self::DeployBinary { src, dest } => write!(f, "deploy: {src} -> {dest}"),
            Self::StartService(s) => write!(f, "start: {s}"),
            Self::StopService(s) => write!(f, "stop: {s}"),
            Self::EnableService(s) => write!(f, "enable: {s}"),
            Self::DisableService(s) => write!(f, "disable: {s}"),
            Self::RestartService(s) => write!(f, "restart: {s}"),
            Self::ReloadService(s) => write!(f, "reload: {s}"),
            Self::RunCommand(c) => write!(f, "run: {c}"),
            Self::WriteEnvFile(d) => write!(f, "env file: {d}"),
            Self::LineInFile(p) => write!(f, "ensure line in: {p}"),
            Self::RemoveLineInFile(p) => write!(f, "remove line from: {p}"),
            Self::AddAptRepo(r) => write!(f, "add apt repo: {r}"),
            Self::RemoveAptRepo(r) => write!(f, "remove apt repo: {r}"),
            Self::SetSysctl { key, value } => write!(f, "sysctl {key}={value}"),
            Self::AddCron(n) => write!(f, "add cron: {n}"),
            Self::RemoveCron(n) => write!(f, "remove cron: {n}"),
            Self::WaitForPort { host, port } => write!(f, "wait for {host}:{port}"),
            Self::WaitForCommand(c) => write!(f, "wait for: {c}"),
            Self::GitClone { repo, dest } => write!(f, "git clone {repo} -> {dest}"),
            Self::AddFirewallRule(r) => write!(f, "add firewall rule: {r}"),
            Self::RemoveFirewallRule(r) => write!(f, "remove firewall rule: {r}"),
            Self::ExtractArchive { src, dest } => write!(f, "extract {src} -> {dest}"),
            Self::SystemdReload => write!(f, "systemctl daemon-reload"),
        }
    }
}

pub async fn plan(
    state: &State,
    host_filter: Option<&str>,
    role_filter: Option<&str>,
    task_filter: Option<&str>,
    tag_filter: Option<&str>,
) -> Result<Vec<Change>> {
    // Collect hosts to plan
    let hosts: Vec<(String, _)> = state
        .hosts
        .iter()
        .filter(|(name, _)| host_filter.map_or(true, |f| name.as_str() == f))
        .map(|(n, h)| (n.clone(), h.clone()))
        .collect();

    if hosts.len() <= 1 {
        // Single host — run directly (no overhead)
        let mut all_changes = Vec::new();
        for (host_name, host) in &hosts {
            let changes = plan_host(
                host_name,
                host,
                &state.roles,
                &state.vars,
                role_filter,
                task_filter,
                tag_filter,
            )
            .await?;
            all_changes.extend(changes);
        }
        return Ok(all_changes);
    }

    // Multiple hosts — run in parallel
    let mut handles = Vec::new();
    for (host_name, host) in hosts {
        let roles = state.roles.clone();
        let vars = state.vars.clone();
        let rf = role_filter.map(String::from);
        let tf = task_filter.map(String::from);
        let tgf = tag_filter.map(String::from);

        handles.push(tokio::spawn(async move {
            plan_host(
                &host_name,
                &host,
                &roles,
                &vars,
                rf.as_deref(),
                tf.as_deref(),
                tgf.as_deref(),
            )
            .await
        }));
    }

    // Collect results
    let mut all_changes = Vec::new();
    for handle in handles {
        let changes = handle
            .await
            .map_err(|e| anyhow::anyhow!("Host plan task failed: {e}"))??;
        all_changes.extend(changes);
    }

    Ok(all_changes)
}

/// Plan a single host — connects via SSH, diffs state, returns changes.
/// Uses batch SSH commands to minimize round-trips.
async fn plan_host(
    host_name: &str,
    host: &crate::config::Host,
    roles: &std::collections::HashMap<String, crate::config::Role>,
    global_vars: &std::collections::HashMap<String, serde_yaml::Value>,
    role_filter: Option<&str>,
    task_filter: Option<&str>,
    tag_filter: Option<&str>,
) -> Result<Vec<Change>> {
    let mut changes = Vec::new();

    let session = Session::connect(&host.address, host.port, &host.user, &host.ssh_key).await?;

    let ordered_roles = resolve_role_order(&host.roles, roles);

    // Phase 1: Pre-scan tasks and batch-check state in minimal SSH round-trips
    let mut hash_paths: Vec<String> = Vec::new(); // remote files to hash
    let mut local_hashes: HashMap<String, String> = HashMap::new(); // local file → hash
    let mut dir_checks: Vec<String> = Vec::new();
    let mut pkg_checks: Vec<String> = Vec::new();
    let mut svc_checks: Vec<String> = Vec::new();

    for role_name in &ordered_roles {
        if role_filter.map_or(false, |f| role_name != f) {
            continue;
        }
        let role = match roles.get(role_name) {
            Some(r) => r,
            None => continue,
        };
        for task in &role.tasks {
            if task_filter.map_or(false, |f| !task.name.contains(f)) {
                continue;
            }
            match &task.action {
                Action::Template {
                    dest, src, vars, ..
                } => {
                    hash_paths.push(dest.clone());
                    if let Ok(rendered) =
                        render_template_with_global_vars(src, vars, global_vars, None)
                    {
                        local_hashes.insert(dest.clone(), sha256_bytes(rendered.as_bytes()));
                    }
                }
                Action::Copy { dest, src, .. } => {
                    if std::path::Path::new(src.as_str()).is_dir() {
                        // Directory source: walk local files and register each for hash comparison
                        if let Ok(files) = walk_local_dir(src) {
                            for (rel_path, abs_path) in &files {
                                let remote_path =
                                    format!("{}/{}", dest.trim_end_matches('/'), rel_path);
                                hash_paths.push(remote_path.clone());
                                if let Ok(h) = local_sha256(abs_path) {
                                    local_hashes.insert(remote_path, h);
                                }
                            }
                        }
                    } else {
                        hash_paths.push(dest.clone());
                        if let Ok(h) = local_sha256(src) {
                            local_hashes.insert(dest.clone(), h);
                        }
                    }
                }
                Action::CopyContent { dest, content, .. } => {
                    hash_paths.push(dest.clone());
                    local_hashes.insert(dest.clone(), sha256_bytes(content.as_bytes()));
                }
                Action::Binary { dest, src, .. } => {
                    hash_paths.push(dest.clone());
                    if let Ok(h) = local_sha256(src) {
                        local_hashes.insert(dest.clone(), h);
                    }
                }
                Action::SystemdUnit {
                    service,
                    template,
                    content,
                    vars,
                    ..
                } => {
                    let unit_path = format!("/etc/systemd/system/{service}.service");
                    if template.is_some() || content.is_some() {
                        hash_paths.push(unit_path.clone());
                    }
                    if let Some(tpl) = template {
                        if let Ok(rendered) =
                            render_template_with_global_vars(tpl, vars, global_vars, None)
                        {
                            local_hashes.insert(unit_path, sha256_bytes(rendered.as_bytes()));
                        }
                    } else if let Some(c) = content {
                        local_hashes.insert(unit_path, sha256_bytes(c.as_bytes()));
                    }
                    svc_checks.push(service.clone());
                }
                Action::Directory { path, .. } => {
                    dir_checks.push(path.clone());
                }
                Action::Package { name, .. } => {
                    pkg_checks.push(name.clone());
                }
                Action::Service { name, .. } => {
                    svc_checks.push(name.clone());
                }
                Action::EnvFile {
                    dest,
                    vars,
                    from,
                    replace,
                    ..
                } => {
                    hash_paths.push(dest.clone());
                    // Pre-compute expected content hash
                    let expected = if let Some(from_path) = from {
                        let mut text = std::fs::read_to_string(from_path).unwrap_or_default();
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
                    local_hashes.insert(dest.clone(), sha256_bytes(expected.as_bytes()));
                }
                _ => {}
            }
        }
    }

    // Deduplicate
    hash_paths.sort();
    hash_paths.dedup();
    dir_checks.sort();
    dir_checks.dedup();
    pkg_checks.sort();
    pkg_checks.dedup();
    svc_checks.sort();
    svc_checks.dedup();

    // Batch check: 4 SSH round-trips total instead of N
    let remote_hashes = if !hash_paths.is_empty() {
        let refs: Vec<&str> = hash_paths.iter().map(|s| s.as_str()).collect();
        session.batch_sha256(&refs).await?
    } else {
        HashMap::new()
    };

    let dir_exists = if !dir_checks.is_empty() {
        let refs: Vec<(&str, &str)> = dir_checks.iter().map(|s| (s.as_str(), "dir")).collect();
        session.batch_exists(&refs).await?
    } else {
        HashMap::new()
    };

    let pkg_status = if !pkg_checks.is_empty() {
        let refs: Vec<&str> = pkg_checks.iter().map(|s| s.as_str()).collect();
        session.batch_packages(&refs).await?
    } else {
        HashMap::new()
    };

    let svc_status = if !svc_checks.is_empty() {
        let refs: Vec<&str> = svc_checks.iter().map(|s| s.as_str()).collect();
        session.batch_services(&refs).await?
    } else {
        HashMap::new()
    };

    // Phase 2: Generate changes using cached state (no more SSH round-trips for common checks)
    let cache = StateCache {
        remote_hashes,
        local_hashes,
        dir_exists,
        pkg_status,
        svc_status,
    };
    let mut ctx = Context::new();

    for role_name in &ordered_roles {
        if let Some(filter) = role_filter {
            if role_name != filter {
                continue;
            }
        }

        let role = match roles.get(role_name) {
            Some(r) => r,
            None => {
                tracing::warn!("Host {host_name} references unknown role: {role_name}");
                continue;
            }
        };

        // Pre-compute files modified by LineInFile in this role
        // so CopyContent can skip hash checks for those files (avoids drift false positives)
        let lineinfile_targets: std::collections::HashSet<String> = role
            .tasks
            .iter()
            .filter_map(|t| {
                if let Action::LineInFile { path, state, .. } = &t.action {
                    if state == "present" {
                        Some(path.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect();

        for (idx, task) in role.tasks.iter().enumerate() {
            if let Some(filter) = task_filter {
                if !task.name.contains(filter) {
                    continue;
                }
            }

            // Filter by tag
            if let Some(tag) = tag_filter {
                if !task.tags.iter().any(|t| t == tag) {
                    continue;
                }
            }

            // Check shell-based when condition
            if let Some(ref when_cmd) = task.when {
                if !session.check(when_cmd).await? {
                    continue;
                }
            }

            // Check expression-based when condition
            if let Some(ref when_expr) = task.when_expr {
                match ctx.eval_when(when_expr) {
                    Some(true) => {}
                    Some(false) => {
                        if let Some(ref reg_name) = task.register {
                            ctx.set(
                                reg_name,
                                RegisteredVar {
                                    skipped: true,
                                    ..Default::default()
                                },
                            );
                        }
                        continue;
                    }
                    None => {
                        tracing::debug!(
                            "Can't evaluate when: '{}' for task '{}' — running anyway",
                            when_expr,
                            task.name
                        );
                    }
                }
            }

            // Handle delegate_to
            if let Some(ref delegate) = task.delegate_to {
                if delegate == "localhost" || delegate == "127.0.0.1" {
                    if let Some(ref reg_name) = task.register {
                        ctx.set(
                            reg_name,
                            RegisteredVar {
                                changed: true,
                                ..Default::default()
                            },
                        );
                    }
                    continue;
                }
                continue;
            }

            // Execute stat/find for side effects
            if let Some(ref reg_name) = task.register {
                match &task.action {
                    Action::Stat { path } => {
                        let var = exec_stat(&session, path).await?;
                        ctx.set(reg_name, var);
                        continue;
                    }
                    Action::Find {
                        paths, patterns, ..
                    } => {
                        let var = exec_find(&session, paths, patterns).await?;
                        ctx.set(reg_name, var);
                        continue;
                    }
                    _ => {}
                }
            }

            // Handle loops
            if !task.loop_items.is_empty() {
                for item in &task.loop_items {
                    let item_str = yaml_to_string(item);
                    let task_changes = check_task(
                        &session,
                        host_name,
                        role_name,
                        task,
                        idx,
                        Some(&item_str),
                        global_vars,
                        &cache,
                        &lineinfile_targets,
                    )
                    .await?;
                    let has_changes = !task_changes.is_empty();
                    changes.extend(task_changes);

                    if let Some(ref reg_name) = task.register {
                        ctx.set(
                            reg_name,
                            RegisteredVar {
                                changed: has_changes,
                                ..Default::default()
                            },
                        );
                    }
                }
            } else {
                let task_changes = check_task(
                    &session,
                    host_name,
                    role_name,
                    task,
                    idx,
                    None,
                    global_vars,
                    &cache,
                    &lineinfile_targets,
                )
                .await?;
                let has_changes = !task_changes.is_empty();
                changes.extend(task_changes);

                if let Some(ref reg_name) = task.register {
                    ctx.set(
                        reg_name,
                        RegisteredVar {
                            changed: has_changes,
                            ..Default::default()
                        },
                    );
                }
            }
        }
    }

    session.close().await?;
    Ok(changes)
}

/// Pre-fetched state caches from batch SSH checks.
struct StateCache {
    remote_hashes: HashMap<String, String>,
    local_hashes: HashMap<String, String>,
    dir_exists: HashMap<String, bool>,
    pkg_status: HashMap<String, bool>,
    svc_status: HashMap<String, (bool, bool)>, // (active, enabled)
}

async fn check_task(
    session: &Session,
    host: &str,
    role: &str,
    task: &Task,
    idx: usize,
    loop_item: Option<&str>,
    global_vars: &std::collections::HashMap<String, serde_yaml::Value>,
    cache: &StateCache,
    lineinfile_targets: &std::collections::HashSet<String>,
) -> Result<Vec<Change>> {
    let mut changes = Vec::new();

    let mk = |action: ChangeAction| Change {
        host: host.to_string(),
        role: role.to_string(),
        task_name: task.name.clone(),
        action,
        notify: task.notify.clone(),
        task_idx: idx,
        loop_item: loop_item.map(String::from),
    };

    match &task.action {
        Action::Package { name, state } => {
            let pkg = substitute(name, loop_item);
            // Use cached package status (batch-checked in phase 1)
            let installed = cache.pkg_status.get(&pkg).copied().unwrap_or(false);
            match state.as_str() {
                "present" if !installed => changes.push(mk(ChangeAction::PackageInstall(pkg))),
                "absent" if installed => changes.push(mk(ChangeAction::PackageRemove(pkg))),
                _ => {}
            }
        }

        Action::User { name, state, .. } => {
            // Users not batch-checked — still individual (rare, usually 1-2 per config)
            let exists = session
                .check(&format!("id -u '{name}' 2>/dev/null"))
                .await?;
            match state.as_str() {
                "present" if !exists => changes.push(mk(ChangeAction::CreateUser(name.clone()))),
                "absent" if exists => changes.push(mk(ChangeAction::RemoveUser(name.clone()))),
                _ => {}
            }
        }

        Action::Group { name, state, .. } => {
            let exists = session
                .check(&format!("getent group '{name}' >/dev/null 2>&1"))
                .await?;
            if state == "present" && !exists {
                changes.push(mk(ChangeAction::CreateGroup(name.clone())));
            }
        }

        Action::Directory { path, state, .. } => {
            let p = substitute(path, loop_item);
            // Use cached dir existence (batch-checked in phase 1)
            let exists = cache.dir_exists.get(&p).copied().unwrap_or(false);
            match state.as_str() {
                "present" if !exists => changes.push(mk(ChangeAction::CreateDirectory(p))),
                "absent" if exists => changes.push(mk(ChangeAction::RemoveDirectory(p))),
                _ => {}
            }
        }

        Action::File { path, state, .. } => {
            let exists = session.check(&format!("test -f '{path}'")).await?;
            if state == "absent" && exists {
                changes.push(mk(ChangeAction::RemoveFile(path.clone())));
            }
        }

        Action::Template {
            dest, src, vars, ..
        } => {
            // Use cached hashes (batch-checked in phase 1)
            let local_hash = cache.local_hashes.get(dest).cloned().unwrap_or_else(|| {
                render_template_with_global_vars(src, vars, global_vars, loop_item)
                    .map(|r| sha256_bytes(r.as_bytes()))
                    .unwrap_or_default()
            });
            let remote_hash = cache.remote_hashes.get(dest).cloned().unwrap_or_default();
            if local_hash != remote_hash {
                changes.push(mk(ChangeAction::WriteFile {
                    dest: dest.clone(),
                    description: format!("template {src}"),
                }));
            }
        }

        Action::Copy { src, dest, .. } => {
            if std::path::Path::new(src.as_str()).is_dir() {
                // Directory source: compare each file's checksum individually
                if let Ok(files) = walk_local_dir(src) {
                    for (rel_path, abs_path) in &files {
                        let remote_path = format!("{}/{}", dest.trim_end_matches('/'), rel_path);
                        let local_hash = cache
                            .local_hashes
                            .get(&remote_path)
                            .cloned()
                            .unwrap_or_else(|| local_sha256(abs_path).unwrap_or_default());
                        let remote_hash = cache
                            .remote_hashes
                            .get(&remote_path)
                            .cloned()
                            .unwrap_or_default();
                        if local_hash != remote_hash {
                            changes.push(mk(ChangeAction::WriteFile {
                                dest: remote_path,
                                description: format!("copy {src}/{rel_path}"),
                            }));
                        }
                    }
                }
            } else {
                let local_hash = cache
                    .local_hashes
                    .get(dest)
                    .cloned()
                    .unwrap_or_else(|| local_sha256(src).unwrap_or_default());
                let remote_hash = cache.remote_hashes.get(dest).cloned().unwrap_or_default();
                if local_hash != remote_hash {
                    changes.push(mk(ChangeAction::WriteFile {
                        dest: dest.clone(),
                        description: format!("copy {src}"),
                    }));
                }
            }
        }

        Action::CopyContent { dest, content, .. } => {
            let remote_hash = cache.remote_hashes.get(dest).cloned().unwrap_or_default();
            if remote_hash.is_empty() {
                // File doesn't exist — always write
                changes.push(mk(ChangeAction::WriteFile {
                    dest: dest.clone(),
                    description: "inline content".to_string(),
                }));
            } else if lineinfile_targets.contains(dest) {
                // This file is also modified by LineInFile — check if remote starts with
                // our content (the difference is appended lines, which is expected)
                let remote_content = session.exec(&format!("cat '{}' 2>/dev/null", dest)).await?;
                let trimmed_remote = remote_content.stdout.trim_end();
                let trimmed_local = content.trim_end();
                if !trimmed_remote.starts_with(trimmed_local) {
                    changes.push(mk(ChangeAction::WriteFile {
                        dest: dest.clone(),
                        description: "inline content".to_string(),
                    }));
                }
            } else {
                let local_hash = cache
                    .local_hashes
                    .get(dest)
                    .cloned()
                    .unwrap_or_else(|| sha256_bytes(content.as_bytes()));
                if local_hash != remote_hash {
                    changes.push(mk(ChangeAction::WriteFile {
                        dest: dest.clone(),
                        description: "inline content".to_string(),
                    }));
                }
            }
        }

        Action::Binary { src, dest, .. } => {
            let s = substitute(src, loop_item);
            let d = substitute(dest, loop_item);
            let local_hash = cache
                .local_hashes
                .get(&d)
                .cloned()
                .unwrap_or_else(|| local_sha256(&s).unwrap_or_default());
            let remote_hash = cache.remote_hashes.get(&d).cloned().unwrap_or_default();
            if local_hash != remote_hash {
                changes.push(mk(ChangeAction::DeployBinary { src: s, dest: d }));
            }
        }

        Action::SystemdUnit {
            service,
            state: svc_state,
            enabled,
            template,
            content,
            vars,
        } => {
            let unit_path = format!("/etc/systemd/system/{service}.service");
            let unit_content = if let Some(tpl) = template {
                Some(render_template_with_global_vars(
                    tpl,
                    vars,
                    global_vars,
                    loop_item,
                )?)
            } else {
                content.clone()
            };
            if let Some(ref uc) = unit_content {
                let local_hash = cache
                    .local_hashes
                    .get(&unit_path)
                    .cloned()
                    .unwrap_or_else(|| sha256_bytes(uc.as_bytes()));
                let remote_hash = cache
                    .remote_hashes
                    .get(&unit_path)
                    .cloned()
                    .unwrap_or_default();
                if local_hash != remote_hash {
                    changes.push(mk(ChangeAction::WriteFile {
                        dest: unit_path,
                        description: format!("unit {service}"),
                    }));
                    changes.push(mk(ChangeAction::SystemdReload));
                }
            }

            // Use cached service status (batch-checked in phase 1)
            let (is_active, is_enabled) = cache
                .svc_status
                .get(service.as_str())
                .copied()
                .unwrap_or((false, false));
            if *enabled && !is_enabled {
                changes.push(mk(ChangeAction::EnableService(service.clone())));
            }
            if svc_state == "started" && !is_active {
                changes.push(mk(ChangeAction::StartService(service.clone())));
            }
        }

        Action::Service {
            name,
            state: svc_state,
            enabled,
        } => {
            // Use cached service status
            let (is_active, is_enabled) = cache
                .svc_status
                .get(name.as_str())
                .copied()
                .unwrap_or((false, false));
            if *enabled && !is_enabled {
                changes.push(mk(ChangeAction::EnableService(name.clone())));
            } else if !*enabled && is_enabled {
                changes.push(mk(ChangeAction::DisableService(name.clone())));
            }
            match svc_state.as_str() {
                "started" => {
                    if !is_active {
                        changes.push(mk(ChangeAction::StartService(name.clone())));
                    }
                }
                "stopped" => {
                    if is_active {
                        changes.push(mk(ChangeAction::StopService(name.clone())));
                    }
                }
                "restarted" => changes.push(mk(ChangeAction::RestartService(name.clone()))),
                "reloaded" => changes.push(mk(ChangeAction::ReloadService(name.clone()))),
                _ => {}
            }
        }

        Action::Command { cmd, unless, .. } => {
            let should_run = if let Some(unless_cmd) = unless {
                !session.check(unless_cmd).await?
            } else {
                true
            };
            if should_run {
                changes.push(mk(ChangeAction::RunCommand(substitute(cmd, loop_item))));
            }
        }

        Action::EnvFile {
            dest,
            vars,
            from,
            replace,
            ..
        } => {
            // Compute expected content and compare hash
            let expected = if let Some(from_path) = from {
                let mut text = std::fs::read_to_string(from_path).unwrap_or_default();
                for (find, repl) in replace {
                    text = text.replace(find.as_str(), repl.as_str());
                }
                for (k, v) in vars {
                    text.push_str(&format!("\n{k}={v}"));
                }
                text
            } else {
                let mut lines: Vec<String> = vars.iter().map(|(k, v)| format!("{k}={v}")).collect();
                lines.sort();
                lines.join("\n") + "\n"
            };
            let local_hash = sha256_bytes(expected.as_bytes());
            let remote_hash = cache.remote_hashes.get(dest).cloned().unwrap_or_default();
            if local_hash != remote_hash {
                changes.push(mk(ChangeAction::WriteEnvFile(dest.clone())));
            }
        }

        Action::LineInFile {
            path, line, state, ..
        } => {
            let escaped = line.replace('\'', "'\\''");
            let exists = session
                .check(&format!("grep -qF '{escaped}' '{path}'"))
                .await?;
            match state.as_str() {
                "present" if !exists => changes.push(mk(ChangeAction::LineInFile(path.clone()))),
                "absent" if exists => {
                    changes.push(mk(ChangeAction::RemoveLineInFile(path.clone())))
                }
                _ => {}
            }
        }

        Action::AptRepo {
            filename, state, ..
        } => {
            let path = format!("/etc/apt/sources.list.d/{filename}.list");
            let exists = session.check(&format!("test -f '{path}'")).await?;
            match state.as_str() {
                "present" if !exists => {
                    changes.push(mk(ChangeAction::AddAptRepo(filename.clone())))
                }
                "absent" if exists => {
                    changes.push(mk(ChangeAction::RemoveAptRepo(filename.clone())))
                }
                _ => {}
            }
        }

        Action::Sysctl { key, value, .. } => {
            let current = session
                .exec(&format!("sysctl -n '{key}' 2>/dev/null"))
                .await?;
            if current.stdout.trim() != value {
                changes.push(mk(ChangeAction::SetSysctl {
                    key: key.clone(),
                    value: value.clone(),
                }));
            }
        }

        Action::Cron { name, state, .. } => {
            let exists = session
                .check(&format!(
                    "sudo crontab -l 2>/dev/null | grep -qF '# clad:{name}'"
                ))
                .await?;
            match state.as_str() {
                "present" if !exists => changes.push(mk(ChangeAction::AddCron(name.clone()))),
                "absent" if exists => changes.push(mk(ChangeAction::RemoveCron(name.clone()))),
                _ => {}
            }
        }

        Action::WaitFor {
            port, host, cmd, ..
        } => {
            if let Some(p) = port {
                let listening = session.check(&format!("ss -tln | grep -q ':{p} '")).await?;
                if !listening {
                    changes.push(mk(ChangeAction::WaitForPort {
                        host: host.clone(),
                        port: *p,
                    }));
                }
            }
            if let Some(c) = cmd {
                if !session.check(c).await? {
                    changes.push(mk(ChangeAction::WaitForCommand(c.clone())));
                }
            }
        }

        Action::Git { repo, dest, .. } => {
            let exists = session.check(&format!("test -d '{dest}/.git'")).await?;
            if !exists {
                changes.push(mk(ChangeAction::GitClone {
                    repo: repo.clone(),
                    dest: dest.clone(),
                }));
            }
        }

        Action::Firewall { rule, state, .. } => {
            let exists = session
                .check(&format!("nft list ruleset 2>/dev/null | grep -qF '{rule}'"))
                .await?;
            match state.as_str() {
                "present" if !exists => {
                    changes.push(mk(ChangeAction::AddFirewallRule(rule.clone())))
                }
                "absent" if exists => {
                    changes.push(mk(ChangeAction::RemoveFirewallRule(rule.clone())))
                }
                _ => {}
            }
        }

        Action::Archive { src, dest, .. } => {
            let exists = session.check(&format!("test -d '{dest}'")).await?;
            if !exists {
                changes.push(mk(ChangeAction::ExtractArchive {
                    src: src.clone(),
                    dest: dest.clone(),
                }));
            }
        }

        Action::IncludeTasks { file } => {
            // Should have been resolved during loading — warn if it slipped through
            tracing::warn!("Unresolved include_tasks: {file} — skipping");
        }

        Action::Stat { .. } | Action::Find { .. } => {
            // Stat and Find are executed for their side effects (register)
            // during planning — they always "run" but produce no changes
            // The actual execution happens in the runtime context
        }
    }

    Ok(changes)
}

pub fn print_plan(changes: &[Change]) {
    if changes.is_empty() {
        println!("{}", "No changes needed.".green());
        return;
    }

    println!(
        "\n{} {} change(s):\n",
        "Plan:".bold(),
        changes.len().to_string().yellow().bold()
    );

    let mut current_host = String::new();
    let mut current_role = String::new();

    for change in changes {
        if change.host != current_host {
            current_host.clone_from(&change.host);
            println!("  {} {}", "Host:".cyan().bold(), current_host.cyan());
        }
        if change.role != current_role {
            current_role.clone_from(&change.role);
            println!("    {} {}", "Role:".blue(), current_role.blue());
        }

        let symbol = match &change.action {
            ChangeAction::PackageRemove(_)
            | ChangeAction::RemoveUser(_)
            | ChangeAction::RemoveDirectory(_)
            | ChangeAction::RemoveFile(_)
            | ChangeAction::RemoveAptRepo(_)
            | ChangeAction::RemoveCron(_)
            | ChangeAction::RemoveFirewallRule(_)
            | ChangeAction::RemoveLineInFile(_)
            | ChangeAction::StopService(_)
            | ChangeAction::DisableService(_) => "-".red().bold(),
            ChangeAction::RestartService(_) | ChangeAction::ReloadService(_) => "~".yellow().bold(),
            _ => "+".green().bold(),
        };

        let item_suffix = change
            .loop_item
            .as_ref()
            .map(|i| format!(" [{}]", i.dimmed()))
            .unwrap_or_default();

        println!(
            "      {symbol} {}{item_suffix} — {}",
            change.task_name.white(),
            change.action
        );
    }
    println!();
}

// --- Helpers ---

/// Recursively walk a local directory, returning (relative_path, absolute_path) for each file.
fn walk_local_dir(dir: &str) -> Result<Vec<(String, String)>> {
    let base = std::path::Path::new(dir);
    let mut files = Vec::new();
    walk_local_dir_inner(base, base, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(files)
}

fn walk_local_dir_inner(
    base: &std::path::Path,
    current: &std::path::Path,
    files: &mut Vec<(String, String)>,
) -> Result<()> {
    let entries = std::fs::read_dir(current)
        .map_err(|e| anyhow::anyhow!("Failed to read directory {}: {e}", current.display()))?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            walk_local_dir_inner(base, &path, files)?;
        } else if path.is_file() {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            let abs = path.to_string_lossy().to_string();
            files.push((rel, abs));
        }
    }
    Ok(())
}

fn local_sha256(path: &str) -> Result<String> {
    use sha2::{Digest, Sha256};
    let data = std::fs::read(path).map_err(|e| anyhow::anyhow!("Failed to read {path}: {e}"))?;
    Ok(hex::encode(Sha256::digest(&data)))
}

fn sha256_bytes(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(data))
}

pub fn render_template_pub(
    path: &str,
    vars: &std::collections::HashMap<String, String>,
    loop_item: Option<&str>,
) -> Result<String> {
    render_template(path, vars, loop_item)
}

/// Render a template with both task-level String vars and global serde_yaml::Value vars.
pub fn render_template_with_global_vars(
    path: &str,
    task_vars: &std::collections::HashMap<String, String>,
    global_vars: &std::collections::HashMap<String, serde_yaml::Value>,
    loop_item: Option<&str>,
) -> Result<String> {
    let template = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Failed to read template {path}: {e}"))?;
    let mut tera = tera::Tera::default();
    tera.add_raw_template("tpl", &template)?;
    let mut context = tera::Context::new();

    // Insert global vars first (lower precedence)
    for (k, v) in global_vars {
        insert_yaml_value(&mut context, k, v);
    }

    // Insert task-level vars (higher precedence, overrides globals)
    for (k, v) in task_vars {
        context.insert(k, v);
    }

    if let Some(item) = loop_item {
        context.insert("item", item);
    }
    tera.render("tpl", &context).map_err(|e| {
        let json = context.into_json();
        let available: Vec<String> = json
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        anyhow::anyhow!(
            "Template rendering failed: {path}\n  Error: {e}\n  Available vars: {}",
            if available.is_empty() {
                "(none)".to_string()
            } else {
                available.join(", ")
            }
        )
    })
}

fn render_template(
    path: &str,
    vars: &std::collections::HashMap<String, String>,
    loop_item: Option<&str>,
) -> Result<String> {
    let template = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("Failed to read template {path}: {e}"))?;
    let mut tera = tera::Tera::default();
    tera.add_raw_template("tpl", &template)?;
    let mut context = tera::Context::new();
    for (k, v) in vars {
        context.insert(k, v);
    }
    if let Some(item) = loop_item {
        context.insert("item", item);
    }
    Ok(tera.render("tpl", &context)?)
}

/// Insert a serde_yaml::Value into a Tera context.
fn insert_yaml_value(context: &mut tera::Context, key: &str, value: &serde_yaml::Value) {
    match value {
        serde_yaml::Value::String(s) => context.insert(key, s),
        serde_yaml::Value::Bool(b) => context.insert(key, b),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                context.insert(key, &i);
            } else if let Some(f) = n.as_f64() {
                context.insert(key, &f);
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            let strings: Vec<String> = seq
                .iter()
                .map(|v| match v {
                    serde_yaml::Value::String(s) => s.clone(),
                    _ => format!("{v:?}"),
                })
                .collect();
            context.insert(key, &strings);
        }
        serde_yaml::Value::Mapping(m) => {
            // Convert to a JSON-like map for Tera
            let map: std::collections::HashMap<String, String> = m
                .iter()
                .filter_map(|(k, v)| {
                    let key = k.as_str()?.to_string();
                    let val = match v {
                        serde_yaml::Value::String(s) => s.clone(),
                        serde_yaml::Value::Bool(b) => b.to_string(),
                        serde_yaml::Value::Number(n) => n.to_string(),
                        _ => format!("{v:?}"),
                    };
                    Some((key, val))
                })
                .collect();
            context.insert(key, &map);
        }
        _ => {}
    }
}

/// Replace {{item}} in a string with the loop item value
fn substitute(s: &str, loop_item: Option<&str>) -> String {
    match loop_item {
        Some(item) => s.replace("{{item}}", item),
        None => s.to_string(),
    }
}

fn yaml_to_string(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        _ => format!("{v:?}"),
    }
}

/// Execute a stat check on a remote path, returning a RegisteredVar with stat results.
async fn exec_stat(session: &Session, path: &str) -> Result<RegisteredVar> {
    // Run a combined stat command that returns exists/type/size/mode
    let cmd = format!(
        "if [ -e '{path}' ]; then \
            echo EXISTS; \
            [ -d '{path}' ] && echo DIR || echo NOTDIR; \
            [ -L '{path}' ] && echo LINK || echo NOTLINK; \
            [ -f '{path}' ] && echo REG || echo NOTREG; \
            stat -c '%s %a' '{path}' 2>/dev/null || echo '0 0000'; \
        else \
            echo MISSING; \
        fi"
    );
    let result = session.exec(&cmd).await?;
    let stdout = result.stdout.trim();

    if stdout.starts_with("MISSING") {
        return Ok(RegisteredVar {
            stat: Some(StatResult {
                exists: false,
                isdir: false,
                islnk: false,
                isreg: false,
                size: 0,
                mode: "0000".into(),
            }),
            ..Default::default()
        });
    }

    let lines: Vec<&str> = stdout.lines().collect();
    let isdir = lines.get(1).map_or(false, |l| *l == "DIR");
    let islnk = lines.get(2).map_or(false, |l| *l == "LINK");
    let isreg = lines.get(3).map_or(false, |l| *l == "REG");
    let (size, mode) = lines.get(4).map_or((0u64, "0000".to_string()), |l| {
        let parts: Vec<&str> = l.split_whitespace().collect();
        let s = parts.first().and_then(|v| v.parse().ok()).unwrap_or(0);
        let m = parts.get(1).unwrap_or(&"0000").to_string();
        (s, m)
    });

    Ok(RegisteredVar {
        stat: Some(StatResult {
            exists: true,
            isdir,
            islnk,
            isreg,
            size,
            mode,
        }),
        ..Default::default()
    })
}

/// Execute a find command on remote, returning matched count.
async fn exec_find(
    session: &Session,
    paths: &[String],
    patterns: &[String],
) -> Result<RegisteredVar> {
    let path_args = if paths.is_empty() {
        ".".to_string()
    } else {
        paths
            .iter()
            .map(|p| format!("'{p}'"))
            .collect::<Vec<_>>()
            .join(" ")
    };

    let name_args = if patterns.is_empty() {
        String::new()
    } else {
        let names: Vec<String> = patterns.iter().map(|p| format!("-name '{p}'")).collect();
        format!("\\( {} \\)", names.join(" -o "))
    };

    let cmd = format!("find {path_args} {name_args} 2>/dev/null | wc -l");
    let result = session.exec(&cmd).await?;
    let matched: i64 = result.stdout.trim().parse().unwrap_or(0);

    Ok(RegisteredVar {
        matched,
        ..Default::default()
    })
}

/// Topological sort of roles based on depends_on
fn resolve_role_order(
    requested: &[String],
    all_roles: &std::collections::HashMap<String, crate::config::Role>,
) -> Vec<String> {
    let mut ordered = Vec::new();
    let mut visited = std::collections::HashSet::new();

    fn visit(
        name: &str,
        all: &std::collections::HashMap<String, crate::config::Role>,
        visited: &mut std::collections::HashSet<String>,
        ordered: &mut Vec<String>,
    ) {
        if visited.contains(name) {
            return;
        }
        visited.insert(name.to_string());
        if let Some(role) = all.get(name) {
            for dep in &role.depends_on {
                visit(dep, all, visited, ordered);
            }
        }
        ordered.push(name.to_string());
    }

    for name in requested {
        visit(name, all_roles, &mut visited, &mut ordered);
    }
    ordered
}
