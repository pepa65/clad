//! Ansible playbook/inventory loader.
//!
//! Loads an Ansible directory structure (site.yml + inventory.yml + roles/)
//! and converts it into the Clad `State` format.

use crate::config::{self, BecomeConfig, Host, Role, State};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Load an Ansible playbook and return a Clad State.
///
/// Expects the standard Ansible directory layout:
/// ```text
/// site.yml
/// inventory.yml
/// group_vars/all/vars.yml
/// host_vars/<host>.yml
/// roles/<name>/tasks/main.yml
/// roles/<name>/handlers/main.yml
/// roles/<name>/defaults/main.yml
/// ```
pub fn load_ansible_playbook(path: &str, vault_password: Option<&str>) -> Result<State> {
    let base_dir = Path::new(path)
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();

    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read playbook: {path}"))?;

    let plays: Vec<serde_yaml::Value> =
        serde_yaml::from_str(&content).context("Failed to parse playbook as YAML sequence")?;

    // Load inventory
    let inventory_path = find_file(&base_dir, &["inventory.yml", "inventory.yaml", "hosts.yml"]);
    let inventory = match &inventory_path {
        Some(p) => load_inventory(p)?,
        None => {
            tracing::warn!("No inventory file found, using empty inventory");
            InventoryData::default()
        }
    };

    // Load group_vars and host_vars
    let mut global_vars = load_group_vars(&base_dir, vault_password)?;
    let host_vars = load_host_vars(&base_dir)?;

    // Load handler mappings (notify name → service to restart)
    let mut all_handlers: HashMap<String, String> = HashMap::new();

    // Process plays
    let mut hosts: HashMap<String, Host> = HashMap::new();
    let mut roles: HashMap<String, Role> = HashMap::new();

    for play in &plays {
        let play_map = match play.as_mapping() {
            Some(m) => m,
            None => continue,
        };

        // Get the host group this play targets
        let hosts_pattern = play_map
            .get(&serde_yaml::Value::String("hosts".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("all");

        // Get roles for this play
        let play_roles: Vec<PlayRole> = play_map
            .get(&serde_yaml::Value::String("roles".into()))
            .and_then(|v| v.as_sequence())
            .map(|seq| seq.iter().filter_map(|v| parse_play_role(v)).collect())
            .unwrap_or_default();

        // Resolve which hosts match this play's host pattern
        let matching_hosts = inventory.resolve_hosts(hosts_pattern);

        // For each role, load tasks, handlers, and defaults
        for play_role in &play_roles {
            if !roles.contains_key(&play_role.name) {
                let role = load_role(&base_dir, &play_role.name, &global_vars)?;
                if let Some(role) = role {
                    // Load handlers for this role
                    let handler_map = load_handlers(&base_dir, &play_role.name)?;
                    all_handlers.extend(handler_map);

                    // Load role defaults and vars (lowest precedence → merge first)
                    let role_defaults = load_role_vars(&base_dir, &play_role.name, "defaults")?;
                    let role_vars = load_role_vars(&base_dir, &play_role.name, "vars")?;
                    // Defaults go under global vars, role vars override
                    for (k, v) in role_defaults {
                        global_vars.entry(k).or_insert(v);
                    }
                    global_vars.extend(role_vars);

                    roles.insert(play_role.name.clone(), role);
                }
            }
        }

        // Register hosts
        let role_names: Vec<String> = play_roles.iter().map(|r| r.name.clone()).collect();
        for (host_name, host_info) in &matching_hosts {
            let entry = hosts.entry(host_name.clone()).or_insert_with(|| {
                let mut hv = global_vars.clone();
                if let Some(extra) = host_vars.get(host_name) {
                    hv.extend(extra.clone());
                }
                hv.extend(host_info.vars.clone());

                Host {
                    address: host_info.address.clone(),
                    user: host_info.user.clone(),
                    port: host_info.port,
                    ssh_key: host_info.ssh_key.clone(),
                    roles: Vec::new(),
                    vars: hv,
                }
            });
            // Append roles from this play (avoid duplicates)
            for rn in &role_names {
                if !entry.roles.contains(rn) {
                    entry.roles.push(rn.clone());
                }
            }
        }
    }

    // Post-process: resolve notify references to handler service names
    for role in roles.values_mut() {
        for task in &mut role.tasks {
            if let Some(ref notify_name) = task.notify {
                if let Some(svc) = all_handlers.get(notify_name) {
                    task.notify = Some(svc.clone());
                }
                // If no handler found, keep the original notify value
                // (it might already be a service name)
            }
        }
    }

    Ok(State {
        hosts,
        roles,
        vars: global_vars,
        vars_files: Vec::new(),
        include: Vec::new(),
        become_config: BecomeConfig {
            enabled: true,
            method: "sudo".to_string(),
            user: "root".to_string(),
        },
    })
}

// ─── Inventory parsing ─────────────────────────────────────────────────────

#[derive(Debug, Default)]
struct InventoryData {
    /// group_name → list of host names
    groups: HashMap<String, Vec<String>>,
    /// host_name → host info
    hosts: HashMap<String, HostInfo>,
}

#[derive(Debug, Clone)]
struct HostInfo {
    address: String,
    user: String,
    port: u16,
    ssh_key: String,
    vars: HashMap<String, serde_yaml::Value>,
}

impl Default for HostInfo {
    fn default() -> Self {
        Self {
            address: "127.0.0.1".into(),
            user: "root".into(),
            port: 22,
            ssh_key: default_ssh_key(),
            vars: HashMap::new(),
        }
    }
}

impl InventoryData {
    /// Resolve a host pattern to matching hosts.
    /// Supports: "all", group name, or exact host name.
    fn resolve_hosts(&self, pattern: &str) -> HashMap<String, HostInfo> {
        if pattern == "all" {
            return self.hosts.clone();
        }

        // Check if it's a group name
        if let Some(host_names) = self.groups.get(pattern) {
            return host_names
                .iter()
                .filter_map(|n| self.hosts.get(n).map(|h| (n.clone(), h.clone())))
                .collect();
        }

        // Check if it's a host name
        if let Some(host) = self.hosts.get(pattern) {
            let mut result = HashMap::new();
            result.insert(pattern.to_string(), host.clone());
            return result;
        }

        tracing::warn!("No hosts matched pattern '{pattern}'");
        HashMap::new()
    }
}

/// Load Ansible inventory.yml
fn load_inventory(path: &Path) -> Result<InventoryData> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read inventory: {}", path.display()))?;
    let value: serde_yaml::Value =
        serde_yaml::from_str(&content).context("Failed to parse inventory YAML")?;

    let mut data = InventoryData::default();

    // Get top-level vars (ansible_user, ansible_ssh_private_key_file, etc.)
    let top_vars = value
        .as_mapping()
        .and_then(|m| m.get(&serde_yaml::Value::String("all".into())))
        .and_then(|v| v.as_mapping())
        .and_then(|m| m.get(&serde_yaml::Value::String("vars".into())))
        .and_then(|v| v.as_mapping())
        .cloned()
        .unwrap_or_default();

    let default_user = top_vars
        .get(&serde_yaml::Value::String("ansible_user".into()))
        .and_then(|v| v.as_str())
        .unwrap_or("root")
        .to_string();

    let default_key = top_vars
        .get(&serde_yaml::Value::String(
            "ansible_ssh_private_key_file".into(),
        ))
        .and_then(|v| v.as_str())
        .map(|s| shellexpand(s))
        .unwrap_or_else(default_ssh_key);

    // Recursively walk the inventory tree
    if let Some(all) = value.as_mapping() {
        if let Some(all_val) = all.get(&serde_yaml::Value::String("all".into())) {
            walk_inventory_group(all_val, "all", &default_user, &default_key, &mut data);
        }
    }

    Ok(data)
}

fn walk_inventory_group(
    group_val: &serde_yaml::Value,
    group_name: &str,
    default_user: &str,
    default_key: &str,
    data: &mut InventoryData,
) {
    let mapping = match group_val.as_mapping() {
        Some(m) => m,
        None => return,
    };

    // Process direct hosts in this group
    if let Some(hosts_val) = mapping.get(&serde_yaml::Value::String("hosts".into())) {
        if let Some(hosts_map) = hosts_val.as_mapping() {
            for (name_val, host_val) in hosts_map {
                let name = match name_val.as_str() {
                    Some(s) => s.to_string(),
                    None => continue,
                };

                let host_map = host_val.as_mapping();

                let address = host_map
                    .and_then(|m| m.get(&serde_yaml::Value::String("ansible_host".into())))
                    .and_then(|v| v.as_str())
                    .map(|s| resolve_simple_jinja(s))
                    .unwrap_or_else(|| name.clone());

                let user = host_map
                    .and_then(|m| m.get(&serde_yaml::Value::String("ansible_user".into())))
                    .and_then(|v| v.as_str())
                    .unwrap_or(default_user)
                    .to_string();

                let port = host_map
                    .and_then(|m| m.get(&serde_yaml::Value::String("ansible_port".into())))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(22) as u16;

                let ssh_key = host_map
                    .and_then(|m| {
                        m.get(&serde_yaml::Value::String(
                            "ansible_ssh_private_key_file".into(),
                        ))
                    })
                    .and_then(|v| v.as_str())
                    .map(|s| shellexpand(s))
                    .unwrap_or_else(|| default_key.to_string());

                // Collect all host vars
                let mut vars = HashMap::new();
                if let Some(hm) = host_map {
                    for (k, v) in hm {
                        if let Some(key) = k.as_str() {
                            if !key.starts_with("ansible_") {
                                vars.insert(key.to_string(), v.clone());
                            }
                        }
                    }
                }

                data.hosts.insert(
                    name.clone(),
                    HostInfo {
                        address,
                        user,
                        port,
                        ssh_key,
                        vars,
                    },
                );

                // Add host to this group
                data.groups
                    .entry(group_name.to_string())
                    .or_default()
                    .push(name);
            }
        }
    }

    // Recurse into children
    if let Some(children_val) = mapping.get(&serde_yaml::Value::String("children".into())) {
        if let Some(children_map) = children_val.as_mapping() {
            for (child_name_val, child_val) in children_map {
                let child_name = match child_name_val.as_str() {
                    Some(s) => s,
                    None => continue,
                };
                walk_inventory_group(child_val, child_name, default_user, default_key, data);

                // Child group hosts also belong to parent group
                if let Some(child_hosts) = data.groups.get(child_name).cloned() {
                    data.groups
                        .entry(group_name.to_string())
                        .or_default()
                        .extend(child_hosts);
                }
            }
        }
    }
}

// ─── Role loading ───────────────────────────────────────────────────────────

#[derive(Debug)]
struct PlayRole {
    name: String,
    #[allow(dead_code)]
    tags: Vec<String>,
}

fn parse_play_role(value: &serde_yaml::Value) -> Option<PlayRole> {
    match value {
        // Simple string: "common"
        serde_yaml::Value::String(s) => Some(PlayRole {
            name: s.clone(),
            tags: Vec::new(),
        }),
        // Mapping: { role: common, tags: [common] }
        serde_yaml::Value::Mapping(m) => {
            let name = m
                .get(&serde_yaml::Value::String("role".into()))
                .and_then(|v| v.as_str())?
                .to_string();
            let tags = m
                .get(&serde_yaml::Value::String("tags".into()))
                .and_then(|v| v.as_sequence())
                .map(|seq| {
                    seq.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            Some(PlayRole { name, tags })
        }
        _ => None,
    }
}

/// Load a role's tasks from roles/<name>/tasks/main.yml
fn load_role(
    base_dir: &Path,
    role_name: &str,
    _global_vars: &HashMap<String, serde_yaml::Value>,
) -> Result<Option<Role>> {
    let tasks_path = base_dir
        .join("roles")
        .join(role_name)
        .join("tasks")
        .join("main.yml");

    if !tasks_path.exists() {
        // Try .yaml extension
        let alt = tasks_path.with_extension("yaml");
        if !alt.exists() {
            tracing::warn!("No tasks file for role '{role_name}'");
            return Ok(None);
        }
        return load_role_from_file(&alt, role_name);
    }

    load_role_from_file(&tasks_path, role_name)
}

fn load_role_from_file(path: &Path, role_name: &str) -> Result<Option<Role>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read role tasks: {}", path.display()))?;

    let tasks = match config::parse_ansible_task_list(&content) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("Failed to parse role '{role_name}': {e} — loading with 0 tasks");
            Vec::new()
        }
    };

    // Resolve include_tasks / import_tasks by loading and inlining referenced files
    let tasks_dir = path.parent().unwrap_or(Path::new("."));
    let tasks = resolve_includes(tasks, tasks_dir, role_name);

    // Resolve template/copy src paths relative to the role directory
    // Ansible templates live in roles/<name>/templates/ and files in roles/<name>/files/
    let role_dir = tasks_dir.parent().unwrap_or(Path::new("."));
    let tasks = resolve_template_paths(tasks, role_dir);

    Ok(Some(Role {
        tasks,
        depends_on: Vec::new(),
    }))
}

/// Resolve IncludeTasks actions by loading the referenced files and inlining their tasks.
fn resolve_includes(
    tasks: Vec<config::Task>,
    tasks_dir: &Path,
    role_name: &str,
) -> Vec<config::Task> {
    resolve_includes_inner(tasks, tasks_dir, role_name, &mut HashSet::new(), 0)
}

fn resolve_includes_inner(
    tasks: Vec<config::Task>,
    tasks_dir: &Path,
    role_name: &str,
    seen: &mut HashSet<std::path::PathBuf>,
    depth: usize,
) -> Vec<config::Task> {
    const MAX_DEPTH: usize = 20;
    if depth > MAX_DEPTH {
        tracing::warn!("Role '{role_name}': include depth exceeds {MAX_DEPTH}, stopping recursion");
        return tasks;
    }

    let mut result = Vec::new();

    for task in tasks {
        if let config::Action::IncludeTasks { ref file } = task.action {
            let include_path = match tasks_dir.join(file).canonicalize() {
                Ok(p) => p,
                Err(_) => {
                    tracing::warn!(
                        "Role '{role_name}': include_tasks file not found: {}",
                        tasks_dir.join(file).display()
                    );
                    continue;
                }
            };

            // Circular include protection
            if seen.contains(&include_path) {
                tracing::warn!(
                    "Role '{role_name}': circular include detected, skipping: {}",
                    include_path.display()
                );
                continue;
            }
            seen.insert(include_path.clone());

            match std::fs::read_to_string(&include_path) {
                Ok(content) => match config::parse_ansible_task_list(&content) {
                    Ok(included_tasks) => {
                        tracing::debug!(
                            "Role '{role_name}': inlined {} tasks from {file}",
                            included_tasks.len()
                        );
                        let included_dir = include_path.parent().unwrap_or(tasks_dir);
                        let resolved = resolve_includes_inner(
                            included_tasks,
                            included_dir,
                            role_name,
                            seen,
                            depth + 1,
                        );
                        result.extend(resolved);
                    }
                    Err(e) => {
                        tracing::warn!("Role '{role_name}': failed to parse {file}: {e}");
                    }
                },
                Err(e) => {
                    tracing::warn!("Role '{role_name}': failed to read {file}: {e}");
                }
            }
        } else {
            result.push(task);
        }
    }

    result
}

/// Load role defaults or vars from roles/<name>/<subdir>/main.yml
fn load_role_vars(
    base_dir: &Path,
    role_name: &str,
    subdir: &str, // "defaults" or "vars"
) -> Result<HashMap<String, serde_yaml::Value>> {
    let path = base_dir
        .join("roles")
        .join(role_name)
        .join(subdir)
        .join("main.yml");

    if !path.exists() {
        return Ok(HashMap::new());
    }

    let content = std::fs::read_to_string(&path)
        .with_context(|| format!("Failed to read {}: {}", subdir, path.display()))?;

    match serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&content) {
        Ok(vars) => Ok(vars),
        Err(e) => {
            tracing::warn!("Failed to parse {subdir} for role '{role_name}': {e}");
            Ok(HashMap::new())
        }
    }
}

/// Resolve template and copy `src` paths relative to the role directory.
///
/// Ansible resolves:
/// - `template: { src: foo.j2 }` → `roles/<role>/templates/foo.j2`
/// - `copy: { src: bar.conf }` → `roles/<role>/files/bar.conf`
///
/// If the src is already an absolute path or the resolved path doesn't exist,
/// leave it unchanged.
fn resolve_template_paths(tasks: Vec<config::Task>, role_dir: &Path) -> Vec<config::Task> {
    let templates_dir = role_dir.join("templates");
    let files_dir = role_dir.join("files");

    tasks
        .into_iter()
        .map(|mut task| {
            match &mut task.action {
                config::Action::Template { src, .. } => {
                    resolve_src(src, &templates_dir);
                }
                config::Action::Copy { src, .. } => {
                    resolve_src(src, &files_dir);
                    // Also check templates dir as fallback
                    if !Path::new(src.as_str()).exists() {
                        resolve_src(src, &templates_dir);
                    }
                }
                _ => {}
            }
            task
        })
        .collect()
}

/// If `src` is a relative path and exists under `base_dir`, replace it with the full path.
fn resolve_src(src: &mut String, base_dir: &Path) {
    if Path::new(src.as_str()).is_absolute() {
        return;
    }
    let resolved = base_dir.join(src.as_str());
    if resolved.exists() {
        *src = resolved.to_string_lossy().to_string();
    }
}

/// Load handlers from roles/<name>/handlers/main.yml.
/// Returns a map of handler name → service name (for notify resolution).
fn load_handlers(base_dir: &Path, role_name: &str) -> Result<HashMap<String, String>> {
    let path = base_dir
        .join("roles")
        .join(role_name)
        .join("handlers")
        .join("main.yml");

    if !path.exists() {
        return Ok(HashMap::new());
    }

    let content = std::fs::read_to_string(&path)
        .with_context(|| format!("Failed to read handlers: {}", path.display()))?;

    let handlers: Vec<serde_yaml::Value> = serde_yaml::from_str(&content).unwrap_or_default();

    let mut map = HashMap::new();
    for handler in &handlers {
        let hm = match handler.as_mapping() {
            Some(m) => m,
            None => continue,
        };

        let name = match hm
            .get(&serde_yaml::Value::String("name".into()))
            .and_then(|v| v.as_str())
        {
            Some(n) => n.to_string(),
            None => continue,
        };

        // Try to extract the service name from the handler action
        // e.g. systemd: { name: mariadb, state: restarted } → "mariadb"
        // e.g. command: "nginx -s reload" → "nginx" (best guess)
        if let Some(systemd_val) = hm.get(&serde_yaml::Value::String("systemd".into())) {
            if let Some(m) = systemd_val.as_mapping() {
                if let Some(svc) = m
                    .get(&serde_yaml::Value::String("name".into()))
                    .and_then(|v| v.as_str())
                {
                    map.insert(name, svc.to_string());
                    continue;
                }
            }
        }
        if let Some(service_val) = hm.get(&serde_yaml::Value::String("service".into())) {
            if let Some(m) = service_val.as_mapping() {
                if let Some(svc) = m
                    .get(&serde_yaml::Value::String("name".into()))
                    .and_then(|v| v.as_str())
                {
                    map.insert(name, svc.to_string());
                    continue;
                }
            }
        }

        // For command-based handlers, keep the notify name as-is
        // (user can map it to a real service in Clad config)
        map.insert(name.clone(), name);
    }

    Ok(map)
}

// ─── Variable loading ───────────────────────────────────────────────────────

fn load_group_vars(
    base_dir: &Path,
    vault_password: Option<&str>,
) -> Result<HashMap<String, serde_yaml::Value>> {
    let mut vars = HashMap::new();

    // group_vars/all/vars.yml
    let all_vars = base_dir.join("group_vars").join("all").join("vars.yml");
    if all_vars.exists() {
        let content = std::fs::read_to_string(&all_vars)?;
        if let Ok(mapping) = serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&content) {
            vars.extend(mapping);
        }
    }

    // group_vars/all.yml (alternative layout)
    let all_yml = base_dir.join("group_vars").join("all.yml");
    if all_yml.exists() {
        let content = std::fs::read_to_string(&all_yml)?;
        if let Ok(mapping) = serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&content) {
            vars.extend(mapping);
        }
    }

    // vault.yml — decrypt if password available
    let vault = base_dir.join("group_vars").join("all").join("vault.yml");
    if vault.exists() {
        let content = std::fs::read_to_string(&vault)?;
        if crate::vault::is_vault_encrypted(&content) {
            if let Some(password) = vault_password {
                match crate::vault::decrypt(&content, password) {
                    Ok(decrypted) => {
                        if let Ok(mapping) =
                            serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&decrypted)
                        {
                            tracing::info!("Decrypted vault.yml: {} vars loaded", mapping.len());
                            vars.extend(mapping);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Failed to decrypt vault.yml: {e}");
                    }
                }
            } else {
                tracing::debug!(
                    "Skipping vault.yml (encrypted) — use --vault-password-file or CLAD_VAULT_PASSWORD"
                );
            }
        } else {
            // Not encrypted — load as plain YAML
            if let Ok(mapping) =
                serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&content)
            {
                vars.extend(mapping);
            }
        }
    }

    Ok(vars)
}

fn load_host_vars(base_dir: &Path) -> Result<HashMap<String, HashMap<String, serde_yaml::Value>>> {
    let mut all_host_vars = HashMap::new();
    let host_vars_dir = base_dir.join("host_vars");

    if !host_vars_dir.exists() {
        return Ok(all_host_vars);
    }

    for entry in std::fs::read_dir(&host_vars_dir)? {
        let entry = entry?;
        let path = entry.path();

        if !path.is_file() {
            continue;
        }

        let ext = path.extension().and_then(|e| e.to_str());
        if ext != Some("yml") && ext != Some("yaml") {
            continue;
        }

        let host_name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();

        if host_name.is_empty() {
            continue;
        }

        let content = std::fs::read_to_string(&path)?;
        if let Ok(mapping) = serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&content) {
            all_host_vars.insert(host_name, mapping);
        }
    }

    Ok(all_host_vars)
}

// ─── Helpers ────────────────────────────────────────────────────────────────

fn find_file(base_dir: &Path, candidates: &[&str]) -> Option<PathBuf> {
    for name in candidates {
        let p = base_dir.join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn default_ssh_key() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/hakob".to_string());
    format!("{home}/.ssh/id_ed25519")
}

fn shellexpand(path: &str) -> String {
    if path.starts_with("~/") {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/home/hakob".to_string());
        format!("{}{}", home, &path[1..])
    } else {
        path.to_string()
    }
}

/// Resolve trivial Jinja2 expressions in inventory values.
/// Only handles `{{ var | default('fallback') }}` → fallback.
/// Complex expressions are returned as-is (with {{ }} stripped).
fn resolve_simple_jinja(s: &str) -> String {
    if !s.contains("{{") {
        return s.to_string();
    }

    // Match {{ var | default('value') }} or {{ var | default("value") }}
    let re_default = regex_lite_default(s);
    if let Some(val) = re_default {
        return val;
    }

    // Strip {{ }} and return the variable name (best effort)
    s.replace("{{", "").replace("}}", "").trim().to_string()
}

/// Simple regex-free parser for `{{ x | default('val') }}`
fn regex_lite_default(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if !trimmed.starts_with("{{") || !trimmed.ends_with("}}") {
        return None;
    }
    let inner = &trimmed[2..trimmed.len() - 2].trim();
    if let Some(idx) = inner.find("| default(") {
        let after = &inner[idx + 10..]; // after "| default("
                                        // Find closing quote+paren
        if let Some(start_quote) = after.find(['\'', '"']) {
            let quote = after.as_bytes()[start_quote] as char;
            if let Some(end_quote) = after[start_quote + 1..].find(quote) {
                return Some(after[start_quote + 1..start_quote + 1 + end_quote].to_string());
            }
        }
    }
    None
}
