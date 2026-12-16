//! SaltStack state loader — converts Salt .sls files into Clad State format.
//!
//! Handles the standard Salt directory layout:
//! ```text
//! top.sls               # state-to-minion mapping
//! pillar/
//!   top.sls             # pillar-to-minion mapping
//!   common.sls          # shared variables
//! nginx/
//!   init.sls            # main state (referenced as "nginx")
//!   config.sls          # sub-state (referenced as "nginx.config")
//! ```

use crate::config::{Action, BecomeConfig, Host, Role, State, Task};
use anyhow::{Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Load a Salt state tree and return a Clad State.
///
/// If `path` points to a directory, looks for `top.sls` to discover states.
/// If `path` points to a file, loads that single state file.
pub fn load_salt_states(path: &str) -> Result<State> {
    let base = Path::new(path);

    if base.is_file() {
        // Single .sls file
        return load_single_sls(base);
    }

    // Directory mode — look for top.sls
    let top_path = base.join("top.sls");

    // Load pillar data (variables)
    let vars = load_pillar(base);

    // Load roles from top.sls or scan all .sls files
    let (hosts, role_map) = if top_path.exists() {
        load_from_top(base, &top_path, &vars)?
    } else {
        // No top.sls — scan for all .sls files and treat each as a role
        load_from_scan(base, &vars)?
    };

    Ok(State {
        hosts,
        roles: role_map,
        vars,
        vars_files: Vec::new(),
        include: Vec::new(),
        become_config: BecomeConfig {
            enabled: true,
            method: "sudo".to_string(),
            user: "root".to_string(),
        },
    })
}

/// Load a single .sls file as a one-host, one-role state.
fn load_single_sls(path: &Path) -> Result<State> {
    let role_name = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("default")
        .to_string();

    let tasks = parse_sls_file(path, &HashMap::new())?;

    let mut roles = HashMap::new();
    roles.insert(
        role_name.clone(),
        Role {
            tasks,
            depends_on: Vec::new(),
        },
    );

    let mut hosts = HashMap::new();
    hosts.insert(
        "server".to_string(),
        Host {
            address: "127.0.0.1".to_string(),
            user: "root".to_string(),
            port: 22,
            ssh_key: default_ssh_key(),
            roles: vec![role_name],
            vars: HashMap::new(),
        },
    );

    Ok(State {
        hosts,
        roles,
        vars: HashMap::new(),
        vars_files: Vec::new(),
        include: Vec::new(),
        become_config: BecomeConfig {
            enabled: true,
            method: "sudo".to_string(),
            user: "root".to_string(),
        },
    })
}

/// Parse top.sls to discover state-to-host mappings.
///
/// Salt top.sls format:
/// ```yaml
/// base:
///   '*':
///     - common
///   'web*':
///     - nginx
///     - php
/// ```
fn load_from_top(
    base: &Path,
    top_path: &Path,
    vars: &HashMap<String, serde_yaml::Value>,
) -> Result<(HashMap<String, Host>, HashMap<String, Role>)> {
    let content = std::fs::read_to_string(top_path)
        .with_context(|| format!("Failed to read top.sls: {}", top_path.display()))?;

    let top: serde_yaml::Value =
        serde_yaml::from_str(&content).context("Failed to parse top.sls")?;

    let mut hosts: HashMap<String, Host> = HashMap::new();
    let mut roles: HashMap<String, Role> = HashMap::new();
    let mut host_counter = 0u32;

    // Walk environments (typically just "base")
    let empty = serde_yaml::Mapping::new();
    let top_map = top.as_mapping().unwrap_or(&empty);

    for (_env_name, env_val) in top_map {
        let env_map = match env_val.as_mapping() {
            Some(m) => m,
            None => continue,
        };

        for (pattern_val, states_val) in env_map {
            let pattern = pattern_val.as_str().unwrap_or("*");

            // Collect state names for this pattern
            let state_names: Vec<String> = match states_val {
                serde_yaml::Value::Sequence(seq) => seq
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect(),
                serde_yaml::Value::String(s) => vec![s.clone()],
                _ => continue,
            };

            // Load each state as a role
            for state_name in &state_names {
                if !roles.contains_key(state_name) {
                    let sls_path = resolve_sls_path(base, state_name);
                    if let Some(ref p) = sls_path {
                        match parse_sls_file(p, vars) {
                            Ok(tasks) => {
                                roles.insert(
                                    state_name.clone(),
                                    Role {
                                        tasks,
                                        depends_on: Vec::new(),
                                    },
                                );
                            }
                            Err(e) => {
                                tracing::warn!("Failed to parse state '{state_name}': {e}");
                            }
                        }
                    } else {
                        tracing::warn!("State file not found for '{state_name}'");
                    }
                }
            }

            // Create a host entry for this pattern
            let host_name = pattern_to_host_name(pattern, &mut host_counter);
            hosts.insert(
                host_name,
                Host {
                    address: "0.0.0.0".to_string(), // placeholder — user must fill in
                    user: "root".to_string(),
                    port: 22,
                    ssh_key: default_ssh_key(),
                    roles: state_names,
                    vars: HashMap::new(),
                },
            );
        }
    }

    Ok((hosts, roles))
}

/// Scan directory for all .sls files when there's no top.sls.
fn load_from_scan(
    base: &Path,
    vars: &HashMap<String, serde_yaml::Value>,
) -> Result<(HashMap<String, Host>, HashMap<String, Role>)> {
    let mut roles: HashMap<String, Role> = HashMap::new();
    let mut role_names: Vec<String> = Vec::new();

    // Find all init.sls and standalone .sls files
    scan_sls_recursive(base, base, vars, &mut roles, &mut role_names)?;

    // Create a single placeholder host with all roles
    let mut hosts = HashMap::new();
    hosts.insert(
        "server".to_string(),
        Host {
            address: "0.0.0.0".to_string(),
            user: "root".to_string(),
            port: 22,
            ssh_key: default_ssh_key(),
            roles: role_names,
            vars: HashMap::new(),
        },
    );

    Ok((hosts, roles))
}

fn scan_sls_recursive(
    root: &Path,
    dir: &Path,
    vars: &HashMap<String, serde_yaml::Value>,
    roles: &mut HashMap<String, Role>,
    role_names: &mut Vec<String>,
) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()),
    };

    for entry in entries.flatten() {
        let path = entry.path();

        if path.is_dir() {
            // Skip pillar, .git, etc.
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "pillar" || name.starts_with('.') {
                continue;
            }

            // Check for init.sls (this directory is a state)
            let init = path.join("init.sls");
            if init.exists() {
                let role_name = path
                    .strip_prefix(root)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .replace('/', ".");

                if let Ok(tasks) = parse_sls_file(&init, vars) {
                    roles.insert(
                        role_name.clone(),
                        Role {
                            tasks,
                            depends_on: Vec::new(),
                        },
                    );
                    role_names.push(role_name);
                }
            }

            // Also scan sub-states (e.g. nginx/config.sls → nginx.config)
            scan_sls_recursive(root, &path, vars, roles, role_names)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("sls") {
            let name = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");

            // Skip top.sls, init.sls (handled above), and pillar files
            if name == "top" || name == "init" {
                continue;
            }

            let role_name = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .with_extension("")
                .to_string_lossy()
                .replace('/', ".");

            if let Ok(tasks) = parse_sls_file(&path, vars) {
                roles.insert(
                    role_name.clone(),
                    Role {
                        tasks,
                        depends_on: Vec::new(),
                    },
                );
                role_names.push(role_name);
            }
        }
    }

    Ok(())
}

// ─── SLS file parser ──────────────────────────────────────────────────────────

/// Parse a Salt .sls file into Clad Tasks.
///
/// Salt state format:
/// ```yaml
/// state_id:
///   module.function:
///     - param1: value1
///     - param2: value2
///     - require:
///       - pkg: other_state
/// ```
fn parse_sls_file(path: &Path, _vars: &HashMap<String, serde_yaml::Value>) -> Result<Vec<Task>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read: {}", path.display()))?;

    // Strip Jinja2 blocks for YAML parsing (best-effort)
    let cleaned = strip_jinja2(&content);

    let doc: serde_yaml::Value = serde_yaml::from_str(&cleaned)
        .with_context(|| format!("Failed to parse: {}", path.display()))?;

    let mapping = match doc.as_mapping() {
        Some(m) => m,
        None => return Ok(Vec::new()),
    };

    let mut tasks = Vec::new();
    let mut notify_map: HashMap<String, String> = HashMap::new(); // state_id → service to notify

    // First pass: collect watch/watch_in relationships
    for (id_val, state_val) in mapping {
        let state_id = match id_val.as_str() {
            Some(s) => s,
            None => continue,
        };

        let state_map = match state_val.as_mapping() {
            Some(m) => m,
            None => continue,
        };

        for (func_val, params_val) in state_map {
            let func = match func_val.as_str() {
                Some(s) => s,
                None => continue,
            };

            let params = flatten_salt_params(params_val);

            // Extract watch_in relationships
            if let Some(watch_in) = params.get("watch_in") {
                if let Some(targets) = watch_in.as_sequence() {
                    for target in targets {
                        if let Some(tm) = target.as_mapping() {
                            for (_, target_id) in tm {
                                if let Some(tid) = target_id.as_str() {
                                    notify_map.insert(state_id.to_string(), tid.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Second pass: convert state functions to Clad actions
    for (id_val, state_val) in mapping {
        let state_id = match id_val.as_str() {
            Some(s) => s,
            None => continue,
        };

        // Skip include declarations
        if state_id == "include" {
            continue;
        }

        let state_map = match state_val.as_mapping() {
            Some(m) => m,
            None => continue,
        };

        for (func_val, params_val) in state_map {
            let func = match func_val.as_str() {
                Some(s) => s,
                None => continue,
            };

            let params = flatten_salt_params(params_val);
            let notify = extract_notify(&params, &notify_map, state_id);
            let when_expr = extract_when(&params);

            match convert_salt_function(state_id, func, &params) {
                Ok(Some(action)) => {
                    tasks.push(Task {
                        name: format!("{state_id} ({func})"),
                        action,
                        when: None,
                        when_expr,
                        notify,
                        tags: Vec::new(),
                        loop_items: Vec::new(),
                        register: None,
                        retries: 0,
                        retry_delay: 3,
                        become_override: None,
                        delegate_to: None,
                    });
                }
                Ok(None) => {
                    tracing::debug!("Skipping unsupported Salt function: {func}");
                }
                Err(e) => {
                    tracing::warn!("Failed to convert {state_id}.{func}: {e}");
                }
            }
        }
    }

    Ok(tasks)
}

/// Convert Salt's list-of-single-key-maps parameter style into a flat mapping.
///
/// Salt params come as:
/// ```yaml
/// - name: nginx
/// - enable: True
/// - require:
///   - pkg: nginx
/// ```
///
/// We flatten to: `{ "name": "nginx", "enable": true, "require": [...] }`
fn flatten_salt_params(val: &serde_yaml::Value) -> serde_yaml::Mapping {
    let mut result = serde_yaml::Mapping::new();

    match val {
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                if let Some(m) = item.as_mapping() {
                    for (k, v) in m {
                        result.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        serde_yaml::Value::Mapping(m) => {
            result = m.clone();
        }
        _ => {}
    }

    result
}

/// Extract notify target from Salt requisites (watch, watch_in).
fn extract_notify(
    params: &serde_yaml::Mapping,
    notify_map: &HashMap<String, String>,
    state_id: &str,
) -> Option<String> {
    // Check if this state has a watch_in pointing to a service
    if let Some(target) = notify_map.get(state_id) {
        return Some(target.clone());
    }

    // Check for watch requisite (this state watches a service)
    if let Some(watch) = params.get(&serde_yaml::Value::String("watch".into())) {
        if let Some(seq) = watch.as_sequence() {
            for item in seq {
                if let Some(m) = item.as_mapping() {
                    for (mod_val, id_val) in m {
                        if let (Some(module), Some(id)) = (mod_val.as_str(), id_val.as_str()) {
                            if module == "service" {
                                return Some(id.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    None
}

/// Extract when condition from Salt requisites (onlyif, unless).
fn extract_when(params: &serde_yaml::Mapping) -> Option<String> {
    // Salt's onlyif/unless are shell commands
    if let Some(v) = params.get(&serde_yaml::Value::String("onlyif".into())) {
        return v.as_str().map(String::from);
    }
    None
}

// ─── Salt function → Clad Action converters ───────────────────────────────────

fn convert_salt_function(
    state_id: &str,
    func: &str,
    params: &serde_yaml::Mapping,
) -> Result<Option<Action>> {
    match func {
        // ── Package ──
        "pkg.installed" => Ok(Some(convert_pkg(state_id, params, "present"))),
        "pkg.latest" => Ok(Some(convert_pkg(state_id, params, "present"))),
        "pkg.removed" | "pkg.purged" => Ok(Some(convert_pkg(state_id, params, "absent"))),

        // ── Service ──
        "service.running" => Ok(Some(convert_service(state_id, params, "started"))),
        "service.dead" => Ok(Some(convert_service(state_id, params, "stopped"))),
        "service.enabled" => Ok(Some(convert_service(state_id, params, "started"))),
        "service.disabled" => Ok(Some(Action::Service {
            name: get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string(),
            state: "stopped".to_string(),
            enabled: false,
        })),

        // ── File ──
        "file.managed" => Ok(Some(convert_file_managed(state_id, params))),
        "file.directory" => Ok(Some(convert_file_directory(state_id, params))),
        "file.absent" => Ok(Some(Action::File {
            path: get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string(),
            state: "absent".to_string(),
            owner: None,
            mode: "0644".to_string(),
        })),
        "file.symlink" => {
            let target = get_param_str(params, "target")
                .ok_or_else(|| anyhow::anyhow!("file.symlink requires 'target'"))?;
            let path = get_param_str(params, "name").unwrap_or(state_id);
            Ok(Some(Action::Command {
                cmd: format!("ln -sf '{target}' '{path}'"),
                unless: Some(format!(
                    "test -L '{path}' && readlink '{path}' | grep -qF '{target}'"
                )),
                as_user: None,
            }))
        }
        "file.append" => {
            let path = get_param_str(params, "name").unwrap_or(state_id);
            let text = get_param_str(params, "text").unwrap_or("");
            Ok(Some(Action::LineInFile {
                path: path.to_string(),
                line: text.to_string(),
                regexp: None,
                state: "present".to_string(),
            }))
        }
        "file.replace" => {
            let path = get_param_str(params, "name").unwrap_or(state_id);
            let pattern = get_param_str(params, "pattern").unwrap_or("");
            let repl = get_param_str(params, "repl").unwrap_or("");
            let escaped_pat = pattern.replace('/', "\\/");
            let escaped_repl = repl.replace('/', "\\/");
            Ok(Some(Action::Command {
                cmd: format!("sed -i 's/{escaped_pat}/{escaped_repl}/g' '{path}'"),
                unless: None,
                as_user: None,
            }))
        }
        "file.recurse" => {
            // Recursive directory copy — use rsync-like command
            let source = get_param_str(params, "source").unwrap_or("");
            let path = get_param_str(params, "name").unwrap_or(state_id);
            tracing::warn!("file.recurse for '{path}' — needs manual review (source: {source})");
            Ok(Some(Action::Directory {
                path: path.to_string(),
                owner: build_owner(params),
                mode: get_param_str(params, "dir_mode")
                    .unwrap_or("0755")
                    .to_string(),
                state: "present".to_string(),
                recurse: true,
            }))
        }

        // ── User / Group ──
        "user.present" => {
            let name = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let shell = get_param_str(params, "shell").map(String::from);
            let home = get_param_str(params, "home").map(String::from);
            let system = get_param_bool(params, "system").unwrap_or(false);
            let groups = get_param_list(params, "groups");
            Ok(Some(Action::User {
                name,
                system,
                shell,
                home,
                groups,
                state: "present".to_string(),
            }))
        }
        "user.absent" => {
            let name = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            Ok(Some(Action::User {
                name,
                system: false,
                shell: None,
                home: None,
                groups: Vec::new(),
                state: "absent".to_string(),
            }))
        }
        "group.present" => {
            let name = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let system = get_param_bool(params, "system").unwrap_or(false);
            Ok(Some(Action::Group {
                name,
                system,
                state: "present".to_string(),
            }))
        }

        // ── Command ──
        "cmd.run" | "cmd.shell" => {
            let cmd = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let unless = get_param_str(params, "unless").map(String::from);
            let creates = get_param_str(params, "creates").map(|p| format!("test -f '{p}'"));
            Ok(Some(Action::Command {
                cmd,
                unless: unless.or(creates),
                as_user: get_param_str(params, "runas").map(String::from),
            }))
        }
        "cmd.wait" => {
            // cmd.wait only runs when watched state changes — convert to command with guard
            let cmd = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            Ok(Some(Action::Command {
                cmd,
                unless: None,
                as_user: get_param_str(params, "runas").map(String::from),
            }))
        }

        // ── Cron ──
        "cron.present" => {
            let name = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let job = get_param_str(params, "name").unwrap_or("").to_string();
            Ok(Some(Action::Cron {
                name: name.clone(),
                job,
                minute: get_param_str(params, "minute").unwrap_or("*").to_string(),
                hour: get_param_str(params, "hour").unwrap_or("*").to_string(),
                day: get_param_str(params, "daymonth").unwrap_or("*").to_string(),
                month: get_param_str(params, "month").unwrap_or("*").to_string(),
                weekday: get_param_str(params, "dayweek").unwrap_or("*").to_string(),
                user: get_param_str(params, "user").map(String::from),
                state: "present".to_string(),
            }))
        }
        "cron.absent" => {
            let name = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            Ok(Some(Action::Cron {
                name,
                job: String::new(),
                minute: "*".to_string(),
                hour: "*".to_string(),
                day: "*".to_string(),
                month: "*".to_string(),
                weekday: "*".to_string(),
                user: None,
                state: "absent".to_string(),
            }))
        }

        // ── Sysctl ──
        "sysctl.present" => {
            let key = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let value = get_param_str(params, "value").unwrap_or("").to_string();
            Ok(Some(Action::Sysctl {
                key,
                value,
                reload: true,
            }))
        }

        // ── Git ──
        "git.latest" | "git.cloned" => {
            let repo = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let dest = get_param_str(params, "target")
                .ok_or_else(|| anyhow::anyhow!("git.latest requires 'target'"))?
                .to_string();
            let version = get_param_str(params, "rev")
                .or_else(|| get_param_str(params, "branch"))
                .unwrap_or("main")
                .to_string();
            Ok(Some(Action::Git {
                repo,
                dest,
                version,
                owner: build_owner(params),
            }))
        }

        // ── Archive ──
        "archive.extracted" => {
            let dest = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let src = get_param_str(params, "source")
                .ok_or_else(|| anyhow::anyhow!("archive.extracted requires 'source'"))?
                .to_string();
            let format = if src.ends_with(".tar.gz") || src.ends_with(".tgz") {
                "tar.gz"
            } else if src.ends_with(".tar.bz2") {
                "tar.bz2"
            } else if src.ends_with(".zip") {
                "zip"
            } else {
                "tar.gz"
            };
            Ok(Some(Action::Archive {
                src,
                dest,
                format: format.to_string(),
                owner: build_owner(params),
            }))
        }

        // ── Apt repository ──
        "pkgrepo.managed" => {
            let repo = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            let key_url = get_param_str(params, "key_url").map(String::from);
            let filename = get_param_str(params, "file")
                .map(|f| {
                    // Extract filename from path like /etc/apt/sources.list.d/foo.list
                    Path::new(f)
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("salt-managed")
                        .to_string()
                })
                .unwrap_or_else(|| "salt-managed".to_string());
            Ok(Some(Action::AptRepo {
                repo,
                key_url,
                filename,
                state: "present".to_string(),
            }))
        }
        "pkgrepo.absent" => {
            let repo = get_param_str(params, "name")
                .unwrap_or(state_id)
                .to_string();
            Ok(Some(Action::AptRepo {
                repo,
                key_url: None,
                filename: "salt-managed".to_string(),
                state: "absent".to_string(),
            }))
        }

        // ── Skip-only (no side effects) ──
        "test.nop" | "test.succeed_without_changes" | "test.show_notification" => Ok(None),

        _ => {
            tracing::warn!("Unknown Salt function: {func} (state: {state_id})");
            Ok(None)
        }
    }
}

// ─── Salt function converters ─────────────────────────────────────────────────

fn convert_pkg(state_id: &str, params: &serde_yaml::Mapping, state: &str) -> Action {
    // Salt pkg can have name as state_id or as a 'name' param, or 'pkgs' list
    let name = get_param_str(params, "name")
        .unwrap_or(state_id)
        .to_string();

    // TODO: handle pkgs list (multiple packages) — would need RawAction::Multi
    Action::Package {
        name,
        state: state.to_string(),
    }
}

fn convert_service(state_id: &str, params: &serde_yaml::Mapping, state: &str) -> Action {
    let name = get_param_str(params, "name")
        .unwrap_or(state_id)
        .to_string();
    let enabled = get_param_bool(params, "enable").unwrap_or(state == "started");

    Action::Service {
        name,
        state: state.to_string(),
        enabled,
    }
}

fn convert_file_managed(state_id: &str, params: &serde_yaml::Mapping) -> Action {
    let dest = get_param_str(params, "name")
        .unwrap_or(state_id)
        .to_string();
    let mode = get_param_str(params, "mode").unwrap_or("0644").to_string();
    let owner = build_owner(params);

    // Check if it's a template or static file
    if let Some(source) = get_param_str(params, "source") {
        // Salt sources look like: salt://nginx/files/nginx.conf
        // Strip the salt:// prefix for local path
        let src = source.strip_prefix("salt://").unwrap_or(source).to_string();

        let is_template = get_param_bool(params, "template").unwrap_or(false)
            || get_param_str(params, "template").is_some();

        if is_template {
            Action::Template {
                src,
                dest,
                vars: HashMap::new(),
                mode,
                owner,
            }
        } else {
            Action::Copy {
                src,
                dest,
                mode,
                owner,
            }
        }
    } else if let Some(contents) = get_param_str(params, "contents") {
        // Inline content
        Action::CopyContent {
            dest,
            content: contents.to_string(),
            mode,
            owner,
        }
    } else if let Some(contents_pillar) = get_param_str(params, "contents_pillar") {
        // Content from pillar — can't resolve at import time
        Action::CopyContent {
            dest,
            content: format!("# TODO: resolve pillar '{contents_pillar}'"),
            mode,
            owner,
        }
    } else {
        // file.managed with no source/contents — just ensure file exists with perms
        Action::File {
            path: dest,
            state: "present".to_string(),
            owner,
            mode,
        }
    }
}

fn convert_file_directory(state_id: &str, params: &serde_yaml::Mapping) -> Action {
    let path = get_param_str(params, "name")
        .unwrap_or(state_id)
        .to_string();
    let mode = get_param_str(params, "dir_mode")
        .or_else(|| get_param_str(params, "mode"))
        .unwrap_or("0755")
        .to_string();
    let recurse = get_param_bool(params, "recurse").unwrap_or(false);

    Action::Directory {
        path,
        owner: build_owner(params),
        mode,
        state: "present".to_string(),
        recurse,
    }
}

// ─── Pillar loader ────────────────────────────────────────────────────────────

/// Load pillar data (Salt's variable system, like Ansible vars).
fn load_pillar(base: &Path) -> HashMap<String, serde_yaml::Value> {
    let mut vars = HashMap::new();

    let pillar_dir = base.join("pillar");
    if !pillar_dir.exists() {
        return vars;
    }

    // Load all .sls files in pillar/ (skip top.sls)
    if let Ok(entries) = std::fs::read_dir(&pillar_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("sls") {
                continue;
            }
            if path.file_stem().and_then(|s| s.to_str()) == Some("top") {
                continue;
            }

            if let Ok(content) = std::fs::read_to_string(&path) {
                let cleaned = strip_jinja2(&content);
                if let Ok(mapping) =
                    serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&cleaned)
                {
                    tracing::info!("Loaded pillar: {} ({} vars)", path.display(), mapping.len());
                    vars.extend(mapping);
                }
            }
        }
    }

    vars
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

fn get_param_str<'a>(m: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    m.get(&serde_yaml::Value::String(key.into()))
        .and_then(|v| v.as_str())
}

fn get_param_bool(m: &serde_yaml::Mapping, key: &str) -> Option<bool> {
    m.get(&serde_yaml::Value::String(key.into()))
        .and_then(|v| match v {
            serde_yaml::Value::Bool(b) => Some(*b),
            serde_yaml::Value::String(s) => match s.to_lowercase().as_str() {
                "true" | "yes" | "1" => Some(true),
                "false" | "no" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        })
}

fn get_param_list(m: &serde_yaml::Mapping, key: &str) -> Vec<String> {
    m.get(&serde_yaml::Value::String(key.into()))
        .and_then(|v| v.as_sequence())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// Build owner:group string from Salt params.
fn build_owner(params: &serde_yaml::Mapping) -> Option<String> {
    let user = get_param_str(params, "user")?;
    let group = get_param_str(params, "group").unwrap_or(user);
    Some(format!("{user}:{group}"))
}

/// Resolve a Salt state name to a .sls file path.
///
/// "nginx" → nginx/init.sls or nginx.sls
/// "nginx.config" → nginx/config.sls
fn resolve_sls_path(base: &Path, state_name: &str) -> Option<PathBuf> {
    let parts: Vec<&str> = state_name.split('.').collect();

    // Try directory with init.sls: nginx/init.sls
    let dir_path = base.join(parts.join("/")).join("init.sls");
    if dir_path.exists() {
        return Some(dir_path);
    }

    // Try direct file: nginx.sls or nginx/config.sls
    let file_path = base.join(format!("{}.sls", parts.join("/")));
    if file_path.exists() {
        return Some(file_path);
    }

    // Try flat file for dotted names: nginx.sls (for "nginx")
    if parts.len() == 1 {
        let flat = base.join(format!("{}.sls", parts[0]));
        if flat.exists() {
            return Some(flat);
        }
    }

    None
}

/// Convert a Salt minion pattern to a host name.
fn pattern_to_host_name(pattern: &str, counter: &mut u32) -> String {
    match pattern {
        "*" => "all-hosts".to_string(),
        _ => {
            // Clean up glob patterns into valid names
            let clean = pattern
                .replace('*', "")
                .replace('.', "-")
                .trim_matches('-')
                .to_string();
            if clean.is_empty() {
                *counter += 1;
                format!("host-group-{counter}")
            } else {
                clean
            }
        }
    }
}

/// Strip Jinja2 template blocks from Salt .sls content so it can be parsed as YAML.
///
/// Salt .sls files can contain Jinja2:
/// ```
/// {% if grains['os'] == 'Debian' %}
/// nginx:
///   pkg.installed
/// {% endif %}
/// ```
///
/// We strip {% %} blocks and replace {{ var }} with placeholder strings.
fn strip_jinja2(content: &str) -> String {
    let mut result = String::with_capacity(content.len());
    let mut chars = content.chars().peekable();
    let mut _in_block = false;
    let mut block_start_of_line;

    while let Some(c) = chars.next() {
        if c == '{' {
            match chars.peek() {
                Some('%') => {
                    // {% ... %} — strip entire block
                    chars.next(); // consume %
                    _in_block = true;
                    // Check if this started at beginning of line
                    block_start_of_line = result.ends_with('\n') || result.is_empty();
                    while let Some(bc) = chars.next() {
                        if bc == '%' && chars.peek() == Some(&'}') {
                            chars.next(); // consume }
                            _in_block = false;
                            // If block was on its own line, consume trailing newline
                            if block_start_of_line {
                                if chars.peek() == Some(&'\n') {
                                    chars.next();
                                }
                            }
                            break;
                        }
                    }
                }
                Some('{') => {
                    // {{ var }} — replace with placeholder
                    chars.next(); // consume second {
                    let mut var_name = String::new();
                    while let Some(vc) = chars.next() {
                        if vc == '}' && chars.peek() == Some(&'}') {
                            chars.next(); // consume second }
                            break;
                        }
                        var_name.push(vc);
                    }
                    // Extract the variable name (strip filters)
                    let clean_var = var_name
                        .split('|')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .replace('.', "_")
                        .replace('[', "_")
                        .replace(']', "")
                        .replace('\'', "")
                        .replace('"', "");
                    result.push_str(&format!("SALT_VAR_{clean_var}"));
                }
                Some('#') => {
                    // {# comment #} — strip
                    chars.next(); // consume #
                    while let Some(cc) = chars.next() {
                        if cc == '#' && chars.peek() == Some(&'}') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => {
                    result.push(c);
                }
            }
        } else {
            result.push(c);
        }
    }

    result
}

fn default_ssh_key() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/hakob".to_string());
    format!("{home}/.ssh/id_ed25519")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_jinja2_blocks() {
        let input = "{% if grains['os'] == 'Debian' %}\nnginx:\n  pkg.installed\n{% endif %}\n";
        let result = strip_jinja2(input);
        assert!(result.contains("nginx:"));
        assert!(!result.contains("{%"));
    }

    #[test]
    fn test_strip_jinja2_vars() {
        let input = "name: {{ pillar['nginx']['version'] }}";
        let result = strip_jinja2(input);
        assert!(result.contains("SALT_VAR_"));
        assert!(!result.contains("{{"));
    }

    #[test]
    fn test_strip_jinja2_comments() {
        let input = "foo: bar {# this is a comment #} baz";
        let result = strip_jinja2(input);
        assert_eq!(result, "foo: bar  baz");
    }

    #[test]
    fn test_flatten_salt_params() {
        let yaml = "- name: nginx\n- enable: true\n- require:\n  - pkg: nginx";
        let val: serde_yaml::Value = serde_yaml::from_str(yaml).unwrap();
        let flat = flatten_salt_params(&val);
        assert_eq!(get_param_str(&flat, "name"), Some("nginx"));
        assert_eq!(get_param_bool(&flat, "enable"), Some(true));
    }

    #[test]
    fn test_resolve_sls_path() {
        // Can't test without filesystem, but ensure the logic compiles
        let result = resolve_sls_path(Path::new("/nonexistent"), "nginx");
        assert!(result.is_none());
    }

    #[test]
    fn test_pattern_to_host_name() {
        let mut counter = 0;
        assert_eq!(pattern_to_host_name("*", &mut counter), "all-hosts");
        assert_eq!(pattern_to_host_name("web*", &mut counter), "web");
        assert_eq!(pattern_to_host_name("db.*.prod", &mut counter), "db--prod");
    }
}
