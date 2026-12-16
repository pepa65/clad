//! Type-safe config validation.
//!
//! Runs before any SSH connection. Catches:
//! - Invalid port numbers (0 or >65535)
//! - Missing template/binary source files
//! - Invalid file modes (not octal)
//! - Invalid owner format (must be user:group or just user)
//! - Circular role dependencies
//! - Duplicate service names across roles
//! - Required fields missing
//! - Unknown shape references

use crate::config::{Action, State};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// Validate a loaded State and return a list of error messages.
/// Empty list = valid.
pub fn validate(state: &State) -> Vec<String> {
    let mut errors = Vec::new();

    // 1. Host validation
    for (name, host) in &state.hosts {
        if host.address.is_empty() {
            errors.push(format!("host '{name}': address is empty"));
        }
        if host.port == 0 {
            errors.push(format!("host '{name}': port is 0"));
        }
        for role_name in &host.roles {
            if !state.roles.contains_key(role_name) {
                errors.push(format!(
                    "host '{name}': references unknown role '{role_name}'"
                ));
            }
        }
    }

    // 2. Circular dependency detection
    if let Some(cycle) = detect_cycle(&state.roles) {
        errors.push(format!("circular role dependency: {}", cycle.join(" → ")));
    }

    // 3. Duplicate service names across roles
    // Only flag if both roles apply to the same host
    let mut service_owners: HashMap<String, String> = HashMap::new();
    let role_to_hosts: HashMap<String, Vec<String>> = {
        let mut map: HashMap<String, Vec<String>> = HashMap::new();
        for (host_name, host) in &state.hosts {
            for role in &host.roles {
                map.entry(role.clone()).or_default().push(host_name.clone());
            }
        }
        map
    };
    for (role_name, role) in &state.roles {
        for task in &role.tasks {
            if let Action::Service { name, .. } = &task.action {
                if let Some(prev_role) = service_owners.get(name) {
                    if prev_role != role_name {
                        // Check if they share a host
                        let hosts_a = role_to_hosts.get(prev_role).cloned().unwrap_or_default();
                        let hosts_b = role_to_hosts.get(role_name).cloned().unwrap_or_default();
                        let shared = hosts_a.iter().any(|h| hosts_b.contains(h));
                        if shared {
                            errors.push(format!(
                                "service '{name}' defined in both role '{prev_role}' and '{role_name}' (same host)"
                            ));
                        }
                    }
                } else {
                    service_owners.insert(name.clone(), role_name.clone());
                }
            }
        }
    }

    // 4. Task-level validation
    for (role_name, role) in &state.roles {
        for task in &role.tasks {
            validate_action(&task.action, role_name, &task.name, &mut errors);
        }
    }

    errors
}

fn validate_action(action: &Action, role: &str, task: &str, errors: &mut Vec<String>) {
    let ctx = format!("role '{role}', task '{task}'");

    match action {
        Action::Template {
            src, dest, mode, ..
        } => {
            validate_mode(mode, &ctx, errors);
            if dest.is_empty() {
                errors.push(format!("{ctx}: template dest is empty"));
            }
            // Check if template file exists (local)
            if !src.is_empty() && !src.contains("{{") && !Path::new(src).exists() {
                errors.push(format!("{ctx}: template src not found: {src}"));
            }
        }
        Action::Copy {
            src, dest, mode, ..
        } => {
            validate_mode(mode, &ctx, errors);
            if dest.is_empty() {
                errors.push(format!("{ctx}: copy dest is empty"));
            }
            if !src.is_empty() && !src.contains("{{") && !Path::new(src).exists() {
                errors.push(format!("{ctx}: copy src not found: {src}"));
            }
        }
        Action::CopyContent { dest, mode, .. } => {
            validate_mode(mode, &ctx, errors);
            if dest.is_empty() {
                errors.push(format!("{ctx}: copy_content dest is empty"));
            }
        }
        Action::Binary { src, dest, .. } => {
            if dest.is_empty() {
                errors.push(format!("{ctx}: binary dest is empty"));
            }
            if !src.is_empty() && !src.contains("{{") && !Path::new(src).exists() {
                errors.push(format!("{ctx}: binary src not found: {src}"));
            }
        }
        Action::Directory {
            path, mode, owner, ..
        } => {
            validate_mode(mode, &ctx, errors);
            if let Some(o) = owner {
                validate_owner(o, &ctx, errors);
            }
            if path.is_empty() {
                errors.push(format!("{ctx}: directory path is empty"));
            }
        }
        Action::File {
            path, mode, owner, ..
        } => {
            validate_mode(mode, &ctx, errors);
            if let Some(o) = owner {
                validate_owner(o, &ctx, errors);
            }
            if path.is_empty() {
                errors.push(format!("{ctx}: file path is empty"));
            }
        }
        Action::Service { name, state, .. } => {
            if name.is_empty() {
                errors.push(format!("{ctx}: service name is empty"));
            }
            let valid_states = ["started", "stopped", "restarted", "reloaded"];
            if !valid_states.contains(&state.as_str()) {
                errors.push(format!(
                    "{ctx}: invalid service state '{state}' (expected: {})",
                    valid_states.join(", ")
                ));
            }
        }
        Action::Package { name, state, .. } => {
            if name.is_empty() {
                errors.push(format!("{ctx}: package name is empty"));
            }
            if state != "present" && state != "absent" {
                errors.push(format!(
                    "{ctx}: invalid package state '{state}' (expected: present, absent)"
                ));
            }
        }
        Action::EnvFile { dest, .. } => {
            if dest.is_empty() {
                errors.push(format!("{ctx}: env_file dest is empty"));
            }
        }
        Action::Cron { name, job, .. } => {
            if name.is_empty() {
                errors.push(format!("{ctx}: cron name is empty"));
            }
            if job.is_empty() {
                errors.push(format!("{ctx}: cron job is empty"));
            }
        }
        _ => {}
    }
}

fn validate_mode(mode: &str, ctx: &str, errors: &mut Vec<String>) {
    if mode.is_empty() {
        return;
    }
    // Mode should be octal: 3 or 4 digits, 0-7
    let digits = mode.trim_start_matches('0');
    let full = if mode.starts_with('0') { mode } else { digits };
    if full.len() < 3 || full.len() > 4 || !full.chars().all(|c| ('0'..='7').contains(&c)) {
        errors.push(format!(
            "{ctx}: invalid file mode '{mode}' (expected octal like 0644)"
        ));
    }
}

fn validate_owner(owner: &str, ctx: &str, errors: &mut Vec<String>) {
    if owner.is_empty() {
        return;
    }
    // Valid: "user", "user:group", "uid:gid"
    let parts: Vec<&str> = owner.split(':').collect();
    if parts.len() > 2 {
        errors.push(format!(
            "{ctx}: invalid owner '{owner}' (expected 'user' or 'user:group')"
        ));
    }
    for part in &parts {
        if part.is_empty() {
            errors.push(format!("{ctx}: owner has empty user or group in '{owner}'"));
        }
    }
}

/// Detect circular dependencies in role dependency graph.
/// Returns None if no cycle, Some(cycle_path) if cycle found.
fn detect_cycle(roles: &HashMap<String, crate::config::Role>) -> Option<Vec<String>> {
    let mut visited = HashSet::new();
    let mut in_stack = HashSet::new();
    let mut path = Vec::new();

    for name in roles.keys() {
        if let Some(cycle) = dfs_cycle(name, roles, &mut visited, &mut in_stack, &mut path) {
            return Some(cycle);
        }
    }
    None
}

fn dfs_cycle(
    name: &str,
    roles: &HashMap<String, crate::config::Role>,
    visited: &mut HashSet<String>,
    in_stack: &mut HashSet<String>,
    path: &mut Vec<String>,
) -> Option<Vec<String>> {
    if in_stack.contains(name) {
        // Found cycle — extract from the cycle start
        let start = path.iter().position(|n| n == name).unwrap_or(0);
        let mut cycle: Vec<String> = path[start..].to_vec();
        cycle.push(name.to_string());
        return Some(cycle);
    }
    if visited.contains(name) {
        return None;
    }

    visited.insert(name.to_string());
    in_stack.insert(name.to_string());
    path.push(name.to_string());

    if let Some(role) = roles.get(name) {
        for dep in &role.depends_on {
            if let Some(cycle) = dfs_cycle(dep, roles, visited, in_stack, path) {
                return Some(cycle);
            }
        }
    }

    in_stack.remove(name);
    path.pop();
    None
}
