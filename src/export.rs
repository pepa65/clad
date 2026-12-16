//! Export engine — converts internal State to Clad YAML files.
//!
//! Used by `clad import` to convert Ansible roles into Clad format.
//! Detects repeated patterns and generates shapes automatically.

use crate::config::{Action, State, Task};
use anyhow::Result;
use std::collections::HashMap;
use std::path::Path;

/// Export result with conversion stats.
pub struct ExportResult {
    /// Number of tasks converted automatically
    pub converted: usize,
    /// Tasks that need manual fixup (with reasons)
    pub manual: Vec<(String, String)>,
    /// Shapes that were auto-detected
    pub shapes_detected: Vec<String>,
}

/// Export a State to Clad YAML files in the output directory.
///
/// Output structure:
/// ```text
/// out_dir/
///   clad.yml       # main file with hosts, vars, shapes, includes
///   roles/
///     common.yml    # each role as a separate file
///     mariadb.yml
///     ...
/// ```
pub fn export(state: &State, out_dir: &str) -> Result<ExportResult> {
    let out = Path::new(out_dir);
    std::fs::create_dir_all(out.join("roles"))?;

    let mut result = ExportResult {
        converted: 0,
        manual: Vec::new(),
        shapes_detected: Vec::new(),
    };

    // Detect shapes from repeated service patterns
    let shapes = detect_shapes(state);

    // Export each role
    let mut role_files = Vec::new();
    for (role_name, role) in &state.roles {
        let role_yaml = export_role(role_name, &role.tasks, &shapes, &mut result);
        let role_path = out.join("roles").join(format!("{role_name}.yml"));
        std::fs::write(&role_path, &role_yaml)?;
        role_files.push(role_name.clone());
    }

    // Export main clad.yml
    let main_yaml = export_main(state, &shapes, &role_files);
    std::fs::write(out.join("clad.yml"), &main_yaml)?;

    result.shapes_detected = shapes.keys().cloned().collect();

    // Generate MIGRATION.md
    let migration = generate_migration_report(&result, &role_files);
    std::fs::write(out.join("MIGRATION.md"), &migration)?;

    Ok(result)
}

/// Auto-detect shapes from repeated service patterns.
/// If 3+ services share the same binary source pattern, unit template, and user,
/// they become a shape.
fn detect_shapes(state: &State) -> HashMap<String, ShapeInfo> {
    let mut shapes: HashMap<String, ShapeInfo> = HashMap::new();

    // Scan all roles for binary+service patterns
    let mut service_patterns: HashMap<String, Vec<ServiceInfo>> = HashMap::new();

    for (_role_name, role) in &state.roles {
        let mut i = 0;
        while i < role.tasks.len() {
            if let Action::Binary { src, dest, owner } = &role.tasks[i].action {
                // Look ahead for a matching service task
                let svc_name = Path::new(dest)
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or("")
                    .to_string();

                let mut port = None;
                let mut env_suffix = None;

                // Look for service enable/start within next 3 tasks
                for j in (i + 1)..std::cmp::min(i + 4, role.tasks.len()) {
                    if let Action::Service { name, .. } = &role.tasks[j].action {
                        if name == &svc_name {
                            break;
                        }
                    }
                    if let Action::Template { vars, .. } = &role.tasks[j].action {
                        port = vars.get("port").and_then(|p| p.parse().ok());
                        env_suffix = vars.get("env_suffix").cloned();
                    }
                }

                // Extract the pattern (binary source prefix)
                let src_prefix = src
                    .rsplit_once('/')
                    .map(|(prefix, _)| prefix.to_string())
                    .unwrap_or_default();

                let pattern_key = format!("{}|{}", src_prefix, owner.as_deref().unwrap_or(""));
                service_patterns
                    .entry(pattern_key)
                    .or_default()
                    .push(ServiceInfo {
                        name: svc_name,
                        binary_src_prefix: src_prefix,
                        user: owner
                            .as_ref()
                            .map(|o| o.split(':').next().unwrap_or("").to_string()),
                        port,
                        env_suffix,
                    });
            }
            i += 1;
        }
    }

    // Create shapes for patterns with 3+ services
    for (pattern_key, services) in &service_patterns {
        if services.len() >= 3 {
            let first = &services[0];
            let shape_name = if first.binary_src_prefix.contains("panel") {
                "panel_svc".to_string()
            } else {
                "rust_service".to_string()
            };

            shapes.insert(
                shape_name,
                ShapeInfo {
                    binary_prefix: first.binary_src_prefix.clone(),
                    user: first.user.clone(),
                    services: services.clone(),
                },
            );
        }
    }

    shapes
}

#[derive(Debug, Clone)]
struct ServiceInfo {
    name: String,
    binary_src_prefix: String,
    user: Option<String>,
    port: Option<u16>,
    env_suffix: Option<String>,
}

#[derive(Debug)]
struct ShapeInfo {
    binary_prefix: String,
    user: Option<String>,
    services: Vec<ServiceInfo>,
}

/// Export a single role to Clad YAML.
fn export_role(
    role_name: &str,
    tasks: &[Task],
    shapes: &HashMap<String, ShapeInfo>,
    result: &mut ExportResult,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Role: {role_name}\n\n"));

    // Categorize tasks
    let mut packages: Vec<String> = Vec::new();
    let mut dirs: Vec<(String, Option<String>, String)> = Vec::new(); // path, owner, mode
    let mut users: Vec<(String, &Task)> = Vec::new();
    let mut services_simple: Vec<(String, String, bool)> = Vec::new(); // name, state, enabled
    let mut shaped_services: Vec<&ServiceInfo> = Vec::new();
    let mut templates: Vec<&Task> = Vec::new();
    let mut files: Vec<&Task> = Vec::new();
    let mut env_files: Vec<&Task> = Vec::new();
    let mut crons: Vec<&Task> = Vec::new();
    let mut sysctl: Vec<(String, String)> = Vec::new();
    let mut uncategorized: Vec<&Task> = Vec::new();

    // Check which services are shape-matched
    let shape_service_names: Vec<String> = shapes
        .values()
        .flat_map(|s| s.services.iter().map(|si| si.name.clone()))
        .collect();

    for task in tasks {
        match &task.action {
            Action::Package { name, state } if state == "present" => {
                packages.push(name.clone());
                result.converted += 1;
            }
            Action::Directory {
                path, owner, mode, ..
            } => {
                if has_template_vars(path) || owner.as_ref().map_or(false, |o| has_template_vars(o))
                {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "Directory path contains template variables".to_string(),
                    ));
                } else {
                    dirs.push((path.clone(), owner.clone(), mode.clone()));
                    result.converted += 1;
                }
            }
            Action::User {
                name, shell, home, ..
            } => {
                let has_tpl = has_template_vars(name)
                    || shell.as_ref().map_or(false, |s| has_template_vars(s))
                    || home.as_ref().map_or(false, |h| has_template_vars(h));
                if has_tpl {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "User fields contain template variables".to_string(),
                    ));
                } else {
                    users.push((task.name.clone(), task));
                    result.converted += 1;
                }
            }
            Action::Service {
                name,
                state,
                enabled,
            } => {
                if has_template_vars(name) {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "Service name contains template variables".to_string(),
                    ));
                } else if shape_service_names.contains(name) {
                    result.converted += 1;
                } else {
                    services_simple.push((name.clone(), state.clone(), *enabled));
                    result.converted += 1;
                }
            }
            Action::Binary { dest, .. } => {
                let svc_name = Path::new(dest)
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or("");
                if shape_service_names.contains(&svc_name.to_string()) {
                    result.converted += 1; // handled by shape
                } else {
                    uncategorized.push(task);
                    result.converted += 1;
                }
            }
            Action::Template { dest, src, .. } => {
                if task
                    .notify
                    .as_ref()
                    .map_or(false, |n| shape_service_names.contains(n))
                {
                    result.converted += 1;
                } else if has_template_vars(dest) || has_template_vars(src) {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "Template path contains template variables".to_string(),
                    ));
                } else {
                    templates.push(task);
                    result.converted += 1;
                }
            }
            Action::Copy { dest, src, .. } => {
                if has_template_vars(dest) || has_template_vars(src) {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "File path contains template variables".to_string(),
                    ));
                } else {
                    files.push(task);
                    result.converted += 1;
                }
            }
            Action::CopyContent { dest, .. } => {
                if has_template_vars(dest) {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "File path contains template variables".to_string(),
                    ));
                } else {
                    files.push(task);
                    result.converted += 1;
                }
            }
            Action::EnvFile { .. } => {
                env_files.push(task);
                result.converted += 1;
            }
            Action::Cron { .. } => {
                crons.push(task);
                result.converted += 1;
            }
            Action::Sysctl { key, value, .. } => {
                if has_template_vars(key) || has_template_vars(value) {
                    uncategorized.push(task);
                    result.manual.push((
                        task.name.clone(),
                        "Sysctl contains template variables".to_string(),
                    ));
                } else {
                    sysctl.push((key.clone(), value.clone()));
                    result.converted += 1;
                }
            }
            Action::Command { cmd, .. } => {
                result.manual.push((
                    task.name.clone(),
                    format!("Command task needs manual review: {}", truncate(cmd, 60)),
                ));
                uncategorized.push(task);
            }
            Action::Stat { .. } | Action::Find { .. } => {
                // stat/find + register chains need manual review
                if task.register.is_some() {
                    result.manual.push((
                        task.name.clone(),
                        "stat/find + register chain — rewrite with tasks: escape hatch".to_string(),
                    ));
                }
                result.converted += 1;
            }
            Action::IncludeTasks { file } => {
                result.manual.push((
                    task.name.clone(),
                    format!("include_tasks '{file}' — tasks were inlined during import"),
                ));
                result.converted += 1;
            }
            _ => {
                uncategorized.push(task);
                result.converted += 1;
            }
        }
    }

    // Write categories

    // Users
    if !users.is_empty() {
        out.push_str("users:\n");
        for (_, task) in &users {
            if let Action::User {
                name,
                system,
                shell,
                home,
                groups,
                ..
            } = &task.action
            {
                out.push_str(&format!("  {name}:"));
                let mut props = Vec::new();
                if *system {
                    props.push("system: true".to_string());
                }
                if let Some(s) = shell {
                    props.push(format!("shell: {s}"));
                }
                if let Some(h) = home {
                    props.push(format!("home: {h}"));
                }
                if !groups.is_empty() {
                    props.push(format!("groups: [{}]", groups.join(", ")));
                }
                if props.is_empty() {
                    out.push_str(" {}\n");
                } else {
                    out.push_str(&format!(" {{ {} }}\n", props.join(", ")));
                }
            }
        }
        out.push('\n');
    }

    // Packages
    if !packages.is_empty() {
        if packages.len() == 1 {
            out.push_str(&format!("packages: [{}]\n\n", packages[0]));
        } else {
            out.push_str("packages:\n");
            for pkg in &packages {
                out.push_str(&format!("  - {pkg}\n"));
            }
            out.push('\n');
        }
    }

    // Dirs
    if !dirs.is_empty() {
        out.push_str("dirs:\n");
        for (path, owner, mode) in &dirs {
            let mut props = Vec::new();
            if let Some(o) = owner {
                props.push(format!("owner: \"{o}\""));
            }
            if mode != "0755" {
                props.push(format!("mode: \"{mode}\""));
            }
            if props.is_empty() {
                out.push_str(&format!("  {path}: {{}}\n"));
            } else {
                out.push_str(&format!("  {path}: {{ {} }}\n", props.join(", ")));
            }
        }
        out.push('\n');
    }

    // Env files
    if !env_files.is_empty() {
        out.push_str("env_files:\n");
        for task in &env_files {
            if let Action::EnvFile {
                dest, vars, owner, ..
            } = &task.action
            {
                out.push_str(&format!("  {dest}:\n"));
                if let Some(o) = owner {
                    out.push_str(&format!("    owner: \"{o}\"\n"));
                }
                if !vars.is_empty() {
                    out.push_str("    vars:\n");
                    for (k, v) in vars {
                        out.push_str(&format!("      {k}: \"{v}\"\n"));
                    }
                }
            }
        }
        out.push('\n');
    }

    // Templates
    if !templates.is_empty() {
        out.push_str("templates:\n");
        for task in &templates {
            if let Action::Template {
                src,
                dest,
                mode,
                owner,
                ..
            } = &task.action
            {
                out.push_str(&format!("  {dest}:\n"));
                out.push_str(&format!("    src: {src}\n"));
                if mode != "0644" {
                    out.push_str(&format!("    mode: \"{mode}\"\n"));
                }
                if let Some(o) = owner {
                    out.push_str(&format!("    owner: \"{o}\"\n"));
                }
                if let Some(ref n) = task.notify {
                    out.push_str(&format!("    notify: {n}\n"));
                }
            }
        }
        out.push('\n');
    }

    // Files
    if !files.is_empty() {
        out.push_str("files:\n");
        for task in &files {
            match &task.action {
                Action::Copy {
                    src,
                    dest,
                    mode,
                    owner,
                } => {
                    out.push_str(&format!("  {dest}:\n"));
                    out.push_str(&format!("    src: {src}\n"));
                    if mode != "0644" {
                        out.push_str(&format!("    mode: \"{mode}\"\n"));
                    }
                    if let Some(o) = owner {
                        out.push_str(&format!("    owner: \"{o}\"\n"));
                    }
                }
                Action::CopyContent {
                    dest,
                    content,
                    mode,
                    owner,
                } => {
                    out.push_str(&format!("  {dest}:\n"));
                    out.push_str(&format!("    content: |\n"));
                    for line in content.lines() {
                        out.push_str(&format!("      {line}\n"));
                    }
                    if mode != "0644" {
                        out.push_str(&format!("    mode: \"{mode}\"\n"));
                    }
                    if let Some(o) = owner {
                        out.push_str(&format!("    owner: \"{o}\"\n"));
                    }
                }
                _ => {}
            }
            if let Some(ref n) = task.notify {
                out.push_str(&format!("    notify: {n}\n"));
            }
        }
        out.push('\n');
    }

    // Services (simple)
    if !services_simple.is_empty() || !shaped_services.is_empty() {
        out.push_str("services:\n");
        for (name, state, _enabled) in &services_simple {
            out.push_str(&format!("  {name}: {state}\n"));
        }
    }

    // Shaped services — find matching shape and emit one-liners
    for (shape_name, shape_info) in shapes {
        for svc in &shape_info.services {
            let mut props = vec![format!("shape: {shape_name}")];
            if let Some(port) = svc.port {
                props.push(format!("port: {port}"));
            }
            if let Some(ref es) = svc.env_suffix {
                props.push(format!("env_suffix: {es}"));
            }
            out.push_str(&format!("  {}: {{ {} }}\n", svc.name, props.join(", ")));
        }
    }

    if !services_simple.is_empty() || shapes.values().any(|s| !s.services.is_empty()) {
        out.push('\n');
    }

    // Sysctl
    if !sysctl.is_empty() {
        out.push_str("sysctl:\n");
        for (key, value) in &sysctl {
            out.push_str(&format!("  {key}: \"{value}\"\n"));
        }
        out.push('\n');
    }

    // Crons
    if !crons.is_empty() {
        out.push_str("crons:\n");
        for task in &crons {
            if let Action::Cron {
                name,
                job,
                minute,
                hour,
                ..
            } = &task.action
            {
                out.push_str(&format!("  {name}:\n"));
                out.push_str(&format!("    job: {job}\n"));
                if hour != "*" {
                    out.push_str(&format!("    hour: \"{hour}\"\n"));
                }
                if minute != "*" {
                    out.push_str(&format!("    minute: \"{minute}\"\n"));
                }
            }
        }
        out.push('\n');
    }

    // Uncategorized → tasks: escape hatch
    if !uncategorized.is_empty() {
        out.push_str("# Escape hatch: tasks that couldn't be categorized automatically\n");
        out.push_str("tasks:\n");
        for task in &uncategorized {
            out.push_str(&format!("  # {}\n", task.name));
            match &task.action {
                Action::Command { cmd, unless, .. } => {
                    out.push_str(&format!("  - name: {}\n", task.name));
                    write_yaml_command_string(&mut out, "command", cmd, 4);
                    if let Some(u) = unless {
                        write_yaml_command_string(&mut out, "unless", u, 4);
                    }
                }
                Action::Binary { src, dest, owner } => {
                    out.push_str(&format!("  - name: {}\n", task.name));
                    out.push_str(&format!("    binary:\n"));
                    out.push_str(&format!("      src: {src}\n"));
                    out.push_str(&format!("      dest: {dest}\n"));
                    if let Some(o) = owner {
                        out.push_str(&format!("      owner: \"{o}\"\n"));
                    }
                }
                _ => {
                    out.push_str(&format!("  # TODO: manually convert this task\n"));
                }
            }
        }
        out.push('\n');
    }

    out
}

/// Export the main clad.yml with hosts, vars, shapes, and role includes.
fn export_main(
    state: &State,
    shapes: &HashMap<String, ShapeInfo>,
    role_files: &[String],
) -> String {
    let mut out = String::new();
    out.push_str("# Clad configuration — generated by clad import\n\n");

    // Hosts
    out.push_str("hosts:\n");
    for (name, host) in &state.hosts {
        out.push_str(&format!("  {name}:\n"));
        out.push_str(&format!("    address: \"{}\"\n", host.address));
        out.push_str(&format!("    user: {}\n", host.user));
        if host.port != 22 {
            out.push_str(&format!("    port: {}\n", host.port));
        }
        out.push_str("    roles:\n");
        for role in &host.roles {
            out.push_str(&format!("      - {role}\n"));
        }
    }
    out.push('\n');

    // Vars
    if !state.vars.is_empty() {
        out.push_str("vars:\n");
        for (k, v) in &state.vars {
            write_yaml_value(&mut out, k, v, 2);
        }
        out.push('\n');
    }

    // Shapes
    if !shapes.is_empty() {
        out.push_str("shapes:\n");
        for (name, info) in shapes {
            out.push_str(&format!("  {name}:\n"));
            out.push_str(&format!(
                "    binary: \"{}/{{{{ name }}}}\"\n",
                info.binary_prefix
            ));
            if let Some(ref user) = info.user {
                out.push_str(&format!("    user: {user}\n"));
            }
            out.push_str("    state: started\n");
        }
        out.push('\n');
    }

    // Include role files
    out.push_str("include:\n");
    for role in role_files {
        out.push_str(&format!("  - roles/{role}.yml\n"));
    }

    out
}

/// Generate the MIGRATION.md report.
fn generate_migration_report(result: &ExportResult, role_files: &[String]) -> String {
    let mut out = String::new();
    out.push_str("# Migration Report\n\n");
    out.push_str(&format!("Generated by `clad import`\n\n"));

    out.push_str("## Summary\n\n");
    out.push_str(&format!(
        "- **{} tasks** converted automatically\n",
        result.converted
    ));
    out.push_str(&format!(
        "- **{} tasks** need manual review\n",
        result.manual.len()
    ));
    out.push_str(&format!(
        "- **{} shapes** auto-detected\n",
        result.shapes_detected.len()
    ));
    out.push_str(&format!("- **{} roles** exported\n\n", role_files.len()));

    if !result.shapes_detected.is_empty() {
        out.push_str("## Shapes Detected\n\n");
        for shape in &result.shapes_detected {
            out.push_str(&format!(
                "- `{shape}` — repeated service pattern extracted\n"
            ));
        }
        out.push('\n');
    }

    if !result.manual.is_empty() {
        out.push_str("## Tasks Needing Manual Review\n\n");
        out.push_str("| Task | Reason |\n");
        out.push_str("|------|--------|\n");
        for (task, reason) in &result.manual {
            out.push_str(&format!("| {task} | {reason} |\n"));
        }
        out.push('\n');
    }

    out.push_str("## Next Steps\n\n");
    out.push_str("1. Review the generated `clad.yml` and role files\n");
    out.push_str("2. Fix any tasks marked for manual review above\n");
    out.push_str("3. Run `clad check` to validate\n");
    out.push_str("4. Run `clad plan` to preview changes\n");
    out.push_str("5. Run `clad apply` to converge\n");

    out
}

/// Write a YAML key-value pair with proper formatting for any value type.
fn write_yaml_value(out: &mut String, key: &str, value: &serde_yaml::Value, indent: usize) {
    let pad = " ".repeat(indent);
    match value {
        serde_yaml::Value::String(s) => {
            if s.contains('\n') {
                // Multi-line strings use block scalar (literal style)
                out.push_str(&format!("{pad}{key}: |\n"));
                for line in s.lines() {
                    out.push_str(&format!("{pad}  {line}\n"));
                }
                // Preserve trailing newline if present
                if s.ends_with('\n') && !s.is_empty() {
                    // block scalar `|` already preserves the final newline
                }
            } else if s.contains('\\') || s.contains('"') {
                // Strings with backslashes or double quotes: use single-quoted YAML
                // to avoid backslash interpretation (YAML only interprets escapes in
                // double-quoted strings, not single-quoted)
                let escaped = s.replace('\'', "''");
                out.push_str(&format!("{pad}{key}: '{escaped}'\n"));
            } else if s.contains(':')
                || s.contains('#')
                || s.contains('{')
                || s.contains('}')
                || s.contains('[')
                || s.contains(']')
                || s.contains('\'')
                || s.starts_with('*')
                || s.starts_with('&')
                || s == "true"
                || s == "false"
                || s == "yes"
                || s == "no"
                || s == "null"
                || s.is_empty()
            {
                // Other special YAML characters: use single quotes
                let escaped = s.replace('\'', "''");
                out.push_str(&format!("{pad}{key}: '{escaped}'\n"));
            } else {
                out.push_str(&format!("{pad}{key}: {s}\n"));
            }
        }
        serde_yaml::Value::Number(n) => {
            out.push_str(&format!("{pad}{key}: {n}\n"));
        }
        serde_yaml::Value::Bool(b) => {
            out.push_str(&format!("{pad}{key}: {b}\n"));
        }
        serde_yaml::Value::Sequence(seq) => {
            out.push_str(&format!("{pad}{key}:\n"));
            for item in seq {
                match item {
                    serde_yaml::Value::String(s) => {
                        if s.contains('\\')
                            || s.contains('"')
                            || s.contains(':')
                            || s.contains('#')
                            || s.contains('\'')
                        {
                            let escaped = s.replace('\'', "''");
                            out.push_str(&format!("{pad}  - '{escaped}'\n"));
                        } else {
                            out.push_str(&format!("{pad}  - {s}\n"));
                        }
                    }
                    serde_yaml::Value::Mapping(m) => {
                        // Inline mapping on one line if simple
                        let simple = m.iter().all(|(_, v)| {
                            matches!(
                                v,
                                serde_yaml::Value::String(_)
                                    | serde_yaml::Value::Number(_)
                                    | serde_yaml::Value::Bool(_)
                            )
                        });
                        if simple && m.len() <= 4 {
                            let pairs: Vec<String> = m
                                .iter()
                                .filter_map(|(k, v)| {
                                    let key = k.as_str()?;
                                    let val = match v {
                                        serde_yaml::Value::String(s) => {
                                            if s.contains('\\') || s.contains('"') {
                                                let escaped = s.replace('\'', "''");
                                                format!("'{escaped}'")
                                            } else {
                                                format!("\"{s}\"")
                                            }
                                        }
                                        serde_yaml::Value::Number(n) => n.to_string(),
                                        serde_yaml::Value::Bool(b) => b.to_string(),
                                        _ => return None,
                                    };
                                    Some(format!("{key}: {val}"))
                                })
                                .collect();
                            out.push_str(&format!("{pad}  - {{ {} }}\n", pairs.join(", ")));
                        } else {
                            out.push_str(&format!("{pad}  -\n"));
                            for (mk, mv) in m {
                                if let Some(mkey) = mk.as_str() {
                                    write_yaml_value(out, mkey, mv, indent + 4);
                                }
                            }
                        }
                    }
                    _ => {
                        out.push_str(&format!("{pad}  - {}\n", yaml_value_inline(item)));
                    }
                }
            }
        }
        serde_yaml::Value::Mapping(m) => {
            out.push_str(&format!("{pad}{key}:\n"));
            for (mk, mv) in m {
                if let Some(mkey) = mk.as_str() {
                    write_yaml_value(out, mkey, mv, indent + 2);
                }
            }
        }
        serde_yaml::Value::Null => {
            out.push_str(&format!("{pad}{key}: null\n"));
        }
        _ => {
            out.push_str(&format!("{pad}{key}: null  # unsupported value type\n"));
        }
    }
}

/// Render a YAML value as an inline string (for simple list items).
fn yaml_value_inline(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => {
            if s.contains('\\') || s.contains('"') {
                // Use single quotes to avoid backslash interpretation
                let escaped = s.replace('\'', "''");
                format!("'{escaped}'")
            } else {
                format!("\"{s}\"")
            }
        }
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Null => "null".to_string(),
        _ => "null".to_string(),
    }
}

/// Write a command/string value to YAML using appropriate quoting.
/// Uses single-quoted style for strings with backslashes or double quotes,
/// block scalar for multi-line strings, and plain double-quoted otherwise.
fn write_yaml_command_string(out: &mut String, key: &str, value: &str, indent: usize) {
    let pad = " ".repeat(indent);
    if value.contains('\n') {
        // Multi-line: use block scalar
        out.push_str(&format!("{pad}{key}: |\n"));
        for line in value.lines() {
            out.push_str(&format!("{pad}  {line}\n"));
        }
    } else if value.contains('\\') || value.contains('"') {
        // Backslashes or double quotes: use single-quoted YAML string
        // (YAML does not interpret escape sequences in single-quoted strings)
        let escaped = value.replace('\'', "''");
        out.push_str(&format!("{pad}{key}: '{escaped}'\n"));
    } else {
        // Safe for double-quoted
        out.push_str(&format!("{pad}{key}: \"{value}\"\n"));
    }
}

/// Check if a string contains unresolved Jinja2/Tera template variables.
fn has_template_vars(s: &str) -> bool {
    s.contains("{{") && s.contains("}}")
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}
