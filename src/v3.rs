//! Clad v3 format — declarative category-based configuration.
//!
//! Roles declare desired state via categories (packages, dirs, services, etc.)
//! instead of task lists. The engine expands categories into ordered tasks.
//!
//! ```yaml
//! shapes:
//!   panel_svc:
//!     binary: "{{ bin_src }}/{{ name }}"
//!     user: panel
//!     env: "/etc/panel/{{ env_suffix }}.env"
//!     after: [mariadb, panel-gateway]
//!     state: started
//!
//! roles:
//!   base:
//!     users:
//!       panel: { system: true, shell: /usr/sbin/nologin, home: /opt/panel }
//!     dirs:
//!       /opt/panel/bin: { owner: panel }
//!     packages: [nginx, curl]
//!     services:
//!       nginx: started
//!
//!   panel-services:
//!     services:
//!       panel-gateway: { shape: panel_svc, port: 3020, env_suffix: gateway }
//!     tasks:
//!       - module: command
//!         cmd: echo "escape hatch"
//! ```

use crate::config::{self, Action, BecomeConfig, Host, Role, State, Task};
use anyhow::{Context, Result};
use std::collections::HashMap;

/// Top-level v3 state file
#[derive(Debug, serde::Deserialize)]
struct V3State {
    hosts: HashMap<String, Host>,
    #[serde(default)]
    roles: HashMap<String, V3Role>,
    #[serde(default)]
    vars: HashMap<String, serde_yaml::Value>,
    #[serde(default)]
    vars_files: Vec<String>,
    #[serde(default)]
    shapes: HashMap<String, Shape>,
    #[serde(default)]
    secrets: HashMap<String, SecretSource>,
    #[serde(default)]
    include: Vec<String>,
    #[serde(default = "default_become", rename = "become")]
    become_config: BecomeConfig,
}

fn default_become() -> BecomeConfig {
    BecomeConfig {
        enabled: true,
        method: "sudo".to_string(),
        user: "root".to_string(),
    }
}

/// A shape is a reusable service template with defaults and variable slots.
#[derive(Debug, serde::Deserialize, Clone)]
struct Shape {
    #[serde(default)]
    binary: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    after: Vec<String>,
    #[serde(default = "default_started")]
    state: String,
    #[serde(default)]
    unit_template: Option<String>,
    /// Extra defaults that get merged
    #[serde(flatten)]
    extra: HashMap<String, serde_yaml::Value>,
}

/// Source for a secret value.
///
/// ```yaml
/// secrets:
///   db_password:
///     env: PANEL_DB_PASSWORD          # from environment variable
///   stripe_key:
///     env: STRIPE_SECRET_KEY
///     default: "sk_test_..."          # fallback if env not set
///   api_key:
///     file: /etc/panel/api.key        # read from local file
/// ```
#[derive(Debug, serde::Deserialize, Clone)]
struct SecretSource {
    /// Environment variable name
    #[serde(default)]
    env: Option<String>,
    /// Read from local file (first line, trimmed)
    #[serde(default)]
    file: Option<String>,
    /// Default value if source is unavailable
    #[serde(default)]
    default: Option<String>,
}

/// Resolve a secret from its source. Returns None if unavailable and no default.
fn resolve_secret(source: &SecretSource, base_dir: &std::path::Path) -> Option<String> {
    // Try env var first
    if let Some(ref env_name) = source.env {
        if let Ok(val) = std::env::var(env_name) {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }

    // Try file
    if let Some(ref file_path) = source.file {
        let path = if std::path::Path::new(file_path).is_absolute() {
            std::path::PathBuf::from(file_path)
        } else {
            base_dir.join(file_path)
        };
        if let Ok(content) = std::fs::read_to_string(&path) {
            let trimmed = content.lines().next().unwrap_or("").trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }

    // Fallback to default
    source.default.clone()
}

fn default_started() -> String {
    "started".to_string()
}

/// A v3 role — declarative categories + optional escape hatch tasks.
#[derive(Debug, serde::Deserialize, Default)]
struct V3Role {
    #[serde(default)]
    depends_on: Vec<String>,

    /// Tags applied to all tasks in this role
    #[serde(default)]
    tags: Vec<String>,

    // ── Categories (order: repos → packages → users → groups → dirs →
    //    files → templates → env_files → binaries → services → crons →
    //    sysctl → firewall → tasks) ──
    #[serde(default)]
    repos: HashMap<String, RepoEntry>,
    #[serde(default)]
    packages: PackageSpec,
    #[serde(default)]
    users: HashMap<String, UserEntry>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    dirs: HashMap<String, DirEntry>,
    #[serde(default)]
    files: HashMap<String, FileEntry>,
    #[serde(default)]
    templates: HashMap<String, TemplateEntry>,
    #[serde(default)]
    env_files: HashMap<String, EnvFileEntry>,
    #[serde(default)]
    binaries: HashMap<String, BinaryEntry>,
    #[serde(default)]
    services: HashMap<String, ServiceSpec>,
    #[serde(default)]
    crons: HashMap<String, CronEntry>,
    #[serde(default)]
    sysctl: HashMap<String, String>,
    #[serde(default)]
    firewall: Vec<FirewallEntry>,

    /// Escape hatch: explicit task list (processed after all categories)
    #[serde(default)]
    tasks: Vec<serde_yaml::Value>,
}

// ─── Category entry types ───────────────────────────────────────────────────

/// Packages can be a list or a map of name→state
#[derive(Debug, serde::Deserialize, Default)]
#[serde(untagged)]
enum PackageSpec {
    #[default]
    Empty,
    List(Vec<String>),
    Map(HashMap<String, String>),
}

#[derive(Debug, serde::Deserialize)]
struct UserEntry {
    #[serde(default)]
    system: bool,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    home: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum DirEntry {
    Simple(String), // just mode
    Full {
        #[serde(default)]
        owner: Option<String>,
        #[serde(default = "default_dir_mode")]
        mode: String,
        #[serde(default)]
        recurse: bool,
    },
}

fn default_dir_mode() -> String {
    "0755".to_string()
}

#[derive(Debug, serde::Deserialize)]
struct FileEntry {
    #[serde(default)]
    src: Option<String>,
    #[serde(default)]
    content: Option<String>,
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    notify: Option<String>,
}

fn default_mode() -> String {
    "0644".to_string()
}

#[derive(Debug, serde::Deserialize)]
struct TemplateEntry {
    src: String,
    #[serde(default = "default_mode")]
    mode: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    vars: HashMap<String, String>,
    #[serde(default)]
    notify: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct EnvFileEntry {
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    vars: HashMap<String, String>,
    #[serde(default)]
    from: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct BinaryEntry {
    src: String,
    #[serde(default)]
    owner: Option<String>,
    #[serde(default)]
    notify: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct RepoEntry {
    repo: String,
    #[serde(default)]
    key_url: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct CronEntry {
    job: String,
    #[serde(default = "default_star")]
    minute: String,
    #[serde(default = "default_star")]
    hour: String,
    #[serde(default = "default_star")]
    day: String,
    #[serde(default = "default_star")]
    month: String,
    #[serde(default = "default_star")]
    weekday: String,
    #[serde(default)]
    user: Option<String>,
}

fn default_star() -> String {
    "*".to_string()
}

#[derive(Debug, serde::Deserialize)]
struct FirewallEntry {
    rule: String,
    chain: String,
    #[serde(default = "default_table")]
    table: String,
}

fn default_table() -> String {
    "inet panel".to_string()
}

/// Service spec — can be a simple state string or a full service declaration.
#[derive(Debug, serde::Deserialize)]
#[serde(untagged)]
enum ServiceSpec {
    /// Simple: `nginx: started`
    Simple(String),
    /// Full declaration with optional shape, binary, etc.
    Full(ServiceEntry),
}

#[derive(Debug, serde::Deserialize)]
struct ServiceEntry {
    /// Reference to a shape defined in top-level `shapes:`
    #[serde(default)]
    shape: Option<String>,
    #[serde(default)]
    binary: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    env: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    after: Vec<String>,
    #[serde(default = "default_started")]
    state: String,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default)]
    notify: Option<String>,
    #[serde(default)]
    unit_template: Option<String>,
    /// Extra fields from shape interpolation
    #[serde(flatten)]
    extra: HashMap<String, serde_yaml::Value>,
}

fn default_true() -> bool {
    true
}

// ─── Expansion: v3 categories → Task list ───────────────────────────────────

/// Load a v3 format file and convert to the standard State.
pub fn load_v3(path: &str) -> Result<State> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read v3 config: {path}"))?;

    let mut v3: V3State =
        serde_yaml::from_str(&content).context("Failed to parse v3 YAML config")?;

    let base_dir = std::path::Path::new(path)
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf();

    // Resolve secrets into vars
    for (name, source) in &v3.secrets {
        if let Some(value) = resolve_secret(source, &base_dir) {
            v3.vars
                .insert(name.clone(), serde_yaml::Value::String(value));
        }
    }

    let mut roles = HashMap::new();
    for (role_name, v3_role) in &v3.roles {
        let mut tasks = expand_role(v3_role, &v3.shapes, &v3.vars)?;
        // Propagate role-level tags to all generated tasks
        if !v3_role.tags.is_empty() {
            for task in &mut tasks {
                for tag in &v3_role.tags {
                    if !task.tags.contains(tag) {
                        task.tags.push(tag.clone());
                    }
                }
            }
        }
        roles.insert(
            role_name.clone(),
            Role {
                tasks,
                depends_on: v3_role.depends_on.clone(),
            },
        );
    }

    // Resolve includes — load additional v3 files and merge their roles
    for inc in &v3.include {
        let inc_path = base_dir.join(inc);
        let inc_str = inc_path.to_string_lossy();

        let inc_content = match std::fs::read_to_string(&inc_path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Failed to read include '{inc}': {e}");
                continue;
            }
        };

        // Try parsing as a v3 file (with roles:, packages:, etc.)
        match serde_yaml::from_str::<V3State>(&inc_content) {
            Ok(inc_v3) => {
                for (role_name, v3_role) in &inc_v3.roles {
                    if !roles.contains_key(role_name) {
                        match expand_role(v3_role, &v3.shapes, &v3.vars) {
                            Ok(tasks) => {
                                roles.insert(
                                    role_name.clone(),
                                    Role {
                                        tasks,
                                        depends_on: v3_role.depends_on.clone(),
                                    },
                                );
                            }
                            Err(e) => tracing::warn!(
                                "Failed to expand role '{role_name}' from {inc}: {e}"
                            ),
                        }
                    }
                }
            }
            Err(_) => {
                // Try parsing as a single role file (just the role content, no hosts/roles wrapper)
                match serde_yaml::from_str::<V3Role>(&inc_content) {
                    Ok(v3_role) => {
                        // Derive role name from filename
                        let role_name = inc_path
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("unknown")
                            .to_string();
                        if !roles.contains_key(&role_name) {
                            match expand_role(&v3_role, &v3.shapes, &v3.vars) {
                                Ok(tasks) => {
                                    roles.insert(
                                        role_name,
                                        Role {
                                            tasks,
                                            depends_on: v3_role.depends_on.clone(),
                                        },
                                    );
                                }
                                Err(e) => tracing::warn!("Failed to expand role from {inc}: {e}"),
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Failed to parse include '{inc}': {e}");
                    }
                }
            }
        }
    }

    Ok(State {
        hosts: v3.hosts,
        roles,
        vars: v3.vars,
        vars_files: v3.vars_files,
        include: Vec::new(), // already resolved
        become_config: v3.become_config,
    })
}

/// Expand a v3 role's categories into an ordered task list.
fn expand_role(
    role: &V3Role,
    shapes: &HashMap<String, Shape>,
    _vars: &HashMap<String, serde_yaml::Value>,
) -> Result<Vec<Task>> {
    let mut tasks = Vec::new();

    // 1. Repos
    for (name, repo) in &role.repos {
        tasks.push(make_task(
            &format!("Add repo: {name}"),
            Action::AptRepo {
                repo: repo.repo.clone(),
                key_url: repo.key_url.clone(),
                filename: name.clone(),
                state: "present".to_string(),
            },
        ));
    }

    // 2. Packages
    match &role.packages {
        PackageSpec::Empty => {}
        PackageSpec::List(pkgs) => {
            for pkg in pkgs {
                tasks.push(make_task(
                    &format!("Install {pkg}"),
                    Action::Package {
                        name: pkg.clone(),
                        state: "present".to_string(),
                    },
                ));
            }
        }
        PackageSpec::Map(map) => {
            for (pkg, state) in map {
                tasks.push(make_task(
                    &format!("Package {pkg}: {state}"),
                    Action::Package {
                        name: pkg.clone(),
                        state: state.clone(),
                    },
                ));
            }
        }
    }

    // 3. Users
    for (name, user) in &role.users {
        tasks.push(make_task(
            &format!("Create user: {name}"),
            Action::User {
                name: name.clone(),
                system: user.system,
                shell: user.shell.clone(),
                home: user.home.clone(),
                groups: user.groups.clone(),
                state: "present".to_string(),
            },
        ));
    }

    // 4. Groups
    for name in &role.groups {
        tasks.push(make_task(
            &format!("Create group: {name}"),
            Action::Group {
                name: name.clone(),
                system: false,
                state: "present".to_string(),
            },
        ));
    }

    // 5. Dirs
    for (path, entry) in &role.dirs {
        let (owner, mode, recurse) = match entry {
            DirEntry::Simple(m) => (None, m.clone(), false),
            DirEntry::Full {
                owner,
                mode,
                recurse,
            } => (owner.clone(), mode.clone(), *recurse),
        };
        tasks.push(make_task(
            &format!("Create dir: {path}"),
            Action::Directory {
                path: path.clone(),
                owner,
                mode,
                state: "present".to_string(),
                recurse,
            },
        ));
    }

    // 6. Files (copy or copy_content)
    for (dest, file) in &role.files {
        if let Some(ref content) = file.content {
            let mut task = make_task(
                &format!("Write: {dest}"),
                Action::CopyContent {
                    dest: dest.clone(),
                    content: content.clone(),
                    mode: file.mode.clone(),
                    owner: file.owner.clone(),
                },
            );
            task.notify = file.notify.clone();
            tasks.push(task);
        } else if let Some(ref src) = file.src {
            let mut task = make_task(
                &format!("Copy: {dest}"),
                Action::Copy {
                    src: src.clone(),
                    dest: dest.clone(),
                    mode: file.mode.clone(),
                    owner: file.owner.clone(),
                },
            );
            task.notify = file.notify.clone();
            tasks.push(task);
        }
    }

    // 7. Templates
    for (dest, tpl) in &role.templates {
        let mut task = make_task(
            &format!("Template: {dest}"),
            Action::Template {
                src: tpl.src.clone(),
                dest: dest.clone(),
                vars: tpl.vars.clone(),
                mode: tpl.mode.clone(),
                owner: tpl.owner.clone(),
            },
        );
        task.notify = tpl.notify.clone();
        tasks.push(task);
    }

    // 8. Env files
    for (dest, ef) in &role.env_files {
        tasks.push(make_task(
            &format!("Env file: {dest}"),
            Action::EnvFile {
                dest: dest.clone(),
                vars: ef.vars.clone(),
                from: ef.from.clone(),
                replace: HashMap::new(),
                owner: ef.owner.clone(),
            },
        ));
    }

    // 9. Binaries
    for (dest, bin) in &role.binaries {
        let mut task = make_task(
            &format!("Deploy binary: {dest}"),
            Action::Binary {
                src: bin.src.clone(),
                dest: dest.clone(),
                owner: bin.owner.clone(),
            },
        );
        task.notify = bin.notify.clone();
        tasks.push(task);
    }

    // 10. Services (with shape expansion)
    for (name, spec) in &role.services {
        let svc_tasks = expand_service(name, spec, shapes)?;
        tasks.extend(svc_tasks);
    }

    // 11. Crons
    for (name, cron) in &role.crons {
        tasks.push(make_task(
            &format!("Cron: {name}"),
            Action::Cron {
                name: name.clone(),
                job: cron.job.clone(),
                minute: cron.minute.clone(),
                hour: cron.hour.clone(),
                day: cron.day.clone(),
                month: cron.month.clone(),
                weekday: cron.weekday.clone(),
                user: cron.user.clone(),
                state: "present".to_string(),
            },
        ));
    }

    // 12. Sysctl
    for (key, value) in &role.sysctl {
        tasks.push(make_task(
            &format!("Sysctl: {key}"),
            Action::Sysctl {
                key: key.clone(),
                value: value.clone(),
                reload: true,
            },
        ));
    }

    // 13. Firewall
    for fw in &role.firewall {
        tasks.push(make_task(
            &format!("Firewall: {}", fw.rule),
            Action::Firewall {
                rule: fw.rule.clone(),
                chain: fw.chain.clone(),
                table: fw.table.clone(),
                state: "present".to_string(),
            },
        ));
    }

    // 14. Escape hatch: explicit tasks (parsed as v1 Clad format)
    for task_val in &role.tasks {
        // Try parsing as Clad or Ansible format
        match serde_yaml::from_value::<config::RawTaskPub>(task_val.clone()) {
            Ok(raw) => match raw.expand_pub() {
                Ok(expanded) => tasks.extend(expanded),
                Err(e) => tracing::warn!("Skipping malformed escape-hatch task: {e}"),
            },
            Err(e) => tracing::warn!("Skipping unparseable escape-hatch task: {e}"),
        }
    }

    Ok(tasks)
}

/// Expand a service spec into tasks (binary deploy + systemd unit + ensure running).
fn expand_service(
    name: &str,
    spec: &ServiceSpec,
    shapes: &HashMap<String, Shape>,
) -> Result<Vec<Task>> {
    match spec {
        ServiceSpec::Simple(state) => {
            // Simple: just ensure the service is in the desired state
            Ok(vec![make_task(
                &format!("Service: {name}"),
                Action::Service {
                    name: name.to_string(),
                    state: state.clone(),
                    enabled: true,
                },
            )])
        }
        ServiceSpec::Full(entry) => {
            let mut tasks = Vec::new();

            // Resolve shape defaults
            let (binary, user, env, after, state, unit_tpl) =
                if let Some(ref shape_name) = entry.shape {
                    let shape = shapes
                        .get(shape_name)
                        .ok_or_else(|| anyhow::anyhow!("Unknown shape: {shape_name}"))?;

                    let binary = entry
                        .binary
                        .clone()
                        .or_else(|| shape.binary.clone())
                        .map(|b| interpolate(&b, name, entry));
                    let user = entry.user.clone().or_else(|| shape.user.clone());
                    let env = entry
                        .env
                        .clone()
                        .or_else(|| shape.env.clone())
                        .map(|e| interpolate(&e, name, entry));
                    let after = if entry.after.is_empty() {
                        shape.after.clone()
                    } else {
                        entry.after.clone()
                    };
                    let state = if entry.state == "started" && shape.state != "started" {
                        shape.state.clone()
                    } else {
                        entry.state.clone()
                    };
                    let unit_tpl = entry
                        .unit_template
                        .clone()
                        .or_else(|| shape.unit_template.clone());

                    (binary, user, env, after, state, unit_tpl)
                } else {
                    (
                        entry.binary.clone(),
                        entry.user.clone(),
                        entry.env.clone(),
                        entry.after.clone(),
                        entry.state.clone(),
                        entry.unit_template.clone(),
                    )
                };

            // Step 1: Deploy binary (if specified)
            if let Some(ref bin_src) = binary {
                let dest = format!("/opt/panel/bin/{name}");
                let owner = user.as_ref().map(|u| format!("{u}:{u}"));
                tasks.push(Task {
                    name: format!("Deploy {name} binary"),
                    action: Action::Binary {
                        src: bin_src.clone(),
                        dest,
                        owner,
                    },
                    notify: Some(name.to_string()),
                    ..default_task()
                });
            }

            // Step 2: Generate systemd unit (if we have enough info)
            if binary.is_some() || unit_tpl.is_some() {
                let unit_path = format!("/etc/systemd/system/{name}.service");
                let port_str = entry.port.map(|p| p.to_string()).unwrap_or_default();
                let after_str = after
                    .iter()
                    .map(|a| {
                        if a.ends_with(".service") {
                            a.clone()
                        } else {
                            format!("{a}.service")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ");

                let env_suffix = entry
                    .extra
                    .get("env_suffix")
                    .and_then(|v| v.as_str())
                    .unwrap_or(name);

                if let Some(ref tpl) = unit_tpl {
                    // Use the specified template
                    let mut vars = HashMap::new();
                    vars.insert("service_name".to_string(), name.to_string());
                    vars.insert("port".to_string(), port_str);
                    vars.insert("after".to_string(), after_str);
                    vars.insert("env_suffix".to_string(), env_suffix.to_string());
                    if let Some(ref u) = user {
                        vars.insert("user".to_string(), u.clone());
                    }

                    tasks.push(Task {
                        name: format!("{name} systemd unit"),
                        action: Action::Template {
                            src: tpl.clone(),
                            dest: unit_path,
                            vars,
                            mode: "0644".to_string(),
                            owner: None,
                        },
                        notify: Some(name.to_string()),
                        ..default_task()
                    });
                } else {
                    // Auto-generate unit content
                    let bin_path = format!("/opt/panel/bin/{name}");
                    let run_user = user.as_deref().unwrap_or("root");
                    let env_line = env
                        .as_ref()
                        .map(|e| format!("EnvironmentFile={e}"))
                        .unwrap_or_default();

                    let unit = format!(
                        "[Unit]\n\
                         Description={name}\n\
                         After=network.target {after_str}\n\n\
                         [Service]\n\
                         Type=simple\n\
                         User={run_user}\n\
                         Group={run_user}\n\
                         ExecStart={bin_path}\n\
                         {env_line}\n\
                         Restart=on-failure\n\
                         RestartSec=3s\n\n\
                         [Install]\n\
                         WantedBy=multi-user.target\n"
                    );

                    tasks.push(Task {
                        name: format!("{name} systemd unit"),
                        action: Action::CopyContent {
                            dest: unit_path,
                            content: unit,
                            mode: "0644".to_string(),
                            owner: None,
                        },
                        notify: Some(name.to_string()),
                        ..default_task()
                    });
                }
            }

            // Step 3: Ensure service state
            tasks.push(make_task(
                &format!("Ensure {name}: {state}"),
                Action::Service {
                    name: name.to_string(),
                    state,
                    enabled: entry.enabled,
                },
            ));

            Ok(tasks)
        }
    }
}

/// Simple variable interpolation: replace {{ name }}, {{ port }}, {{ env_suffix }}
fn interpolate(template: &str, name: &str, entry: &ServiceEntry) -> String {
    let mut result = template
        .replace("{{ name }}", name)
        .replace("{{name}}", name);

    if let Some(port) = entry.port {
        result = result
            .replace("{{ port }}", &port.to_string())
            .replace("{{port}}", &port.to_string());
    }

    if let Some(ref env_suffix) = entry.extra.get("env_suffix").and_then(|v| v.as_str()) {
        result = result
            .replace("{{ env_suffix }}", env_suffix)
            .replace("{{env_suffix}}", env_suffix);
    }

    // Generic extra field interpolation
    for (k, v) in &entry.extra {
        if let Some(s) = v.as_str() {
            result = result
                .replace(&format!("{{{{ {k} }}}}"), s)
                .replace(&format!("{{{{{k}}}}}"), s);
        }
    }

    result
}

fn make_task(name: &str, action: Action) -> Task {
    Task {
        name: name.to_string(),
        action,
        ..default_task()
    }
}

fn default_task() -> Task {
    Task {
        name: String::new(),
        action: Action::Package {
            name: String::new(),
            state: String::new(),
        },
        when: None,
        when_expr: None,
        notify: None,
        tags: Vec::new(),
        loop_items: Vec::new(),
        register: None,
        retries: 0,
        retry_delay: 3,
        become_override: None,
        delegate_to: None,
    }
}

/// Detect if a YAML string is v3 format.
/// v3 has `roles:` where at least one role has category keys (packages, dirs, services, etc.)
/// rather than `tasks:` with `module:` entries.
pub fn is_v3_format(content: &str) -> bool {
    // Quick heuristic: v3 files have roles with category keys
    let v3_categories = [
        "packages:",
        "services:",
        "dirs:",
        "users:",
        "templates:",
        "env_files:",
        "binaries:",
        "sysctl:",
        "firewall:",
        "crons:",
        "shapes:",
    ];
    let has_roles = content.contains("roles:");
    let has_category = v3_categories.iter().any(|c| content.contains(c));
    let has_module = content.contains("module:");

    has_roles && has_category && !has_module
}
