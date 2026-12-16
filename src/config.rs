use anyhow::{Context, Result};
use serde::de;
use serde::{Deserialize, Deserializer};
use std::collections::HashMap;
use std::path::Path;

/// Top-level state — constructed by v3 or Ansible loaders.
#[derive(Debug, Clone)]
pub struct State {
    pub hosts: HashMap<String, Host>,
    pub roles: HashMap<String, Role>,
    pub vars: HashMap<String, serde_yaml::Value>,
    pub vars_files: Vec<String>,
    pub include: Vec<String>,
    pub become_config: BecomeConfig,
}

#[derive(Debug, Deserialize, Clone)]
pub struct BecomeConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_sudo")]
    pub method: String,
    #[serde(default = "default_root")]
    pub user: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct Host {
    pub address: String,
    #[serde(default = "default_user")]
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default = "default_key")]
    pub ssh_key: String,
    /// Roles to apply to this host
    pub roles: Vec<String>,
    /// Host-specific variables (override global vars)
    #[serde(default)]
    pub vars: HashMap<String, serde_yaml::Value>,
}

#[derive(Debug, Clone)]
pub struct Role {
    pub tasks: Vec<Task>,
    pub depends_on: Vec<String>,
}

// v1 format removed — v3 declarative format is now the default for Clad YAML.
// Ansible format is still supported via the RawTask parser below.

#[derive(Debug, Clone)]
pub struct Task {
    pub name: String,
    pub action: Action,
    /// Only run if this shell command returns exit 0 (Clad native)
    pub when: Option<String>,
    /// Only run if this Jinja2 expression evaluates to true (Ansible-style,
    /// evaluated against runtime context)
    pub when_expr: Option<String>,
    /// Service to restart/reload after change
    pub notify: Option<String>,
    /// Tags for selective execution
    pub tags: Vec<String>,
    /// Loop over items — task runs once per item with {{item}} available
    pub loop_items: Vec<serde_yaml::Value>,
    /// Store command output in this variable
    pub register: Option<String>,
    /// Retry count on failure
    pub retries: u32,
    /// Delay between retries in seconds
    pub retry_delay: u64,
    /// Don't use sudo for this task
    pub become_override: Option<bool>,
    /// Run this task on a different host (Ansible delegate_to)
    pub delegate_to: Option<String>,
}

/// Intermediate representation for deserialization — may expand to multiple Tasks
#[derive(Debug, Clone)]
pub struct RawTask {
    name: String,
    action: RawAction,
    when: Option<String>,
    when_expr: Option<String>,
    notify: Option<String>,
    tags: Vec<String>,
    loop_items: Vec<serde_yaml::Value>,
    register: Option<String>,
    retries: u32,
    retry_delay: u64,
    become_override: Option<bool>,
    delegate_to: Option<String>,
}

#[derive(Debug, Clone)]
pub enum RawAction {
    /// Single action
    Single(Action),
    /// Multiple actions (e.g. apt with list of packages)
    Multi(Vec<Action>),
    /// Skip this task (e.g. stat, debug, set_fact)
    Skip,
}

impl RawTask {
    fn expand(self) -> Result<Vec<Task>> {
        // If the task has loop items, expand into N separate tasks with {{ item }} resolved.
        // This handles Ansible `loop:` / `with_items:` by creating one concrete task per item
        // instead of keeping unresolved {{ item.xxx }} references.
        if !self.loop_items.is_empty() {
            return self.expand_loop();
        }

        match self.action {
            RawAction::Single(action) => Ok(vec![Task {
                name: self.name,
                action,
                when: self.when,
                when_expr: self.when_expr,
                notify: self.notify,
                tags: self.tags,
                loop_items: Vec::new(),
                register: self.register,
                retries: self.retries,
                retry_delay: self.retry_delay,
                become_override: self.become_override,
                delegate_to: self.delegate_to,
            }]),
            RawAction::Multi(actions) => {
                let mut tasks = Vec::new();
                for (i, action) in actions.into_iter().enumerate() {
                    let suffix = if i > 0 {
                        format!(" ({})", i + 1)
                    } else {
                        String::new()
                    };
                    tasks.push(Task {
                        name: format!("{}{}", self.name, suffix),
                        action,
                        when: self.when.clone(),
                        when_expr: self.when_expr.clone(),
                        notify: self.notify.clone(),
                        tags: self.tags.clone(),
                        loop_items: Vec::new(),
                        register: self.register.clone(),
                        retries: self.retries,
                        retry_delay: self.retry_delay,
                        become_override: self.become_override,
                        delegate_to: self.delegate_to.clone(),
                    });
                }
                Ok(tasks)
            }
            RawAction::Skip => Ok(vec![]),
        }
    }

    /// Expand a task with `loop:` / `with_items:` into N separate tasks,
    /// resolving `{{ item }}`, `{{ item.key }}`, and `{{ item['key'] }}` references
    /// in all string fields of the action.
    fn expand_loop(self) -> Result<Vec<Task>> {
        let actions = match self.action {
            RawAction::Single(action) => vec![action],
            RawAction::Multi(actions) => actions,
            RawAction::Skip => return Ok(vec![]),
        };

        let mut all_tasks = Vec::new();

        for item in &self.loop_items {
            for action in &actions {
                let resolved_name = resolve_item_refs(&self.name, item);
                let resolved_action = resolve_action_item_refs(action, item);
                let resolved_when = self.when.as_ref().map(|w| resolve_item_refs(w, item));
                let resolved_when_expr =
                    self.when_expr.as_ref().map(|w| resolve_item_refs(w, item));

                all_tasks.push(Task {
                    name: resolved_name,
                    action: resolved_action,
                    when: resolved_when,
                    when_expr: resolved_when_expr,
                    notify: self.notify.clone(),
                    tags: self.tags.clone(),
                    loop_items: Vec::new(),
                    register: self.register.clone(),
                    retries: self.retries,
                    retry_delay: self.retry_delay,
                    become_override: self.become_override,
                    delegate_to: self.delegate_to.clone(),
                });
            }
        }

        Ok(all_tasks)
    }
}

/// Resolve `{{ item }}`, `{{ item.key }}`, and `{{ item['key'] }}` references in a string.
/// If the item is a scalar, replaces `{{ item }}` with its string value.
/// If the item is a mapping, replaces `{{ item.key }}` and `{{ item['key'] }}` with the
/// corresponding value from the mapping.
fn resolve_item_refs(s: &str, item: &serde_yaml::Value) -> String {
    let mut result = s.to_string();

    match item {
        serde_yaml::Value::Mapping(map) => {
            // Replace {{ item.key }} and {{ item['key'] }} patterns
            for (k, v) in map {
                if let Some(key) = k.as_str() {
                    let val_str = yaml_value_to_string(v);
                    // {{ item.key }} with optional spaces
                    let dotted = format!("{{{{ item.{key} }}}}");
                    result = result.replace(&dotted, &val_str);
                    // Also handle variants with different spacing
                    let dotted_nospace = format!("{{{{item.{key}}}}}");
                    result = result.replace(&dotted_nospace, &val_str);
                    // {{ item['key'] }}
                    let bracket_single = format!("{{{{ item['{key}'] }}}}");
                    result = result.replace(&bracket_single, &val_str);
                    let bracket_double = format!("{{{{ item[\"{key}\"] }}}}");
                    result = result.replace(&bracket_double, &val_str);
                }
            }
            // Also replace bare {{ item }} with a debug-friendly string of the whole mapping
            let full_str = yaml_value_to_string(item);
            result = result.replace("{{ item }}", &full_str);
            result = result.replace("{{item}}", &full_str);
        }
        _ => {
            // Scalar item — replace {{ item }} with the value
            let val_str = yaml_value_to_string(item);
            result = result.replace("{{ item }}", &val_str);
            result = result.replace("{{item}}", &val_str);
        }
    }

    result
}

/// Convert a serde_yaml::Value to a plain string for template substitution.
fn yaml_value_to_string(v: &serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Number(n) => n.to_string(),
        serde_yaml::Value::Bool(b) => b.to_string(),
        serde_yaml::Value::Null => String::new(),
        other => format!("{other:?}"),
    }
}

/// Apply item reference resolution to all string fields in an Action.
fn resolve_action_item_refs(action: &Action, item: &serde_yaml::Value) -> Action {
    match action {
        Action::Package { name, state } => Action::Package {
            name: resolve_item_refs(name, item),
            state: state.clone(),
        },
        Action::Template {
            src,
            dest,
            vars,
            mode,
            owner,
        } => Action::Template {
            src: resolve_item_refs(src, item),
            dest: resolve_item_refs(dest, item),
            vars: vars
                .iter()
                .map(|(k, v)| (k.clone(), resolve_item_refs(v, item)))
                .collect(),
            mode: mode.clone(),
            owner: owner.clone(),
        },
        Action::Copy {
            src,
            dest,
            mode,
            owner,
        } => Action::Copy {
            src: resolve_item_refs(src, item),
            dest: resolve_item_refs(dest, item),
            mode: mode.clone(),
            owner: owner.clone(),
        },
        Action::CopyContent {
            dest,
            content,
            mode,
            owner,
        } => Action::CopyContent {
            dest: resolve_item_refs(dest, item),
            content: resolve_item_refs(content, item),
            mode: mode.clone(),
            owner: owner.clone(),
        },
        Action::Command {
            cmd,
            unless,
            as_user,
        } => Action::Command {
            cmd: resolve_item_refs(cmd, item),
            unless: unless.as_ref().map(|u| resolve_item_refs(u, item)),
            as_user: as_user.clone(),
        },
        Action::Service {
            name,
            state,
            enabled,
        } => Action::Service {
            name: resolve_item_refs(name, item),
            state: state.clone(),
            enabled: *enabled,
        },
        Action::SystemdUnit {
            service,
            content,
            template,
            vars,
            state,
            enabled,
        } => Action::SystemdUnit {
            service: resolve_item_refs(service, item),
            content: content.as_ref().map(|c| resolve_item_refs(c, item)),
            template: template.as_ref().map(|t| resolve_item_refs(t, item)),
            vars: vars
                .iter()
                .map(|(k, v)| (k.clone(), resolve_item_refs(v, item)))
                .collect(),
            state: state.clone(),
            enabled: *enabled,
        },
        Action::Binary { src, dest, owner } => Action::Binary {
            src: resolve_item_refs(src, item),
            dest: resolve_item_refs(dest, item),
            owner: owner.clone(),
        },
        Action::Directory {
            path,
            owner,
            mode,
            state,
            recurse,
        } => Action::Directory {
            path: resolve_item_refs(path, item),
            owner: owner.clone(),
            mode: mode.clone(),
            state: state.clone(),
            recurse: *recurse,
        },
        Action::File {
            path,
            state,
            owner,
            mode,
        } => Action::File {
            path: resolve_item_refs(path, item),
            state: state.clone(),
            owner: owner.clone(),
            mode: mode.clone(),
        },
        Action::LineInFile {
            path,
            line,
            regexp,
            state,
        } => Action::LineInFile {
            path: resolve_item_refs(path, item),
            line: resolve_item_refs(line, item),
            regexp: regexp.as_ref().map(|r| resolve_item_refs(r, item)),
            state: state.clone(),
        },
        Action::User {
            name,
            system,
            shell,
            home,
            groups,
            state,
        } => Action::User {
            name: resolve_item_refs(name, item),
            system: *system,
            shell: shell.as_ref().map(|s| resolve_item_refs(s, item)),
            home: home.as_ref().map(|h| resolve_item_refs(h, item)),
            groups: groups.iter().map(|g| resolve_item_refs(g, item)).collect(),
            state: state.clone(),
        },
        Action::Cron {
            name,
            job,
            minute,
            hour,
            day,
            month,
            weekday,
            user,
            state,
        } => Action::Cron {
            name: resolve_item_refs(name, item),
            job: resolve_item_refs(job, item),
            minute: minute.clone(),
            hour: hour.clone(),
            day: day.clone(),
            month: month.clone(),
            weekday: weekday.clone(),
            user: user.clone(),
            state: state.clone(),
        },
        Action::EnvFile {
            dest,
            vars,
            from,
            replace,
            owner,
        } => Action::EnvFile {
            dest: resolve_item_refs(dest, item),
            vars: vars
                .iter()
                .map(|(k, v)| (resolve_item_refs(k, item), resolve_item_refs(v, item)))
                .collect(),
            from: from.as_ref().map(|f| resolve_item_refs(f, item)),
            replace: replace
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            owner: owner.clone(),
        },
        // For actions with no string fields that reference item, clone as-is
        other => other.clone(),
    }
}

/// Custom deserializer for RawTask — detects Clad vs Ansible format
impl<'de> Deserialize<'de> for RawTask {
    fn deserialize<D>(deserializer: D) -> Result<RawTask, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mapping: serde_yaml::Mapping =
            serde_yaml::Mapping::deserialize(deserializer).map_err(de::Error::custom)?;

        // Extract common task fields
        let name = mapping
            .get(&serde_yaml::Value::String("name".into()))
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_string();

        let when_raw = mapping
            .get(&serde_yaml::Value::String("when".into()))
            .and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                serde_yaml::Value::Bool(b) => {
                    if *b {
                        None
                    } else {
                        Some("false".into())
                    }
                }
                serde_yaml::Value::Sequence(seq) => {
                    // Ansible when: as a list → join with " && "
                    let parts: Vec<String> = seq
                        .iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect();
                    if parts.is_empty() {
                        None
                    } else {
                        Some(parts.join(" && "))
                    }
                }
                _ => Some(format!("{v:?}")),
            });

        // Convert Ansible Jinja2 when: expressions
        let (when, when_expr) = match when_raw {
            Some(w) => match convert_ansible_when(&w) {
                WhenResult::Shell(s) => (Some(s), None),
                WhenResult::Expr(e) => (None, Some(e)),
                WhenResult::None => (None, None),
            },
            None => (None, None),
        };

        let notify = mapping
            .get(&serde_yaml::Value::String("notify".into()))
            .and_then(|v| match v {
                serde_yaml::Value::String(s) => Some(s.clone()),
                serde_yaml::Value::Sequence(seq) => {
                    // Ansible allows notify as list — take first
                    seq.first().and_then(|s| s.as_str()).map(String::from)
                }
                _ => None,
            });

        let tags = mapping
            .get(&serde_yaml::Value::String("tags".into()))
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let loop_items = mapping
            .get(&serde_yaml::Value::String("loop".into()))
            .or_else(|| mapping.get(&serde_yaml::Value::String("with_items".into())))
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default();

        let register = mapping
            .get(&serde_yaml::Value::String("register".into()))
            .and_then(|v| v.as_str())
            .map(String::from);

        let retries = mapping
            .get(&serde_yaml::Value::String("retries".into()))
            .and_then(|v| v.as_u64())
            .unwrap_or(0) as u32;

        let retry_delay = mapping
            .get(&serde_yaml::Value::String("retry_delay".into()))
            .or_else(|| mapping.get(&serde_yaml::Value::String("delay".into())))
            .and_then(|v| v.as_u64())
            .unwrap_or(3);

        let become_override = mapping
            .get(&serde_yaml::Value::String("become".into()))
            .and_then(|v| v.as_bool());

        let delegate_to = mapping
            .get(&serde_yaml::Value::String("delegate_to".into()))
            .and_then(|v| v.as_str())
            .map(String::from);

        // Check for block: (Ansible structural element — contains nested tasks)
        if mapping.contains_key(&serde_yaml::Value::String("block".into())) {
            let block_tasks = mapping
                .get(&serde_yaml::Value::String("block".into()))
                .and_then(|v| v.as_sequence())
                .cloned()
                .unwrap_or_default();

            // Parse each block task, applying the outer when/when_expr to each
            let mut expanded = Vec::new();
            for block_val in &block_tasks {
                match serde_yaml::from_value::<RawTask>(block_val.clone()) {
                    Ok(mut inner) => {
                        // Inherit block-level when condition
                        if inner.when.is_none() && when.is_some() {
                            inner.when = when.clone();
                        }
                        if inner.when_expr.is_none() && when_expr.is_some() {
                            inner.when_expr = when_expr.clone();
                        }
                        match inner.expand() {
                            Ok(tasks) => expanded.extend(tasks),
                            Err(e) => tracing::warn!("Skipping block task: {e}"),
                        }
                    }
                    Err(e) => tracing::warn!("Skipping malformed block task: {e}"),
                }
            }

            // Also parse rescue: and always: blocks (flattened for now)
            for section in &["rescue", "always"] {
                if let Some(seq) = mapping
                    .get(&serde_yaml::Value::String((*section).into()))
                    .and_then(|v| v.as_sequence())
                {
                    for val in seq {
                        match serde_yaml::from_value::<RawTask>(val.clone()) {
                            Ok(inner) => match inner.expand() {
                                Ok(tasks) => expanded.extend(tasks),
                                Err(e) => tracing::warn!("Skipping {section} task: {e}"),
                            },
                            Err(e) => tracing::warn!("Skipping malformed {section} task: {e}"),
                        }
                    }
                }
            }

            // Return directly — bypass normal action parsing
            return Ok(RawTask {
                name: format!("[block] {name}"),
                action: if expanded.len() == 1 {
                    RawAction::Single(expanded.remove(0).action)
                } else if expanded.is_empty() {
                    RawAction::Skip
                } else {
                    RawAction::Multi(expanded.into_iter().map(|t| t.action).collect())
                },
                when: None, // already applied to inner tasks
                when_expr: None,
                notify,
                tags,
                loop_items,
                register,
                retries,
                retry_delay,
                become_override,
                delegate_to: delegate_to.clone(),
            });
        }

        // Detect format: Clad has "module" key, Ansible uses module name as key
        let action = if mapping.contains_key(&serde_yaml::Value::String("module".into())) {
            parse_clad_action(&mapping).map_err(de::Error::custom)?
        } else {
            parse_ansible_action(&mapping)
                .map_err(|e| de::Error::custom(format!("task '{name}': {e}")))?
        };

        Ok(RawTask {
            name,
            action,
            when,
            when_expr,
            notify,
            tags,
            loop_items,
            register,
            retries,
            retry_delay,
            become_override,
            delegate_to,
        })
    }
}

// ─── Ansible when: condition converter ──────────────────────────────────────

/// Result of converting an Ansible `when:` expression.
enum WhenResult {
    /// Shell command (Clad native — run via SSH, exit 0 = true)
    Shell(String),
    /// Jinja2 expression (evaluate against runtime context)
    Expr(String),
    /// No condition needed (always true)
    None,
}

/// Convert an Ansible Jinja2 `when:` expression.
///
/// Returns a `WhenResult` indicating whether the condition is:
/// - A shell command (for simple convertible conditions)
/// - A Jinja2 expression (for register-dependent conditions — evaluated at runtime)
/// - None (always true)
fn convert_ansible_when(expr: &str) -> WhenResult {
    let expr = expr.trim();

    // Boolean literals
    if expr == "false" || expr == "False" {
        return WhenResult::Shell("false".to_string());
    }
    if expr == "true" || expr == "True" {
        return WhenResult::None;
    }

    // Ansible fact: ansible_swaptotal_mb == 0
    if expr.contains("ansible_swaptotal_mb") {
        if expr.contains("== 0") {
            return WhenResult::Shell(
                "test $(free -m | awk '/^Swap:/{print $2}') -eq 0".to_string(),
            );
        } else if expr.contains("!= 0") || expr.contains("> 0") {
            return WhenResult::Shell(
                "test $(free -m | awk '/^Swap:/{print $2}') -gt 0".to_string(),
            );
        }
    }

    // Conditions that reference registered variables, Jinja2 filters,
    // `is defined`, `is succeeded`, etc. → preserve as runtime expression
    if is_jinja2_expr(expr) {
        return WhenResult::Expr(expr.to_string());
    }

    // Compound expressions with && (from list-style when:)
    if expr.contains(" && ") {
        // Check if all parts are shell-convertible or all are expr
        let has_jinja = expr.split(" && ").any(|p| is_jinja2_expr(p.trim()));
        if has_jinja {
            // Mix of shell and Jinja2 → treat whole thing as expression
            // Replace && with `and` for the runtime evaluator
            let as_expr = expr.replace(" && ", " and ");
            return WhenResult::Expr(as_expr);
        }

        // All shell-convertible
        let parts: Vec<String> = expr
            .split(" && ")
            .filter_map(|p| match convert_ansible_when(p.trim()) {
                WhenResult::Shell(s) => Some(s),
                _ => None,
            })
            .collect();
        if parts.is_empty() {
            return WhenResult::None;
        }
        return WhenResult::Shell(parts.join(" && "));
    }

    // If no Jinja2 markers, it's likely already a shell command
    if !expr.contains("{{") && !expr.contains("}}") && !expr.contains(" is ") {
        return WhenResult::Shell(expr.to_string());
    }

    // Unknown pattern — preserve as expression
    WhenResult::Expr(expr.to_string())
}

/// Check if an expression needs runtime evaluation (references registered vars,
/// uses Jinja2 filters, etc.)
fn is_jinja2_expr(expr: &str) -> bool {
    let patterns = [
        ".stat.",
        ".stat is",
        ".changed",
        ".rc",
        ".stdout",
        ".stderr",
        ".results",
        ".matched",
        ".skipped",
        ".failed",
        "item.",
        " | ",
        " is defined",
        " is not defined",
        " is succeeded",
        " is failed",
        " is changed",
        "| default(",
        "| bool",
    ];
    patterns.iter().any(|p| expr.contains(p))
}

// ─── Known Ansible module names ─────────────────────────────────────────────

const ANSIBLE_MODULES: &[&str] = &[
    "apt",
    "yum",
    "dnf",
    "package",
    "systemd",
    "service",
    "file",
    "copy",
    "template",
    "command",
    "shell",
    "raw",
    "script",
    "user",
    "group",
    "lineinfile",
    "blockinfile",
    "replace",
    "sysctl",
    "cron",
    "wait_for",
    "git",
    "stat",
    "debug",
    "uri",
    "set_fact",
    "meta",
    "include_tasks",
    "import_tasks",
    "find",
    "unarchive",
    "apt_key",
    "apt_repository",
    "pip",
    "gem",
    "firewalld",
    "ufw",
    "get_url",
    "systemd_service",
    // Docker modules
    "docker_volume",
    "docker_container",
    "docker_network",
    "docker_image",
    "docker_compose",
    // Community collections (fully qualified names)
    "community.postgresql.postgresql_db",
    "community.postgresql.postgresql_user",
    "community.postgresql.postgresql_privs",
    "community.postgresql.postgresql_query",
    "community.mysql.mysql_db",
    "community.mysql.mysql_user",
    // Control flow
    "fail",
    "assert",
    "pause",
    "wait_for_connection",
    "block",
];

/// Task-level fields that are NOT module names
const TASK_META_KEYS: &[&str] = &[
    "name",
    "when",
    "notify",
    "tags",
    "loop",
    "with_items",
    "loop_control",
    "register",
    "retries",
    "retry_delay",
    "delay",
    "become",
    "become_user",
    "become_method",
    "changed_when",
    "failed_when",
    "ignore_errors",
    "no_log",
    "run_once",
    "delegate_to",
    "environment",
    "check_mode",
    "diff",
    "any_errors_fatal",
    "vars",
    "args",
    "listen",
    "timeout",
    "until",
    "module",
    "block",
    "rescue",
    "always",
];

// ─── Clad format parser ────────────────────────────────────────────────────

fn parse_clad_action(mapping: &serde_yaml::Mapping) -> Result<RawAction> {
    // Re-serialize the mapping and use serde to parse the old format
    let value = serde_yaml::Value::Mapping(mapping.clone());
    let action: CladTaskCompat =
        serde_yaml::from_value(value).context("Failed to parse Clad-format task")?;
    Ok(RawAction::Single(action.action))
}

/// Helper struct for deserializing Clad-format tasks via serde
#[derive(Deserialize)]
struct CladTaskCompat {
    #[serde(flatten)]
    action: Action,
    // All other fields are ignored here — extracted manually above
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    when: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    notify: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    tags: Vec<String>,
    #[serde(default, rename = "loop")]
    #[allow(dead_code)]
    loop_items: Vec<serde_yaml::Value>,
    #[serde(default)]
    #[allow(dead_code)]
    register: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    retries: u32,
    #[serde(default)]
    #[allow(dead_code)]
    retry_delay: u64,
    #[serde(default, rename = "become")]
    #[allow(dead_code)]
    become_override: Option<bool>,
}

// ─── Ansible format parser ──────────────────────────────────────────────────

fn parse_ansible_action(mapping: &serde_yaml::Mapping) -> Result<RawAction> {
    // Find the module key — it's whichever key is not a known task meta key
    let module_key = mapping
        .keys()
        .filter_map(|k| k.as_str())
        .find(|k| !TASK_META_KEYS.contains(k) && ANSIBLE_MODULES.contains(k));

    // Also check for module name as free-form key (e.g. command: "echo hello")
    let module_key = module_key.or_else(|| {
        mapping
            .keys()
            .filter_map(|k| k.as_str())
            .find(|k| !TASK_META_KEYS.contains(k))
    });

    let module_name = match module_key {
        Some(k) => k,
        None => {
            let name = mapping
                .get(&serde_yaml::Value::String("name".into()))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            tracing::warn!("No module found in task '{name}', skipping");
            return Ok(RawAction::Skip);
        }
    };

    let params = mapping
        .get(&serde_yaml::Value::String(module_name.into()))
        .cloned()
        .unwrap_or(serde_yaml::Value::Null);

    // Also grab `args:` if present (Ansible allows extra params there)
    let args = mapping
        .get(&serde_yaml::Value::String("args".into()))
        .and_then(|v| v.as_mapping())
        .cloned();

    crate::ansible_modules::convert_ansible_module(module_name, &params, args.as_ref())
}

// ─── Action enum (unchanged from original, plus CopyContent) ────────────────

#[derive(Debug, Deserialize, Clone)]
#[serde(tag = "module")]
pub enum Action {
    #[serde(rename = "package")]
    Package {
        name: String,
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "systemd_unit")]
    SystemdUnit {
        service: String,
        content: Option<String>,
        template: Option<String>,
        #[serde(default)]
        vars: HashMap<String, String>,
        #[serde(default = "default_started")]
        state: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    #[serde(rename = "template")]
    Template {
        src: String,
        dest: String,
        #[serde(default)]
        vars: HashMap<String, String>,
        #[serde(default = "default_mode")]
        mode: String,
        #[serde(default)]
        owner: Option<String>,
    },
    #[serde(rename = "copy")]
    Copy {
        src: String,
        dest: String,
        #[serde(default = "default_mode")]
        mode: String,
        #[serde(default)]
        owner: Option<String>,
    },
    /// Copy with inline content (Ansible `copy: { content: "...", dest: "..." }`)
    #[serde(rename = "copy_content")]
    CopyContent {
        dest: String,
        content: String,
        #[serde(default = "default_mode")]
        mode: String,
        #[serde(default)]
        owner: Option<String>,
    },
    #[serde(rename = "binary")]
    Binary {
        src: String,
        dest: String,
        #[serde(default)]
        owner: Option<String>,
    },
    #[serde(rename = "command")]
    Command {
        cmd: String,
        #[serde(default)]
        unless: Option<String>,
        /// Run as this user instead of become user
        #[serde(default)]
        as_user: Option<String>,
    },
    #[serde(rename = "user")]
    User {
        name: String,
        #[serde(default)]
        system: bool,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        home: Option<String>,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "group")]
    Group {
        name: String,
        #[serde(default)]
        system: bool,
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "directory")]
    Directory {
        path: String,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default = "default_dir_mode")]
        mode: String,
        #[serde(default = "default_present")]
        state: String,
        #[serde(default)]
        recurse: bool,
    },
    #[serde(rename = "file")]
    File {
        path: String,
        #[serde(default = "default_present")]
        state: String,
        #[serde(default)]
        owner: Option<String>,
        #[serde(default = "default_mode")]
        mode: String,
    },
    #[serde(rename = "service")]
    Service {
        name: String,
        state: String,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    #[serde(rename = "env_file")]
    EnvFile {
        dest: String,
        #[serde(default)]
        vars: HashMap<String, String>,
        #[serde(default)]
        from: Option<String>,
        #[serde(default)]
        replace: HashMap<String, String>,
        #[serde(default)]
        owner: Option<String>,
    },
    #[serde(rename = "line_in_file")]
    LineInFile {
        path: String,
        line: String,
        #[serde(default)]
        regexp: Option<String>,
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "apt_repo")]
    AptRepo {
        /// e.g. "deb https://dlm.mariadb.com/repo/mariadb-server/11/repo/debian bookworm main"
        repo: String,
        /// GPG key URL
        #[serde(default)]
        key_url: Option<String>,
        /// Filename in /etc/apt/sources.list.d/
        filename: String,
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "sysctl")]
    Sysctl {
        key: String,
        value: String,
        #[serde(default = "default_true")]
        reload: bool,
    },
    #[serde(rename = "cron")]
    Cron {
        name: String,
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
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "wait_for")]
    WaitFor {
        /// Port to wait for
        #[serde(default)]
        port: Option<u16>,
        /// Host to check (default: 127.0.0.1)
        #[serde(default = "default_localhost")]
        host: String,
        /// Seconds to wait before giving up
        #[serde(default = "default_timeout")]
        timeout: u64,
        /// Seconds between checks
        #[serde(default = "default_interval")]
        interval: u64,
        /// Wait for a command to succeed
        #[serde(default)]
        cmd: Option<String>,
    },
    #[serde(rename = "git")]
    Git {
        repo: String,
        dest: String,
        #[serde(default = "default_branch")]
        version: String,
        #[serde(default)]
        owner: Option<String>,
    },
    #[serde(rename = "firewall")]
    Firewall {
        /// nftables rule (e.g. "tcp dport 80 accept")
        rule: String,
        chain: String,
        #[serde(default = "default_inet_panel")]
        table: String,
        #[serde(default = "default_present")]
        state: String,
    },
    #[serde(rename = "archive")]
    Archive {
        src: String,
        dest: String,
        #[serde(default = "default_tar_gz")]
        format: String,
        #[serde(default)]
        owner: Option<String>,
    },
    /// Placeholder for include_tasks/import_tasks — resolved by the ansible loader.
    #[serde(rename = "include_tasks")]
    IncludeTasks { file: String },
    /// Stat check on a remote path — stores result in runtime context via `register`.
    #[serde(rename = "stat")]
    Stat { path: String },
    /// Find files matching a pattern — stores matched count in runtime context.
    #[serde(rename = "find")]
    Find {
        paths: Vec<String>,
        #[serde(default)]
        patterns: Vec<String>,
        #[serde(default)]
        file_type: Option<String>,
    },
}

// --- Defaults ---

fn default_user() -> String {
    "hakob".to_string()
}
fn default_port() -> u16 {
    22
}
fn default_key() -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/home/hakob".to_string());
    format!("{home}/.ssh/id_ed25519")
}
fn default_present() -> String {
    "present".to_string()
}
fn default_started() -> String {
    "started".to_string()
}
fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    "0644".to_string()
}
fn default_dir_mode() -> String {
    "0755".to_string()
}
fn default_become() -> BecomeConfig {
    BecomeConfig {
        enabled: true,
        method: "sudo".to_string(),
        user: "root".to_string(),
    }
}
fn default_sudo() -> String {
    "sudo".to_string()
}
fn default_root() -> String {
    "root".to_string()
}
fn default_star() -> String {
    "*".to_string()
}
fn default_localhost() -> String {
    "127.0.0.1".to_string()
}
fn default_timeout() -> u64 {
    30
}
fn default_interval() -> u64 {
    2
}
fn default_branch() -> String {
    "main".to_string()
}
fn default_inet_panel() -> String {
    "inet panel".to_string()
}
fn default_tar_gz() -> String {
    "tar.gz".to_string()
}
fn default_retry_delay() -> u64 {
    3
}

/// Load state from file, resolving includes.
/// Auto-detects Clad format vs Ansible playbook format.
pub fn load(path: &str) -> Result<State> {
    load_with_vault(path, None)
}

/// Load state with optional vault password for decrypting ansible-vault files.
pub fn load_with_vault(path: &str, vault_password: Option<&str>) -> Result<State> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file: {path}"))?;

    // Reject Ansible playbooks — use `clad import` instead
    let is_ansible = content
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "---")
        .next()
        .map_or(false, |first| first.starts_with("- "));

    if is_ansible {
        anyhow::bail!(
            "This looks like an Ansible playbook. Use `clad import {path}` to convert it to Clad format first."
        );
    }

    // Clad declarative format
    let mut state = crate::v3::load_v3(path)?;

    // Load vars_files (plain YAML or vault-encrypted)
    let base_dir = Path::new(path)
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();

    let vars_files = std::mem::take(&mut state.vars_files);
    for vf in vars_files {
        let vf_path = base_dir.join(&vf);
        let vf_str = vf_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Invalid vars_file path: {vf}"))?;

        let vf_content = std::fs::read_to_string(vf_str)
            .with_context(|| format!("Failed to read vars_file: {vf}"))?;

        let yaml_content = if crate::vault::is_vault_encrypted(&vf_content) {
            let pw = vault_password.ok_or_else(|| {
                anyhow::anyhow!("vars_file '{vf}' is vault-encrypted but no password provided")
            })?;
            crate::vault::decrypt(&vf_content, pw)
                .with_context(|| format!("Failed to decrypt vars_file: {vf}"))?
        } else {
            vf_content
        };

        match serde_yaml::from_str::<HashMap<String, serde_yaml::Value>>(&yaml_content) {
            Ok(file_vars) => {
                tracing::debug!("Loaded {} vars from {vf}", file_vars.len());
                state.vars.extend(file_vars);
            }
            Err(e) => {
                tracing::warn!("Failed to parse vars_file '{vf}': {e}");
            }
        }
    }

    Ok(state)
}

/// Public wrapper for RawTask — used by v3 escape hatch to parse individual tasks.
pub type RawTaskPub = RawTask;

impl RawTask {
    /// Public expand method for v3 escape hatch.
    pub fn expand_pub(self) -> Result<Vec<Task>> {
        self.expand()
    }
}

/// Parse a standalone Ansible task list (e.g. roles/foo/tasks/main.yml)
/// into a Vec<Task>. Used by the ansible loader.
///
/// Tolerant of individual malformed tasks — skips them with a warning.
pub fn parse_ansible_task_list(content: &str) -> Result<Vec<Task>> {
    // First try strict parsing
    match serde_yaml::from_str::<Vec<RawTask>>(content) {
        Ok(raw_tasks) => {
            let mut tasks = Vec::new();
            for raw in raw_tasks {
                tasks.extend(raw.expand()?);
            }
            return Ok(tasks);
        }
        Err(_) => {
            // Fall back to per-task parsing via raw YAML values
        }
    }

    // Parse as a raw sequence and try each task individually
    let values: Vec<serde_yaml::Value> =
        serde_yaml::from_str(content).context("Failed to parse task list as YAML sequence")?;

    let mut tasks = Vec::new();
    for (i, value) in values.iter().enumerate() {
        let task_name = value
            .as_mapping()
            .and_then(|m| m.get(&serde_yaml::Value::String("name".into())))
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed");

        match serde_yaml::from_value::<RawTask>(value.clone()) {
            Ok(raw) => match raw.expand() {
                Ok(expanded) => tasks.extend(expanded),
                Err(e) => tracing::warn!("Skipping task #{i} '{task_name}': {e}"),
            },
            Err(e) => {
                tracing::warn!("Skipping malformed task #{i} '{task_name}': {e}");
            }
        }
    }

    Ok(tasks)
}
