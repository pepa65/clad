//! Ansible module converters — maps Ansible module invocations to Clad Actions.

use crate::config::{Action, RawAction};
use anyhow::Result;
use std::collections::HashMap;

pub(crate) fn get_str<'a>(m: &'a serde_yaml::Mapping, key: &str) -> Option<&'a str> {
    m.get(&serde_yaml::Value::String(key.into()))
        .and_then(|v| v.as_str())
}

pub(crate) fn get_bool(m: &serde_yaml::Mapping, key: &str) -> Option<bool> {
    m.get(&serde_yaml::Value::String(key.into()))
        .and_then(|v| match v {
            serde_yaml::Value::Bool(b) => Some(*b),
            serde_yaml::Value::String(s) => match s.to_lowercase().as_str() {
                "yes" | "true" | "on" | "1" => Some(true),
                "no" | "false" | "off" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        })
}

fn get_u64(m: &serde_yaml::Mapping, key: &str) -> Option<u64> {
    m.get(&serde_yaml::Value::String(key.into()))
        .and_then(|v| v.as_u64())
}

fn require_mapping<'a>(
    params: &'a serde_yaml::Value,
    module: &str,
) -> Result<&'a serde_yaml::Mapping> {
    params
        .as_mapping()
        .ok_or_else(|| anyhow::anyhow!("Ansible '{module}' module requires a mapping of params"))
}

/// Convert an Ansible module invocation to a Clad Action
pub(crate) fn convert_ansible_module(
    module: &str,
    params: &serde_yaml::Value,
    args: Option<&serde_yaml::Mapping>,
) -> Result<RawAction> {
    match module {
        "apt" | "yum" | "dnf" | "package" => convert_package(params),
        "systemd" | "systemd_service" => convert_systemd(params),
        "service" => convert_service(params),
        "file" => convert_file(params),
        "copy" => convert_copy(params),
        "template" => convert_template(params),
        "command" | "shell" | "raw" => convert_command(module, params, args),
        "user" => convert_user(params),
        "group" => convert_group(params),
        "lineinfile" => convert_lineinfile(params),
        "sysctl" => convert_sysctl(params),
        "cron" => convert_cron(params),
        "wait_for" => convert_wait_for(params),
        "git" => convert_git(params),
        "unarchive" => convert_unarchive(params),
        "apt_repository" => convert_apt_repo(params),
        "apt_key" => convert_apt_key(params),
        "get_url" => convert_get_url(params),
        "replace" | "blockinfile" => convert_replace(params),
        "stat" => convert_stat(params),
        "find" => convert_find(params),
        // Skip-only modules (no side effects beyond variable assignment)
        "debug" | "set_fact" | "meta" | "uri" | "assert" | "fail" | "pause" => {
            tracing::debug!("Skipping Ansible-only module: {module}");
            Ok(RawAction::Skip)
        }
        "include_tasks" | "import_tasks" => convert_include_tasks(params),
        // Modules that people expect to work — warn loudly
        "include_role" | "import_role" => {
            tracing::warn!("'{module}' is not supported — use top-level 'roles:' in the playbook instead. Tasks from this role will NOT be imported.");
            Ok(RawAction::Skip)
        }
        "docker_container" | "docker_compose" | "docker_image" | "docker_volume"
        | "docker_network" => {
            tracing::warn!("Docker module '{module}' is not supported. Convert Docker operations to Clad command tasks manually.");
            Ok(RawAction::Skip)
        }
        "community.postgresql.postgresql_db"
        | "community.postgresql.postgresql_user"
        | "community.mysql.mysql_db"
        | "community.mysql.mysql_user" => {
            tracing::warn!("Database module '{module}' is not supported. Convert to Clad command tasks manually.");
            Ok(RawAction::Skip)
        }
        "pip" | "gem" => {
            tracing::warn!("Package manager '{module}' is not supported. Convert to Clad command tasks manually.");
            Ok(RawAction::Skip)
        }
        "firewalld" | "ufw" => {
            tracing::warn!("Firewall module '{module}' is not supported. Use Clad firewall rules or command tasks.");
            Ok(RawAction::Skip)
        }
        _ => {
            tracing::warn!("Unknown Ansible module '{module}', skipping. Add as a command task in Clad if needed.");
            Ok(RawAction::Skip)
        }
    }
}

fn convert_package(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "apt")?;
    let state = get_str(m, "state").unwrap_or("present");
    let clad_state = match state {
        "absent" | "removed" => "absent",
        _ => "present", // present, latest, installed all → present
    };

    // Handle apt with only update_cache (no name) → apt-get update
    let name_val = match m.get(&serde_yaml::Value::String("name".into())) {
        Some(v) => v,
        None => {
            // Check for update_cache: yes/true
            let has_update_cache = get_bool(m, "update_cache").unwrap_or(false);
            if has_update_cache {
                return Ok(RawAction::Single(Action::Command {
                    cmd: "apt-get update".to_string(),
                    unless: None,
                    as_user: None,
                }));
            }
            return Err(anyhow::anyhow!(
                "apt module requires 'name' or 'update_cache'"
            ));
        }
    };

    match name_val {
        serde_yaml::Value::String(s) => Ok(RawAction::Single(Action::Package {
            name: s.clone(),
            state: clad_state.to_string(),
        })),
        serde_yaml::Value::Sequence(seq) => {
            let actions: Vec<Action> = seq
                .iter()
                .filter_map(|v| v.as_str())
                .map(|s| Action::Package {
                    name: s.to_string(),
                    state: clad_state.to_string(),
                })
                .collect();
            if actions.len() == 1 {
                Ok(RawAction::Single(actions.into_iter().next().unwrap()))
            } else {
                Ok(RawAction::Multi(actions))
            }
        }
        _ => Err(anyhow::anyhow!("apt 'name' must be a string or list")),
    }
}

/// systemd → Action::Service (with daemon_reload handling)
fn convert_systemd(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "systemd")?;

    // If daemon_reload: yes with no name, it's just a reload
    let daemon_reload = get_bool(m, "daemon_reload").unwrap_or(false);
    let name = get_str(m, "name");

    if name.is_none() && daemon_reload {
        return Ok(RawAction::Single(Action::Command {
            cmd: "systemctl daemon-reload".to_string(),
            unless: None,
            as_user: None,
        }));
    }

    let name = name
        .ok_or_else(|| anyhow::anyhow!("systemd module requires 'name'"))?
        .to_string();

    let state = get_str(m, "state").unwrap_or("started");
    let enabled = get_bool(m, "enabled").unwrap_or(true);

    Ok(RawAction::Single(Action::Service {
        name,
        state: state.to_string(),
        enabled,
    }))
}

/// service → Action::Service
fn convert_service(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "service")?;
    let name = get_str(m, "name")
        .ok_or_else(|| anyhow::anyhow!("service module requires 'name'"))?
        .to_string();
    let state = get_str(m, "state").unwrap_or("started").to_string();
    let enabled = get_bool(m, "enabled").unwrap_or(true);

    Ok(RawAction::Single(Action::Service {
        name,
        state,
        enabled,
    }))
}

/// file → Action::Directory or Action::File depending on state
fn convert_file(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "file")?;
    let path = get_str(m, "path")
        .or_else(|| get_str(m, "dest"))
        .ok_or_else(|| anyhow::anyhow!("file module requires 'path' or 'dest'"))?
        .to_string();
    let state = get_str(m, "state").unwrap_or("file");
    let owner = get_str(m, "owner").map(|o| {
        let group = get_str(m, "group").unwrap_or(o);
        format!("{o}:{group}")
    });
    let mode = get_str(m, "mode").unwrap_or("0755").to_string();

    match state {
        "directory" => Ok(RawAction::Single(Action::Directory {
            path,
            owner,
            mode,
            state: "present".to_string(),
            recurse: get_bool(m, "recurse").unwrap_or(false),
        })),
        "absent" => Ok(RawAction::Single(Action::File {
            path,
            state: "absent".to_string(),
            owner,
            mode,
        })),
        "link" => {
            let src = get_str(m, "src")
                .ok_or_else(|| anyhow::anyhow!("file state=link requires 'src'"))?;
            Ok(RawAction::Single(Action::Command {
                cmd: format!("ln -sf '{src}' '{path}'"),
                unless: Some(format!(
                    "test -L '{path}' && readlink '{path}' | grep -qF '{src}'"
                )),
                as_user: None,
            }))
        }
        _ => Ok(RawAction::Single(Action::File {
            path,
            state: "present".to_string(),
            owner,
            mode,
        })),
    }
}

/// copy → Action::Copy or Action::CopyContent
fn convert_copy(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "copy")?;
    let dest = get_str(m, "dest")
        .ok_or_else(|| anyhow::anyhow!("copy module requires 'dest'"))?
        .to_string();
    let mode = get_str(m, "mode").unwrap_or("0644").to_string();
    let owner = get_str(m, "owner").map(|o| {
        let group = get_str(m, "group").unwrap_or(o);
        format!("{o}:{group}")
    });

    let remote_src = get_bool(m, "remote_src").unwrap_or(false);

    if let Some(content) = get_str(m, "content") {
        // Inline content — use CopyContent
        return Ok(RawAction::Single(Action::CopyContent {
            dest,
            content: content.to_string(),
            mode,
            owner,
        }));
    }

    let src = get_str(m, "src")
        .ok_or_else(|| anyhow::anyhow!("copy module requires 'src' or 'content'"))?
        .to_string();

    if remote_src {
        // Source is on remote — use a command
        Ok(RawAction::Single(Action::Command {
            cmd: format!("cp '{src}' '{dest}'"),
            unless: Some(format!(
                "test -f '{dest}' && diff -q '{src}' '{dest}' >/dev/null 2>&1"
            )),
            as_user: None,
        }))
    } else {
        Ok(RawAction::Single(Action::Copy {
            src,
            dest,
            mode,
            owner,
        }))
    }
}

/// template → Action::Template
fn convert_template(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "template")?;
    let src = get_str(m, "src")
        .ok_or_else(|| anyhow::anyhow!("template module requires 'src'"))?
        .to_string();
    let dest = get_str(m, "dest")
        .ok_or_else(|| anyhow::anyhow!("template module requires 'dest'"))?
        .to_string();
    let mode = get_str(m, "mode").unwrap_or("0644").to_string();
    let owner = get_str(m, "owner").map(|o| {
        let group = get_str(m, "group").unwrap_or(o);
        format!("{o}:{group}")
    });

    Ok(RawAction::Single(Action::Template {
        src,
        dest,
        vars: HashMap::new(), // Ansible uses Jinja2 vars from context, not inline
        mode,
        owner,
    }))
}

/// command/shell/raw → Action::Command
fn convert_command(
    module: &str,
    params: &serde_yaml::Value,
    args: Option<&serde_yaml::Mapping>,
) -> Result<RawAction> {
    // Ansible allows both `command: "the string"` and `command: { cmd: "..." }`
    let (cmd, unless) = match params {
        serde_yaml::Value::String(s) => {
            let creates = args
                .and_then(|a| get_str(a, "creates"))
                .map(|p| format!("test -f '{p}'"));
            (s.clone(), creates)
        }
        serde_yaml::Value::Mapping(m) => {
            let cmd = get_str(m, "cmd")
                .ok_or_else(|| anyhow::anyhow!("{module} module requires command string or 'cmd'"))?
                .to_string();
            let creates = get_str(m, "creates").map(|p| format!("test -f '{p}'"));
            let removes = get_str(m, "removes").map(|p| format!("test ! -f '{p}'"));
            (cmd, creates.or(removes))
        }
        _ => {
            return Err(anyhow::anyhow!(
                "{module} module value must be a string or mapping"
            ))
        }
    };

    Ok(RawAction::Single(Action::Command {
        cmd,
        unless,
        as_user: None,
    }))
}

/// user → Action::User
fn convert_user(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "user")?;
    let name = get_str(m, "name")
        .ok_or_else(|| anyhow::anyhow!("user module requires 'name'"))?
        .to_string();
    let system = get_bool(m, "system").unwrap_or(false);
    let shell = get_str(m, "shell").map(String::from);
    let home = get_str(m, "home")
        .or_else(|| get_str(m, "home_dir"))
        .map(String::from);
    let state = get_str(m, "state").unwrap_or("present").to_string();
    let groups = m
        .get(&serde_yaml::Value::String("groups".into()))
        .and_then(|v| match v {
            serde_yaml::Value::String(s) => {
                Some(s.split(',').map(|g| g.trim().to_string()).collect())
            }
            serde_yaml::Value::Sequence(seq) => Some(
                seq.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect(),
            ),
            _ => None,
        })
        .unwrap_or_default();

    Ok(RawAction::Single(Action::User {
        name,
        system,
        shell,
        home,
        groups,
        state,
    }))
}

/// group → Action::Group
fn convert_group(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "group")?;
    let name = get_str(m, "name")
        .ok_or_else(|| anyhow::anyhow!("group module requires 'name'"))?
        .to_string();
    let system = get_bool(m, "system").unwrap_or(false);
    let state = get_str(m, "state").unwrap_or("present").to_string();

    Ok(RawAction::Single(Action::Group {
        name,
        system,
        state,
    }))
}

/// lineinfile → Action::LineInFile
fn convert_lineinfile(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "lineinfile")?;
    let path = get_str(m, "path")
        .or_else(|| get_str(m, "dest"))
        .ok_or_else(|| anyhow::anyhow!("lineinfile module requires 'path'"))?
        .to_string();
    let line = get_str(m, "line").unwrap_or("").to_string();
    let regexp = get_str(m, "regexp").map(String::from);
    let state = get_str(m, "state").unwrap_or("present").to_string();

    Ok(RawAction::Single(Action::LineInFile {
        path,
        line,
        regexp,
        state,
    }))
}

/// sysctl → Action::Sysctl
fn convert_sysctl(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "sysctl")?;
    let key = get_str(m, "name")
        .ok_or_else(|| anyhow::anyhow!("sysctl module requires 'name'"))?
        .to_string();
    let value = get_str(m, "value")
        .ok_or_else(|| anyhow::anyhow!("sysctl module requires 'value'"))?
        .to_string();
    let reload = get_bool(m, "reload").unwrap_or(true);

    Ok(RawAction::Single(Action::Sysctl { key, value, reload }))
}

/// cron → Action::Cron
fn convert_cron(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "cron")?;
    let name = get_str(m, "name")
        .ok_or_else(|| anyhow::anyhow!("cron module requires 'name'"))?
        .to_string();
    let job = get_str(m, "job").unwrap_or("").to_string();
    let minute = get_str(m, "minute").unwrap_or("*").to_string();
    let hour = get_str(m, "hour").unwrap_or("*").to_string();
    let day = get_str(m, "day").unwrap_or("*").to_string();
    let month = get_str(m, "month").unwrap_or("*").to_string();
    let weekday = get_str(m, "weekday").unwrap_or("*").to_string();
    let user = get_str(m, "user").map(String::from);
    let state = get_str(m, "state").unwrap_or("present").to_string();

    // Ansible also supports special_time (reboot, hourly, daily, weekly, monthly, annually)
    // which we ignore for now

    Ok(RawAction::Single(Action::Cron {
        name,
        job,
        minute,
        hour,
        day,
        month,
        weekday,
        user,
        state,
    }))
}

/// wait_for → Action::WaitFor
fn convert_wait_for(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "wait_for")?;
    let port = get_u64(m, "port").map(|p| p as u16);
    let host = get_str(m, "host").unwrap_or("127.0.0.1").to_string();
    let timeout = get_u64(m, "timeout").unwrap_or(30);
    let interval = get_u64(m, "delay").unwrap_or(2);

    Ok(RawAction::Single(Action::WaitFor {
        port,
        host,
        timeout,
        interval,
        cmd: None,
    }))
}

/// git → Action::Git
fn convert_git(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "git")?;
    let repo = get_str(m, "repo")
        .ok_or_else(|| anyhow::anyhow!("git module requires 'repo'"))?
        .to_string();
    let dest = get_str(m, "dest")
        .ok_or_else(|| anyhow::anyhow!("git module requires 'dest'"))?
        .to_string();
    let version = get_str(m, "version").unwrap_or("main").to_string();
    let owner = get_str(m, "owner").map(String::from);

    Ok(RawAction::Single(Action::Git {
        repo,
        dest,
        version,
        owner,
    }))
}

/// unarchive → Action::Archive
fn convert_unarchive(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "unarchive")?;
    let src = get_str(m, "src")
        .ok_or_else(|| anyhow::anyhow!("unarchive module requires 'src'"))?
        .to_string();
    let dest = get_str(m, "dest")
        .ok_or_else(|| anyhow::anyhow!("unarchive module requires 'dest'"))?
        .to_string();
    let owner = get_str(m, "owner").map(String::from);

    // Guess format from extension
    let format = if src.ends_with(".tar.gz") || src.ends_with(".tgz") {
        "tar.gz"
    } else if src.ends_with(".tar.bz2") {
        "tar.bz2"
    } else if src.ends_with(".zip") {
        "zip"
    } else {
        "tar.gz"
    }
    .to_string();

    Ok(RawAction::Single(Action::Archive {
        src,
        dest,
        format,
        owner,
    }))
}

/// apt_repository → Action::AptRepo
fn convert_apt_repo(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "apt_repository")?;
    let repo = get_str(m, "repo")
        .ok_or_else(|| anyhow::anyhow!("apt_repository module requires 'repo'"))?
        .to_string();
    let filename = get_str(m, "filename")
        .unwrap_or("ansible-managed")
        .to_string();
    let state = get_str(m, "state").unwrap_or("present").to_string();

    Ok(RawAction::Single(Action::AptRepo {
        repo,
        key_url: None,
        filename,
        state,
    }))
}

/// apt_key → download GPG key via command (no direct Clad equivalent)
fn convert_apt_key(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "apt_key")?;
    if let Some(url) = get_str(m, "url") {
        let id = get_str(m, "id").unwrap_or("managed");
        let dest = format!("/etc/apt/trusted.gpg.d/{id}.gpg");
        Ok(RawAction::Single(Action::Command {
            cmd: format!("curl -fsSL '{url}' | gpg --dearmor -o '{dest}'"),
            unless: Some(format!("test -f '{dest}'")),
            as_user: None,
        }))
    } else if let Some(data) = get_str(m, "data") {
        Ok(RawAction::Single(Action::Command {
            cmd: format!(
                "echo '{}' | gpg --dearmor -o /etc/apt/trusted.gpg.d/ansible-key.gpg",
                data.replace('\'', "'\\''")
            ),
            unless: None,
            as_user: None,
        }))
    } else {
        tracing::warn!("apt_key without url or data, skipping");
        Ok(RawAction::Skip)
    }
}

/// get_url → download file via command
fn convert_get_url(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "get_url")?;
    let url = get_str(m, "url").ok_or_else(|| anyhow::anyhow!("get_url module requires 'url'"))?;
    let dest =
        get_str(m, "dest").ok_or_else(|| anyhow::anyhow!("get_url module requires 'dest'"))?;
    let mode = get_str(m, "mode").unwrap_or("0644");

    Ok(RawAction::Single(Action::Command {
        cmd: format!("curl -fsSL -o '{dest}' '{url}' && chmod {mode} '{dest}'"),
        unless: Some(format!("test -f '{dest}'")),
        as_user: None,
    }))
}

/// replace/blockinfile → sed command
fn convert_replace(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "replace")?;
    let path = get_str(m, "path")
        .or_else(|| get_str(m, "dest"))
        .ok_or_else(|| anyhow::anyhow!("replace module requires 'path'"))?;
    let regexp =
        get_str(m, "regexp").ok_or_else(|| anyhow::anyhow!("replace module requires 'regexp'"))?;
    let replace = get_str(m, "replace").unwrap_or("");
    let escaped_re = regexp.replace('/', "\\/");
    let escaped_repl = replace.replace('/', "\\/");

    Ok(RawAction::Single(Action::Command {
        cmd: format!("sed -i 's/{escaped_re}/{escaped_repl}/g' '{path}'"),
        unless: None,
        as_user: None,
    }))
}

/// stat → Action::Stat
fn convert_stat(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "stat")?;
    let path = get_str(m, "path")
        .ok_or_else(|| anyhow::anyhow!("stat module requires 'path'"))?
        .to_string();
    Ok(RawAction::Single(Action::Stat { path }))
}

/// find → Action::Find
fn convert_find(params: &serde_yaml::Value) -> Result<RawAction> {
    let m = require_mapping(params, "find")?;

    let paths = m
        .get(&serde_yaml::Value::String("paths".into()))
        .or_else(|| m.get(&serde_yaml::Value::String("path".into())))
        .map(|v| match v {
            serde_yaml::Value::String(s) => vec![s.clone()],
            serde_yaml::Value::Sequence(seq) => seq
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => vec![],
        })
        .unwrap_or_default();

    let patterns = m
        .get(&serde_yaml::Value::String("patterns".into()))
        .map(|v| match v {
            serde_yaml::Value::String(s) => vec![s.clone()],
            serde_yaml::Value::Sequence(seq) => seq
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
            _ => vec![],
        })
        .unwrap_or_default();

    let file_type = get_str(m, "file_type").map(String::from);

    Ok(RawAction::Single(Action::Find {
        paths,
        patterns,
        file_type,
    }))
}

/// include_tasks/import_tasks → Action::IncludeTasks (resolved later by ansible loader)
fn convert_include_tasks(params: &serde_yaml::Value) -> Result<RawAction> {
    let file = match params {
        serde_yaml::Value::String(s) => s.clone(),
        serde_yaml::Value::Mapping(m) => get_str(m, "file")
            .ok_or_else(|| anyhow::anyhow!("include_tasks requires a file path"))?
            .to_string(),
        _ => {
            return Err(anyhow::anyhow!(
                "include_tasks value must be a string or mapping"
            ))
        }
    };
    Ok(RawAction::Single(Action::IncludeTasks { file }))
}
