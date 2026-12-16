//! Ansible codebase analyzer for the import command.
//!
//! Scans an Ansible directory for features that need attention during import:
//! Jinja2 filters, lookups, Galaxy deps, custom modules, complex loops,
//! inline vault, connection plugins, strategy plugins.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Complete analysis of an Ansible codebase.
#[derive(Debug, Default)]
pub struct Analysis {
    /// Jinja2 filters found (filter_name → count)
    pub jinja2_filters: HashMap<String, usize>,
    /// Jinja2 lookups found (lookup_type → locations)
    pub jinja2_lookups: HashMap<String, Vec<String>>,
    /// Templates that use Jinja2 features beyond simple variable substitution
    pub complex_templates: Vec<TemplateIssue>,
    /// Galaxy requirements (from requirements.yml)
    pub galaxy_roles: Vec<String>,
    /// Custom modules found in library/
    pub custom_modules: Vec<String>,
    /// Complex loop patterns (selectattr, dict2items, etc.)
    pub complex_loops: Vec<(String, String)>, // (file, pattern)
    /// Inline vault strings (!vault)
    pub inline_vault: Vec<String>,
    /// Non-SSH connection plugins
    pub connection_plugins: Vec<(String, String)>, // (host, plugin)
    /// Strategy plugins
    pub strategies: Vec<(String, String)>, // (play, strategy)
    /// Jinja2 conditionals ({% if %}, {% for %}) in templates
    pub template_logic: Vec<(String, String)>, // (template, pattern)
}

#[derive(Debug)]
pub struct TemplateIssue {
    pub path: String,
    pub filters: Vec<String>,
    pub has_logic: bool,   // {% if %}, {% for %}
    pub convertible: bool, // can Tera handle it?
}

/// Jinja2 filters that have direct Tera equivalents
pub const TERA_COMPATIBLE: &[&str] = &[
    "default",
    "length",
    "lower",
    "upper",
    "trim",
    "replace",
    "first",
    "last",
    "reverse",
    "sort",
    "join",
    "split",
    "int",
    "float",
    "round",
    "abs",
    "title",
    "capitalize",
    "truncate",
    "urlencode",
];

/// Jinja2 filters that need manual conversion
const NEEDS_MANUAL: &[&str] = &[
    "regex_replace",
    "to_json",
    "to_yaml",
    "from_json",
    "from_yaml",
    "combine",
    "selectattr",
    "rejectattr",
    "map",
    "select",
    "reject",
    "dict2items",
    "items2dict",
    "subelements",
    "zip",
    "zip_longest",
    "unique",
    "union",
    "intersect",
    "difference",
    "symmetric_difference",
    "groupby",
    "flatten",
    "hash",
    "b64encode",
    "b64decode",
    "ipaddr",
    "ipv4",
    "ipv6",
    "regex_search",
    "regex_findall",
    "regex_escape",
    "ternary",
    "mandatory",
    "comment",
    "to_datetime",
    "strftime",
    "type_debug",
    "random",
    "shuffle",
    "password_hash",
];

/// Analyze an Ansible directory and return findings.
pub fn analyze(ansible_dir: &Path) -> Analysis {
    let mut analysis = Analysis::default();

    // Scan templates for Jinja2 features
    scan_templates(ansible_dir, &mut analysis);

    // Scan YAML files for lookups, complex loops, inline vault, etc.
    scan_yaml_files(ansible_dir, &mut analysis);

    // Check for Galaxy requirements
    let req_path = ansible_dir.join("requirements.yml");
    if req_path.exists() {
        if let Ok(content) = std::fs::read_to_string(&req_path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("- name:") || trimmed.starts_with("- src:") {
                    let role = trimmed.split(':').nth(1).unwrap_or("").trim().to_string();
                    analysis.galaxy_roles.push(role);
                }
            }
        }
    }

    // Check for custom modules
    let lib_dir = ansible_dir.join("library");
    if lib_dir.exists() {
        if let Ok(entries) = std::fs::read_dir(&lib_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.ends_with(".py") {
                        analysis.custom_modules.push(name.to_string());
                    }
                }
            }
        }
    }

    // Also check roles/*/library/
    if let Ok(roles) = std::fs::read_dir(ansible_dir.join("roles")) {
        for role in roles.flatten() {
            let role_lib = role.path().join("library");
            if role_lib.exists() {
                if let Ok(entries) = std::fs::read_dir(&role_lib) {
                    for entry in entries.flatten() {
                        if let Some(name) = entry.file_name().to_str() {
                            if name.ends_with(".py") {
                                let role_name = role.file_name().to_string_lossy().to_string();
                                analysis.custom_modules.push(format!("{role_name}/{name}"));
                            }
                        }
                    }
                }
            }
        }
    }

    analysis
}

fn scan_templates(dir: &Path, analysis: &mut Analysis) {
    let pattern = dir.join("roles").join("*").join("templates").join("*.j2");
    let glob_str = pattern.to_string_lossy();

    for entry in glob::glob(&glob_str).into_iter().flatten().flatten() {
        if let Ok(content) = std::fs::read_to_string(&entry) {
            let rel_path = entry
                .strip_prefix(dir)
                .unwrap_or(&entry)
                .to_string_lossy()
                .to_string();

            let mut filters = Vec::new();
            let mut has_logic = false;

            // Find all | filter usages
            for cap in find_filters(&content) {
                *analysis.jinja2_filters.entry(cap.clone()).or_insert(0) += 1;
                if !filters.contains(&cap) {
                    filters.push(cap);
                }
            }

            // Check for Jinja2 logic blocks
            if content.contains("{%") {
                has_logic = true;
                // Extract the specific patterns
                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.contains("{%") {
                        analysis
                            .template_logic
                            .push((rel_path.clone(), trimmed.to_string()));
                    }
                }
            }

            let non_tera_filters: Vec<String> = filters
                .iter()
                .filter(|f| !TERA_COMPATIBLE.contains(&f.as_str()))
                .cloned()
                .collect();

            let convertible = non_tera_filters.is_empty() && !has_logic;

            if !filters.is_empty() || has_logic {
                analysis.complex_templates.push(TemplateIssue {
                    path: rel_path,
                    filters,
                    has_logic,
                    convertible,
                });
            }
        }
    }
}

fn scan_yaml_files(dir: &Path, analysis: &mut Analysis) {
    let patterns = [dir.join("**/*.yml"), dir.join("**/*.yaml")];

    for pat in &patterns {
        for entry in glob::glob(&pat.to_string_lossy())
            .into_iter()
            .flatten()
            .flatten()
        {
            if let Ok(content) = std::fs::read_to_string(&entry) {
                let rel_path = entry
                    .strip_prefix(dir)
                    .unwrap_or(&entry)
                    .to_string_lossy()
                    .to_string();

                // Lookups
                for line in content.lines() {
                    if line.contains("lookup(") {
                        if let Some(lookup_type) = extract_lookup_type(line) {
                            analysis
                                .jinja2_lookups
                                .entry(lookup_type)
                                .or_default()
                                .push(rel_path.clone());
                        }
                    }

                    // Complex loops
                    for pattern in &[
                        "dict2items",
                        "subelements",
                        "zip(",
                        "zip_longest",
                        "with_dict",
                        "with_subelements",
                        "with_nested",
                        "selectattr(",
                        "rejectattr(",
                        "| unique",
                    ] {
                        if line.contains(pattern) {
                            analysis
                                .complex_loops
                                .push((rel_path.clone(), pattern.to_string()));
                        }
                    }

                    // Inline vault
                    if line.contains("!vault") {
                        analysis.inline_vault.push(rel_path.clone());
                    }

                    // Connection plugins
                    if line.contains("ansible_connection:") {
                        let plugin = line
                            .split("ansible_connection:")
                            .nth(1)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if plugin != "ssh" && plugin != "smart" {
                            analysis.connection_plugins.push((rel_path.clone(), plugin));
                        }
                    }

                    // Strategy
                    if line.trim().starts_with("strategy:") {
                        let strategy = line
                            .split("strategy:")
                            .nth(1)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        if strategy != "linear" {
                            analysis.strategies.push((rel_path.clone(), strategy));
                        }
                    }
                }
            }
        }
    }
}

/// Extract filter names from Jinja2 expressions in template content.
fn find_filters(content: &str) -> Vec<String> {
    let mut filters = Vec::new();
    let mut chars = content.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '|' {
            // Skip whitespace
            while chars.peek() == Some(&' ') {
                chars.next();
            }
            // Read filter name
            let mut name = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_alphanumeric() || c == '_' {
                    name.push(c);
                    chars.next();
                } else {
                    break;
                }
            }
            if !name.is_empty()
                && name != "default"  // too common to flag
                && !name.chars().all(|c| c.is_ascii_digit())
            {
                filters.push(name);
            }
        }
    }

    filters
}

/// Extract the lookup type from a line like `{{ lookup('env', 'VAR') }}`
fn extract_lookup_type(line: &str) -> Option<String> {
    let idx = line.find("lookup(")?;
    let after = &line[idx + 7..];
    let quote = after.find(['\'', '"'])?;
    let after_quote = &after[quote + 1..];
    let end_quote = after_quote.find(['\'', '"'])?;
    Some(after_quote[..end_quote].to_string())
}

/// Generate the analysis section for MIGRATION.md
pub fn format_report(analysis: &Analysis) -> String {
    let mut out = String::new();

    // Jinja2 Filters
    if !analysis.jinja2_filters.is_empty() {
        out.push_str("## Jinja2 Filters Found\n\n");
        out.push_str("| Filter | Count | Tera Compatible? | Action |\n");
        out.push_str("|--------|-------|-------------------|--------|\n");

        let mut filters: Vec<_> = analysis.jinja2_filters.iter().collect();
        filters.sort_by(|a, b| b.1.cmp(a.1));

        for (filter, count) in &filters {
            let tera_ok = TERA_COMPATIBLE.contains(&filter.as_str());
            let action = if tera_ok {
                "Auto-converted (same syntax in Tera)"
            } else if NEEDS_MANUAL.contains(&filter.as_str()) {
                "Needs manual rewrite"
            } else {
                "Unknown filter — review manually"
            };
            let compat = if tera_ok { "Yes" } else { "No" };
            out.push_str(&format!("| `{filter}` | {count} | {compat} | {action} |\n"));
        }
        out.push('\n');
    }

    // Jinja2 Lookups
    if !analysis.jinja2_lookups.is_empty() {
        out.push_str("## Jinja2 Lookups\n\n");
        out.push_str("Lookups are Ansible-specific and need manual conversion:\n\n");
        for (lookup_type, locations) in &analysis.jinja2_lookups {
            let conversion = match lookup_type.as_str() {
                "env" => "Use Clad `vars_files:` with env var references, or `$ENV_VAR` in vars",
                "pipe" => "Use `tasks:` escape hatch with `command:` and `register:`",
                "file" => "Use `vars_files:` to load the file content",
                "password" => "Generate passwords externally and put in `vars_files:`",
                _ => "No direct equivalent — manual conversion needed",
            };
            out.push_str(&format!(
                "- **`lookup('{lookup_type}')`** — used in {} location(s)\n  Conversion: {conversion}\n",
                locations.len()
            ));
        }
        out.push('\n');
    }

    // Templates with logic
    if !analysis.template_logic.is_empty() {
        out.push_str("## Templates with Jinja2 Logic\n\n");
        out.push_str("These templates use `{% if %}` / `{% for %}` blocks. ");
        out.push_str("Tera supports `{% if %}` and `{% for %}` with similar syntax, ");
        out.push_str("but test each template after conversion.\n\n");

        let mut by_template: HashMap<String, Vec<String>> = HashMap::new();
        for (path, pattern) in &analysis.template_logic {
            by_template
                .entry(path.clone())
                .or_default()
                .push(pattern.clone());
        }

        for (path, patterns) in &by_template {
            out.push_str(&format!("- `{path}` — {} logic block(s)\n", patterns.len()));
        }
        out.push('\n');
    }

    // Complex loops
    if !analysis.complex_loops.is_empty() {
        out.push_str("## Complex Loop Patterns\n\n");
        out.push_str("These use Jinja2 list manipulation that needs manual conversion:\n\n");
        for (file, pattern) in &analysis.complex_loops {
            let suggestion = match pattern.as_str() {
                "selectattr(" => {
                    "Filter the list in vars: before the role, or use tasks: escape hatch"
                }
                "rejectattr(" => {
                    "Filter the list in vars: before the role, or use tasks: escape hatch"
                }
                "| unique" => "Deduplicate the list in vars: before passing it",
                "dict2items" => "Restructure data as a list of {key, value} in vars:",
                _ => "Rewrite as explicit list in vars:",
            };
            out.push_str(&format!("- `{file}`: `{pattern}` — {suggestion}\n"));
        }
        out.push('\n');
    }

    // Galaxy roles
    if !analysis.galaxy_roles.is_empty() {
        out.push_str("## Galaxy Role Dependencies\n\n");
        out.push_str("These external roles need to be converted separately or replaced:\n\n");
        for role in &analysis.galaxy_roles {
            out.push_str(&format!("- `{role}`\n"));
        }
        out.push('\n');
    }

    // Custom modules
    if !analysis.custom_modules.is_empty() {
        out.push_str("## Custom Ansible Modules\n\n");
        out.push_str("These Python modules have no Clad equivalent — use `tasks:` with `command:` escape hatch:\n\n");
        for module in &analysis.custom_modules {
            out.push_str(&format!("- `{module}`\n"));
        }
        out.push('\n');
    }

    // Inline vault
    if !analysis.inline_vault.is_empty() {
        out.push_str("## Inline Vault Strings\n\n");
        out.push_str("These files contain `!vault` encrypted inline strings.\n");
        out.push_str("Clad supports whole-file vault encryption via `vars_files:`.\n");
        out.push_str("Extract inline vault values to a separate vault file:\n\n");
        let unique: Vec<_> = {
            let mut v: Vec<_> = analysis.inline_vault.iter().collect();
            v.dedup();
            v
        };
        for file in unique {
            out.push_str(&format!("- `{file}`\n"));
        }
        out.push('\n');
    }

    // Connection plugins
    if !analysis.connection_plugins.is_empty() {
        out.push_str("## Non-SSH Connection Plugins\n\n");
        out.push_str("Clad only supports SSH connections. These hosts use different plugins:\n\n");
        for (host, plugin) in &analysis.connection_plugins {
            out.push_str(&format!(
                "- `{host}`: `{plugin}` — not supported, remove from inventory\n"
            ));
        }
        out.push('\n');
    }

    // Strategies
    if !analysis.strategies.is_empty() {
        out.push_str("## Non-Linear Strategies\n\n");
        out.push_str(
            "Clad executes tasks sequentially per host. These plays use different strategies:\n\n",
        );
        for (play, strategy) in &analysis.strategies {
            out.push_str(&format!(
                "- `{play}`: `{strategy}` — will run as linear in Clad\n"
            ));
        }
        out.push('\n');
    }

    out
}
