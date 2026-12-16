mod analyze;
mod ansible;
mod ansible_modules;
mod config;
mod executor;
mod export;
mod modules;
mod plan;
mod runtime;
mod salt;
mod ssh;
mod v3;
mod validate;
mod vault;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Clone, ValueEnum)]
enum ImportFormat {
    /// Ansible playbook (site.yml + roles/)
    Ansible,
    /// SaltStack states (.sls files)
    Salt,
}

#[derive(Parser)]
#[command(
    name = "clad",
    about = "Declarative server configuration management — plan, apply, rollback"
)]
struct Cli {
    /// Path to the state file (default: clad.yml)
    #[arg(short, long, default_value = "clad.yml")]
    config: String,

    /// Only show what would change, don't apply
    #[arg(long)]
    dry_run: bool,

    /// Limit to specific host
    #[arg(long)]
    host: Option<String>,

    /// Limit to specific role
    #[arg(long)]
    role: Option<String>,

    /// Limit to specific task by name
    #[arg(long, short)]
    task: Option<String>,

    /// Limit to tasks with this tag
    #[arg(long)]
    tag: Option<String>,

    /// Path to vault password file (for ansible-vault encrypted vars)
    #[arg(long)]
    vault_password_file: Option<String>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show what would change without applying
    Plan {
        /// Save plan to a JSON file for later apply
        #[arg(short, long)]
        out: Option<String>,
    },
    /// Apply changes to hosts
    Apply {
        /// Apply from a saved plan file instead of re-computing
        #[arg(long)]
        plan_file: Option<String>,
    },
    /// Validate config file (syntax + type safety)
    Check,
    /// Show current state of a host
    Status,
    /// Detect drift — compare declared state against actual server state
    Drift,
    /// Import from Ansible or SaltStack and convert to Clad format
    Import {
        /// Path to playbook/state directory (auto-detects Ansible vs Salt)
        path: String,
        /// Output directory for generated Clad files
        #[arg(short, long, default_value = "clad-state")]
        out: String,
        /// Source format (auto-detected if omitted)
        #[arg(long, value_enum)]
        format: Option<ImportFormat>,
    },
    /// Authenticate CLI with clad.sh control plane
    Login {
        /// API token (prompted interactively if omitted)
        #[arg(long)]
        token: Option<String>,
        /// API base URL
        #[arg(long, default_value = "https://clad.sh")]
        api_url: String,
    },
    /// Push last apply/plan result to clad.sh audit log
    Push {
        /// Project ID on clad.sh
        #[arg(long)]
        project: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    executor::install_signal_handler();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .without_time()
        .init();

    let cli = Cli::parse();

    // Commands that don't need config
    match &cli.command {
        Commands::Import { path, out, format } => {
            let vault_password = vault::get_password(cli.vault_password_file.as_deref())?;
            let detected = format.clone().unwrap_or_else(|| detect_import_format(path));
            return match detected {
                ImportFormat::Ansible => run_import_ansible(path, out, vault_password.as_deref()),
                ImportFormat::Salt => run_import_salt(path, out),
            };
        }
        Commands::Login { token, api_url } => {
            #[cfg(feature = "cloud")]
            {
                return cloud::login(token.as_deref(), api_url);
            }
            #[cfg(not(feature = "cloud"))]
            {
                let _ = (token, api_url);
                eprintln!("Cloud features not available in this build. Visit https://clad.sh for the managed platform.");
                return Ok(());
            }
        }
        Commands::Push { project } => {
            #[cfg(feature = "cloud")]
            {
                return cloud::push_audit(project).await;
            }
            #[cfg(not(feature = "cloud"))]
            {
                let _ = project;
                eprintln!("Cloud features not available in this build. Visit https://clad.sh for the managed platform.");
                return Ok(());
            }
        }
        _ => {}
    }

    // All other commands load the Clad config
    let vault_password = vault::get_password(cli.vault_password_file.as_deref())?;
    let state = config::load_with_vault(&cli.config, vault_password.as_deref())?;

    match cli.command {
        Commands::Check => {
            // Parse validation
            println!(
                "{} Parsed: {} hosts, {} roles",
                "OK".green().bold(),
                state.hosts.len(),
                state.roles.len()
            );
            // Type-safe validation
            let errors = validate::validate(&state);
            if errors.is_empty() {
                println!("{} All validations passed", "OK".green().bold());
            } else {
                for err in &errors {
                    println!("  {} {}", "ERR".red().bold(), err);
                }
                println!(
                    "\n{} {} validation error(s)",
                    "FAIL".red().bold(),
                    errors.len()
                );
                std::process::exit(1);
            }
        }
        Commands::Plan { out } => {
            let changes = plan::plan(
                &state,
                cli.host.as_deref(),
                cli.role.as_deref(),
                cli.task.as_deref(),
                cli.tag.as_deref(),
            )
            .await?;
            plan::print_plan(&changes);

            if let Some(ref path) = out {
                let saved = plan::SavedPlan::new(&cli.config, changes);
                saved.save(path)?;
                println!("{} Plan saved to {}", "OK".green().bold(), path.cyan());
            }
        }
        Commands::Apply { plan_file } => {
            if let Some(ref pf) = plan_file {
                // Apply from saved plan
                let saved = plan::SavedPlan::load(pf)?;
                println!(
                    "{} Applying saved plan from {} (created {})",
                    "=>".yellow().bold(),
                    pf.cyan(),
                    saved.created_at.dimmed()
                );
                plan::print_plan(&saved.changes);
                executor::apply(&state, &saved.changes, cli.dry_run).await?;
            } else {
                // Compute and apply
                let changes = plan::plan(
                    &state,
                    cli.host.as_deref(),
                    cli.role.as_deref(),
                    cli.task.as_deref(),
                    cli.tag.as_deref(),
                )
                .await?;
                if changes.is_empty() {
                    println!("{}", "Nothing to change — state is up to date.".green());
                    return Ok(());
                }
                plan::print_plan(&changes);
                executor::apply(&state, &changes, cli.dry_run).await?;
            }
        }
        Commands::Status => {
            executor::status(&state, cli.host.as_deref()).await?;
        }
        Commands::Drift => {
            let changes = plan::plan(
                &state,
                cli.host.as_deref(),
                cli.role.as_deref(),
                cli.task.as_deref(),
                cli.tag.as_deref(),
            )
            .await?;
            if changes.is_empty() {
                println!(
                    "{} No drift detected — all hosts match declared state.",
                    "OK".green().bold()
                );
            } else {
                println!(
                    "\n{} {} drift(s) detected:\n",
                    "DRIFT".yellow().bold(),
                    changes.len().to_string().yellow().bold()
                );
                plan::print_plan(&changes);
                println!("Run {} to reconcile.", "clad apply".cyan().bold());
            }
        }
        Commands::Import { .. } | Commands::Login { .. } | Commands::Push { .. } => unreachable!(),
    }

    Ok(())
}

/// Auto-detect whether a path contains Ansible or Salt states.
fn detect_import_format(path: &str) -> ImportFormat {
    let p = std::path::Path::new(path);

    if p.is_file() {
        // Single file — check extension and content
        if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ext == "sls" {
                return ImportFormat::Salt;
            }
        }
        return ImportFormat::Ansible;
    }

    // Directory — check for telltale files
    if p.join("top.sls").exists() {
        return ImportFormat::Salt;
    }
    // Check for any .sls files
    if let Ok(entries) = std::fs::read_dir(p) {
        for entry in entries.flatten() {
            if entry.path().extension().and_then(|e| e.to_str()) == Some("sls") {
                return ImportFormat::Salt;
            }
        }
    }
    // Check for Salt subdirectories with init.sls
    if let Ok(entries) = std::fs::read_dir(p) {
        for entry in entries.flatten() {
            if entry.path().is_dir() && entry.path().join("init.sls").exists() {
                return ImportFormat::Salt;
            }
        }
    }

    // Default to Ansible
    ImportFormat::Ansible
}

fn run_import_salt(path: &str, out: &str) -> Result<()> {
    println!(
        "{} Importing SaltStack states from {}",
        "=>".yellow().bold(),
        path.cyan()
    );

    // Load Salt states into internal State
    let state = salt::load_salt_states(path)?;

    let total_tasks: usize = state.roles.values().map(|r| r.tasks.len()).sum();
    println!(
        "   Loaded {} hosts, {} roles, {} tasks, {} pillar vars",
        state.hosts.len().to_string().green(),
        state.roles.len().to_string().green(),
        total_tasks.to_string().green(),
        state.vars.len().to_string().green(),
    );

    // Export to Clad format (reuses the same export engine as Ansible)
    let result = export::export(&state, out)?;

    // Print summary
    println!("\n{} Import complete:\n", "OK".green().bold());
    println!(
        "   {} tasks converted automatically",
        result.converted.to_string().green().bold()
    );
    if !result.manual.is_empty() {
        println!(
            "   {} tasks need manual review",
            result.manual.len().to_string().yellow().bold()
        );
    }
    if !result.shapes_detected.is_empty() {
        println!(
            "   {} shapes auto-detected: {}",
            result.shapes_detected.len().to_string().cyan().bold(),
            result.shapes_detected.join(", ").cyan()
        );
    }

    // List manual review items
    if !result.manual.is_empty() {
        println!("\n   Tasks needing review:");
        for (task, reason) in &result.manual {
            println!("     {} {} — {}", "!".yellow(), task, reason.dimmed());
        }
    }

    println!("\n   Output:  {}", out.cyan().bold());
    println!("   Config:  {}", format!("{out}/clad.yml").cyan());
    println!("   Report:  {}", format!("{out}/MIGRATION.md").cyan());
    println!("\n   Next: review {out}/MIGRATION.md, then run:",);
    println!(
        "     {} to validate",
        format!("clad -c {out}/clad.yml check").cyan()
    );

    Ok(())
}

fn run_import_ansible(path: &str, out: &str, vault_password: Option<&str>) -> Result<()> {
    // Resolve the Ansible entry point and base directory
    let (entry, ansible_dir) = if std::path::Path::new(path).is_dir() {
        let site = std::path::Path::new(path).join("site.yml");
        if !site.exists() {
            anyhow::bail!(
                "Directory '{}' has no site.yml — provide the playbook path directly",
                path
            );
        }
        (
            site.to_string_lossy().to_string(),
            std::path::Path::new(path).to_path_buf(),
        )
    } else {
        let parent = std::path::Path::new(path)
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .to_path_buf();
        (path.to_string(), parent)
    };

    println!("{} Importing from {}", "=>".yellow().bold(), entry.cyan());

    // Phase 1: Analyze the Ansible codebase for edge cases
    println!("   Analyzing Ansible codebase...");
    let analysis = analyze::analyze(&ansible_dir);

    // Phase 2: Load Ansible into internal State
    let state = ansible::load_ansible_playbook(&entry, vault_password)?;

    println!(
        "   Loaded {} hosts, {} roles, {} vars",
        state.hosts.len().to_string().green(),
        state.roles.len().to_string().green(),
        state.vars.len().to_string().green(),
    );

    // Phase 3: Export to Clad format
    let result = export::export(&state, out)?;

    // Phase 4: Append analysis to MIGRATION.md
    let analysis_report = analyze::format_report(&analysis);
    if !analysis_report.is_empty() {
        let migration_path = std::path::Path::new(out).join("MIGRATION.md");
        let existing = std::fs::read_to_string(&migration_path).unwrap_or_default();
        let full = format!("{existing}\n---\n\n# Ansible Feature Analysis\n\n{analysis_report}");
        std::fs::write(&migration_path, full)?;
    }

    // Print summary
    println!("\n{} Import complete:\n", "OK".green().bold());
    println!(
        "   {} tasks converted automatically",
        result.converted.to_string().green().bold()
    );
    if !result.manual.is_empty() {
        println!(
            "   {} tasks need manual review",
            result.manual.len().to_string().yellow().bold()
        );
    }
    if !result.shapes_detected.is_empty() {
        println!(
            "   {} shapes auto-detected: {}",
            result.shapes_detected.len().to_string().cyan().bold(),
            result.shapes_detected.join(", ").cyan()
        );
    }

    // Analysis summary
    if !analysis.jinja2_filters.is_empty() {
        let tera_compat: usize = analysis
            .jinja2_filters
            .keys()
            .filter(|f| analyze::TERA_COMPATIBLE.contains(&f.as_str()))
            .count();
        let total = analysis.jinja2_filters.len();
        println!(
            "   {} Jinja2 filters found ({} Tera-compatible, {} need rewrite)",
            total.to_string().yellow(),
            tera_compat.to_string().green(),
            (total - tera_compat).to_string().yellow(),
        );
    }
    if !analysis.jinja2_lookups.is_empty() {
        println!(
            "   {} lookup types found (need manual conversion)",
            analysis.jinja2_lookups.len().to_string().yellow(),
        );
    }
    if !analysis.complex_templates.is_empty() {
        let auto = analysis
            .complex_templates
            .iter()
            .filter(|t| t.convertible)
            .count();
        let manual = analysis.complex_templates.len() - auto;
        println!(
            "   {} templates ({} auto-convertible, {} need review)",
            analysis.complex_templates.len().to_string().cyan(),
            auto.to_string().green(),
            manual.to_string().yellow(),
        );
    }
    if !analysis.galaxy_roles.is_empty() {
        println!(
            "   {} Galaxy role dependencies",
            analysis.galaxy_roles.len().to_string().red(),
        );
    }
    if !analysis.custom_modules.is_empty() {
        println!(
            "   {} custom Ansible modules",
            analysis.custom_modules.len().to_string().red(),
        );
    }

    println!("\n   Output:  {}", out.cyan().bold());
    println!("   Config:  {}", format!("{out}/clad.yml").cyan());
    println!("   Report:  {}", format!("{out}/MIGRATION.md").cyan());
    println!("\n   Next: review {out}/MIGRATION.md, then run:",);
    println!(
        "     {} to validate",
        format!("clad -c {out}/clad.yml check").cyan()
    );

    Ok(())
}
