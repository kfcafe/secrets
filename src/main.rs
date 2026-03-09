mod import;
mod key;
mod vault;

use std::collections::BTreeMap;
use std::io::Write;
use std::process;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "secrets", about = "Local-first encrypted secrets manager")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new key and initialize the secrets store
    Init,

    /// Add a secret
    Add {
        /// Secret name
        key: String,
        /// Secret value
        value: String,
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment (default: "default")
        #[arg(short, long, default_value = "default")]
        env: String,
    },

    /// Get a secret value
    Get {
        /// Secret name
        key: String,
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
        /// Bypass TTY check
        #[arg(long)]
        force: bool,
    },

    /// List secret keys
    List {
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
        /// Show all projects and global
        #[arg(long)]
        all: bool,
    },

    /// Delete a secret
    Delete {
        /// Secret name
        key: String,
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
    },

    /// Check if a secret exists (exit 0 if yes, 1 if no)
    Check {
        /// Secret name
        key: String,
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
    },

    /// Run a command with secrets injected as environment variables
    Run {
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
        /// Command and arguments (after --)
        #[arg(trailing_var_arg = true, required = true)]
        args: Vec<String>,
    },

    /// Import secrets from external sources
    Import {
        /// Source (file path, "doppler", or "-" for stdin)
        source: String,
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
        /// Input format (json, env, dotenv)
        #[arg(long)]
        format: Option<String>,
        /// Overwrite existing keys
        #[arg(long)]
        overwrite: bool,
        /// Delete the source file after import
        #[arg(long)]
        delete_source: bool,
        /// Show what would be imported without writing
        #[arg(long)]
        dry_run: bool,
        /// Import all Doppler projects
        #[arg(long)]
        all: bool,
        /// Skip confirmation prompts
        #[arg(long)]
        yes: bool,
    },

    /// Export secrets
    Export {
        /// Project scope
        #[arg(short, long)]
        project: Option<String>,
        /// Environment
        #[arg(short, long, default_value = "default")]
        env: String,
        /// Output format (env, json)
        #[arg(long)]
        format: Option<String>,
        /// Export as encrypted age file
        #[arg(long)]
        encrypted: bool,
    },
}

/// Resolves the passphrase: checks SECRETS_PASSPHRASE env var first, then prompts interactively.
fn get_passphrase() -> Result<String> {
    if let Ok(pass) = std::env::var("SECRETS_PASSPHRASE") {
        return Ok(pass);
    }
    eprint!("Enter passphrase: ");
    Ok(rpassword::read_password()?)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Init => cmd_init(),
        Command::Add {
            key,
            value,
            project,
            env,
        } => cmd_add(&key, &value, project.as_deref(), &env),
        Command::Get {
            key,
            project,
            env,
            force,
        } => cmd_get(&key, project.as_deref(), &env, force),
        Command::List { project, env, all } => cmd_list(project.as_deref(), &env, all),
        Command::Delete { key, project, env } => cmd_delete(&key, project.as_deref(), &env),
        Command::Check { key, project, env } => cmd_check(&key, project.as_deref(), &env),
        Command::Run {
            project,
            env,
            args,
        } => cmd_run(project.as_deref(), &env, &args),
        Command::Import {
            source,
            project,
            env,
            format,
            overwrite,
            delete_source,
            dry_run,
            all,
            yes,
        } => {
            let opts = import::ImportOptions {
                project,
                env,
                format,
                overwrite,
                delete_source,
                dry_run,
                all,
                yes,
            };
            import::cmd_import(&source, &opts)
        }
        Command::Export {
            project,
            env,
            format,
            encrypted,
        } => cmd_export(project.as_deref(), &env, format.as_deref(), encrypted),
    }
}

fn cmd_init() -> Result<()> {
    let key_file = key::key_path();

    if key_file.exists() {
        bail!("Already initialized. Use --force to reinitialize.");
    }

    // Use env var for CI/scripts, otherwise prompt with confirmation
    let passphrase = if let Ok(pass) = std::env::var("SECRETS_PASSPHRASE") {
        pass
    } else {
        eprint!("Enter passphrase: ");
        let pass1 = rpassword::read_password()?;
        eprint!("Confirm passphrase: ");
        let pass2 = rpassword::read_password()?;
        if pass1 != pass2 {
            bail!("Passphrases don't match.");
        }
        pass1
    };

    let home = key::secrets_home();
    std::fs::create_dir_all(&home)?;

    let (encrypted_key, pub_key) = key::generate_keypair(&passphrase)?;
    std::fs::write(key::key_path(), encrypted_key)?;
    std::fs::write(key::pub_key_path(), pub_key)?;

    eprintln!("✓ Initialized secrets store at {}", home.display());
    Ok(())
}

fn cmd_add(secret_key: &str, value: &str, project: Option<&str>, env: &str) -> Result<()> {
    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;
    let recipient = key::load_public_key()?;

    let existed = vault::check_secret(&identity, project, env, secret_key)?;
    vault::add_secret(&identity, &recipient, project, env, secret_key, value)?;

    if existed {
        eprintln!("✓ Updated {secret_key}");
    } else {
        eprintln!("✓ Added {secret_key}");
    }
    Ok(())
}

fn cmd_get(secret_key: &str, project: Option<&str>, env: &str, force: bool) -> Result<()> {
    use is_terminal::IsTerminal;

    if !force && !std::io::stdout().is_terminal() {
        eprintln!(
            "Error: secrets get requires an interactive terminal. \
             Use 'secrets run' to inject secrets into commands."
        );
        process::exit(1);
    }

    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;

    match vault::get_secret(&identity, project, env, secret_key)? {
        Some(value) => {
            print!("{value}");
            Ok(())
        }
        None => {
            eprintln!("Key not found: {secret_key}");
            process::exit(1);
        }
    }
}

fn cmd_list(project: Option<&str>, env: &str, all: bool) -> Result<()> {
    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;

    if all {
        let home = key::secrets_home();
        let mut dirs: Vec<String> = Vec::new();

        if let Ok(read_dir) = std::fs::read_dir(&home) {
            for entry in read_dir.flatten() {
                if entry.path().is_dir() {
                    dirs.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        dirs.sort();

        let mut first = true;
        for dir_name in &dirs {
            let proj = if dir_name == "default" {
                None
            } else {
                Some(dir_name.as_str())
            };

            let keys = vault::list_secrets(&identity, proj, env)?;
            if keys.is_empty() {
                continue;
            }

            if !first {
                println!();
            }
            first = false;

            println!("[{dir_name}]");
            for k in &keys {
                println!("{k}");
            }
        }
    } else {
        let keys = vault::list_secrets(&identity, project, env)?;
        for k in &keys {
            println!("{k}");
        }
    }

    Ok(())
}

fn cmd_delete(secret_key: &str, project: Option<&str>, env: &str) -> Result<()> {
    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;
    let recipient = key::load_public_key()?;

    let existed = vault::delete_secret(&identity, &recipient, project, env, secret_key)?;

    if existed {
        eprintln!("✓ Deleted {secret_key}");
    } else {
        eprintln!("Key not found: {secret_key}");
        process::exit(1);
    }
    Ok(())
}

fn cmd_check(secret_key: &str, project: Option<&str>, env: &str) -> Result<()> {
    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;

    if vault::check_secret(&identity, project, env, secret_key)? {
        process::exit(0);
    } else {
        process::exit(1);
    }
}

fn cmd_run(project: Option<&str>, env: &str, args: &[String]) -> Result<()> {
    if args.is_empty() {
        bail!("Usage: secrets run -- <command> [args...]");
    }

    if !key::key_path().exists() {
        bail!("Not initialized. Run 'secrets init' first.");
    }

    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;

    // Merge global + project secrets (project wins on collision)
    let mut secrets = vault::read_vault(&identity, None, env)?;
    if let Some(proj) = project {
        let proj_secrets = vault::read_vault(&identity, Some(proj), env)?;
        secrets.extend(proj_secrets);
    }

    let status = process::Command::new(&args[0])
        .args(&args[1..])
        .env_remove("SECRETS_PASSPHRASE")
        .envs(&secrets)
        .status()
        .map_err(|e| anyhow::anyhow!("failed to run '{}': {e}", args[0]))?;

    process::exit(status.code().unwrap_or(1));
}

/// Merges global + project secrets into a sorted map. Project wins on collision.
fn merge_secrets(
    identity: &age::x25519::Identity,
    project: Option<&str>,
    env: &str,
) -> Result<BTreeMap<String, String>> {
    let global = vault::read_vault(identity, None, env)?;
    let mut merged: BTreeMap<String, String> = global.into_iter().collect();

    if let Some(proj) = project {
        let proj_data = vault::read_vault(identity, Some(proj), env)?;
        for (k, v) in proj_data {
            merged.insert(k, v);
        }
    }

    Ok(merged)
}

/// Returns true if a value needs quoting in env format.
fn needs_quoting(value: &str) -> bool {
    value.is_empty()
        || value.contains(|c: char| {
            c.is_whitespace()
                || c == '"'
                || c == '\''
                || c == '\\'
                || c == '$'
                || c == '`'
                || c == '!'
                || c == '#'
                || c == '&'
                || c == '|'
                || c == ';'
                || c == '('
                || c == ')'
                || c == '<'
                || c == '>'
        })
}

/// Escapes a value for double-quoted shell context.
fn shell_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
        .replace('\n', "\\n")
}

fn cmd_export(
    project: Option<&str>,
    env: &str,
    format: Option<&str>,
    encrypted: bool,
) -> Result<()> {
    // --encrypted: dump raw .age file without decrypting
    if encrypted {
        let path = vault::vault_path(project, env);
        if !path.exists() {
            bail!("No vault file at {}", path.display());
        }
        let raw = std::fs::read(&path)?;
        std::io::stdout().write_all(&raw)?;
        return Ok(());
    }

    let passphrase = get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;
    let merged = merge_secrets(&identity, project, env)?;

    match format.unwrap_or("env") {
        "json" => {
            let json = serde_json::to_string_pretty(&merged)?;
            println!("{json}");
        }
        "env" | _ => {
            for (k, v) in &merged {
                if needs_quoting(v) {
                    println!("{k}=\"{}\"", shell_escape(v));
                } else {
                    println!("{k}={v}");
                }
            }
        }
    }

    Ok(())
}
