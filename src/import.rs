use std::collections::HashMap;
use std::io::Read;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::{key, vault};

const DOPPLER_INTERNAL_KEYS: &[&str] = &[
    "DOPPLER_PROJECT",
    "DOPPLER_CONFIG",
    "DOPPLER_ENVIRONMENT",
];

pub struct ImportOptions {
    pub project: Option<String>,
    pub env: String,
    pub format: Option<String>,
    pub overwrite: bool,
    pub delete_source: bool,
    pub dry_run: bool,
    pub all: bool,
    pub yes: bool,
}

pub fn cmd_import(source: &str, opts: &ImportOptions) -> Result<()> {
    if source == "doppler" && opts.all {
        return cmd_import_doppler_all(opts);
    }

    let secrets = match source {
        "doppler" => import_doppler(opts.project.as_deref())?,
        "-" => import_stdin(opts.format.as_deref())?,
        path => import_file(path, opts.format.as_deref())?,
    };

    if secrets.is_empty() {
        eprintln!("No secrets found to import.");
        return Ok(());
    }

    if opts.dry_run {
        let mut keys: Vec<&str> = secrets.keys().map(|k| k.as_str()).collect();
        keys.sort();
        eprintln!("Would import: {} ({} keys)", keys.join(", "), keys.len());
        return Ok(());
    }

    let passphrase = key::get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;
    let recipient = key::load_public_key()?;

    let mut existing = vault::read_vault(&identity, opts.project.as_deref(), &opts.env)?;

    let mut imported = 0;
    let mut skipped = 0;

    for (k, v) in &secrets {
        if existing.contains_key(k) && !opts.overwrite {
            eprintln!("  skip: {k} (already exists, use --overwrite)");
            skipped += 1;
        } else {
            existing.insert(k.clone(), v.clone());
            imported += 1;
        }
    }

    vault::write_vault(&recipient, opts.project.as_deref(), &opts.env, &existing)?;

    let scope = match &opts.project {
        Some(p) => format!(" into project '{p}'"),
        None => String::new(),
    };

    eprintln!("✓ Imported {imported} secrets{scope}");
    if skipped > 0 {
        eprintln!("  ({skipped} skipped — already exist)");
    }

    if opts.delete_source && source != "doppler" && source != "-" {
        if !opts.yes {
            eprint!("Delete source file '{source}'? [y/N] ");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer)?;
            if !answer.trim().eq_ignore_ascii_case("y") {
                eprintln!("Source file kept.");
                return Ok(());
            }
        }
        std::fs::remove_file(source)
            .with_context(|| format!("failed to delete source file: {source}"))?;
        eprintln!("✓ Deleted source file: {source}");
    }

    Ok(())
}

fn detect_format(path: &str, explicit: Option<&str>) -> &'static str {
    if let Some(fmt) = explicit {
        return match fmt {
            "json" => "json",
            "env" | "dotenv" => "env",
            _ => "env",
        };
    }
    if path.ends_with(".json") {
        "json"
    } else {
        "env"
    }
}

fn import_file(path: &str, format: Option<&str>) -> Result<HashMap<String, String>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read file: {path}"))?;

    match detect_format(path, format) {
        "json" => parse_json(&content),
        _ => parse_dotenv(&content),
    }
}

fn import_stdin(format: Option<&str>) -> Result<HashMap<String, String>> {
    let format = format.ok_or_else(|| {
        anyhow::anyhow!(
            "--format is required when reading from stdin (use --format json or --format env)"
        )
    })?;

    let mut content = String::new();
    std::io::stdin()
        .read_to_string(&mut content)
        .context("failed to read from stdin")?;

    match format {
        "json" => parse_json(&content),
        "env" | "dotenv" => parse_dotenv(&content),
        other => bail!("unsupported format: {other} (use json or env)"),
    }
}

fn import_doppler(project: Option<&str>) -> Result<HashMap<String, String>> {
    check_doppler_installed()?;

    let mut cmd = Command::new("doppler");
    cmd.args(["secrets", "download", "--no-file", "--format=json"]);

    if let Some(proj) = project {
        cmd.args(["-p", proj, "-c", "dev"]);
    }

    let output = cmd.output().context("failed to run doppler")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("doppler failed: {stderr}");
    }

    let content =
        String::from_utf8(output.stdout).context("doppler output is not valid UTF-8")?;

    let mut secrets = parse_json(&content)?;
    for k in DOPPLER_INTERNAL_KEYS {
        secrets.remove(*k);
    }

    Ok(secrets)
}

fn cmd_import_doppler_all(opts: &ImportOptions) -> Result<()> {
    check_doppler_installed()?;

    let output = Command::new("doppler")
        .args(["projects", "--json"])
        .output()
        .context("failed to run doppler projects")?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("doppler projects failed: {stderr}");
    }

    let content =
        String::from_utf8(output.stdout).context("doppler output is not valid UTF-8")?;

    let projects: Vec<serde_json::Value> =
        serde_json::from_str(&content).context("failed to parse doppler projects output")?;

    if opts.dry_run {
        let names: Vec<&str> = projects
            .iter()
            .filter_map(|p| p["name"].as_str())
            .collect();
        eprintln!(
            "Would import from {} Doppler projects: {}",
            names.len(),
            names.join(", ")
        );
        return Ok(());
    }

    let passphrase = key::get_passphrase()?;
    let identity = key::load_private_key(&passphrase)?;
    let recipient = key::load_public_key()?;

    let mut total_imported = 0;

    for proj in &projects {
        let name = proj["name"].as_str().unwrap_or_default();
        if name.is_empty() {
            continue;
        }

        let output = Command::new("doppler")
            .args([
                "secrets",
                "download",
                "--no-file",
                "--format=json",
                "-p",
                name,
                "-c",
                "dev",
            ])
            .output()
            .with_context(|| format!("failed to run doppler for project {name}"))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            eprintln!("  warning: skipping project {name}: {stderr}");
            continue;
        }

        let content = String::from_utf8(output.stdout)
            .with_context(|| format!("doppler output for {name} is not valid UTF-8"))?;

        let mut secrets = parse_json(&content)?;
        for k in DOPPLER_INTERNAL_KEYS {
            secrets.remove(*k);
        }

        if secrets.is_empty() {
            continue;
        }

        let mut existing = vault::read_vault(&identity, Some(name), &opts.env)?;
        let mut imported = 0;

        for (k, v) in &secrets {
            if existing.contains_key(k) && !opts.overwrite {
                continue;
            }
            existing.insert(k.clone(), v.clone());
            imported += 1;
        }

        vault::write_vault(&recipient, Some(name), &opts.env, &existing)?;
        eprintln!("  ✓ {name}: {imported} secrets");
        total_imported += imported;
    }

    eprintln!(
        "✓ Imported {total_imported} secrets from {} Doppler projects",
        projects.len()
    );

    Ok(())
}

fn check_doppler_installed() -> Result<()> {
    let result = Command::new("which").arg("doppler").output();

    match result {
        Ok(output) if output.status.success() => Ok(()),
        _ => bail!(
            "Doppler CLI not found. Install it:\n  \
             brew install dopplerhq/cli/doppler\n  \
             Then: doppler login"
        ),
    }
}

/// Parses a .env file into key-value pairs.
/// Handles comments, empty lines, quoted values, inline comments,
/// multi-line quoted values, and `export` prefix.
pub fn parse_dotenv(content: &str) -> Result<HashMap<String, String>> {
    let mut result = HashMap::new();
    let mut lines = content.lines().peekable();

    while let Some(line) = lines.next() {
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);

        let Some(eq_pos) = trimmed.find('=') else {
            continue;
        };

        let key = trimmed[..eq_pos].trim().to_string();
        let raw_value = trimmed[eq_pos + 1..].trim();

        if key.is_empty() {
            continue;
        }

        let value = if raw_value.starts_with('"') {
            parse_quoted_value(raw_value, &mut lines, '"')
        } else if raw_value.starts_with('\'') {
            parse_quoted_value(raw_value, &mut lines, '\'')
        } else {
            strip_inline_comment(raw_value).to_string()
        };

        result.insert(key, value);
    }

    Ok(result)
}

fn parse_quoted_value<'a, I>(first_part: &str, lines: &mut std::iter::Peekable<I>, quote: char) -> String
where
    I: Iterator<Item = &'a str>,
{
    let rest = &first_part[1..];

    // Closing quote on same line
    if let Some(end) = rest.find(quote) {
        return rest[..end].to_string();
    }

    // Multi-line: accumulate until closing quote
    let mut value = rest.to_string();
    for next_line in lines.by_ref() {
        if let Some(end) = next_line.find(quote) {
            value.push('\n');
            value.push_str(&next_line[..end]);
            return value;
        }
        value.push('\n');
        value.push_str(next_line);
    }

    // Never found closing quote — return what we have
    value
}

fn strip_inline_comment(value: &str) -> &str {
    // Only treat ` #` (space + hash) as inline comment for unquoted values
    if let Some(pos) = value.find(" #") {
        value[..pos].trim_end()
    } else {
        value
    }
}

/// Parses a flat JSON object into key-value pairs.
/// Keys must map to scalar values (strings, numbers, booleans, null).
pub fn parse_json(content: &str) -> Result<HashMap<String, String>> {
    let obj: serde_json::Value =
        serde_json::from_str(content).context("failed to parse JSON")?;

    let map = obj
        .as_object()
        .context("JSON must be a flat object (e.g., {\"KEY\": \"VALUE\"})")?;

    let mut result = HashMap::new();
    for (k, v) in map {
        let value = match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => n.to_string(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Null => String::new(),
            _ => bail!(
                "key '{k}' has a non-scalar value — JSON must be a flat string→string object"
            ),
        };
        result.insert(k.clone(), value);
    }

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dotenv_basic() {
        let input = "API_KEY=sk-123\nDB_URL=postgres://localhost\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["API_KEY"], "sk-123");
        assert_eq!(result["DB_URL"], "postgres://localhost");
    }

    #[test]
    fn dotenv_comments_and_blanks() {
        let input = "# This is a comment\n\nKEY=value\n  # another comment\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result["KEY"], "value");
    }

    #[test]
    fn dotenv_quoted_values() {
        let input = "SINGLE='hello world'\nDOUBLE=\"hello world\"\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["SINGLE"], "hello world");
        assert_eq!(result["DOUBLE"], "hello world");
    }

    #[test]
    fn dotenv_export_prefix() {
        let input = "export API_KEY=sk-123\nexport DB=postgres\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["API_KEY"], "sk-123");
        assert_eq!(result["DB"], "postgres");
    }

    #[test]
    fn dotenv_inline_comments() {
        let input = "KEY=value # this is a comment\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["KEY"], "value");
    }

    #[test]
    fn dotenv_multiline_quoted() {
        let input = "MSG=\"hello\nworld\"\nOTHER=val\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["MSG"], "hello\nworld");
        assert_eq!(result["OTHER"], "val");
    }

    #[test]
    fn json_flat_object() {
        let input = r#"{"API_KEY": "sk-123", "DB_URL": "postgres://localhost"}"#;
        let result = parse_json(input).unwrap();
        assert_eq!(result["API_KEY"], "sk-123");
        assert_eq!(result["DB_URL"], "postgres://localhost");
    }

    #[test]
    fn json_scalar_types() {
        let input = r#"{"STR": "hello", "NUM": 42, "BOOL": true, "NIL": null}"#;
        let result = parse_json(input).unwrap();
        assert_eq!(result["STR"], "hello");
        assert_eq!(result["NUM"], "42");
        assert_eq!(result["BOOL"], "true");
        assert_eq!(result["NIL"], "");
    }

    #[test]
    fn json_nested_fails() {
        let input = r#"{"KEY": {"nested": "value"}}"#;
        assert!(parse_json(input).is_err());
    }

    #[test]
    fn json_array_fails() {
        let input = r#"["not", "an", "object"]"#;
        assert!(parse_json(input).is_err());
    }

    #[test]
    fn dotenv_no_value() {
        let input = "KEY=\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["KEY"], "");
    }

    #[test]
    fn dotenv_empty_quoted() {
        let input = "KEY=\"\"\n";
        let result = parse_dotenv(input).unwrap();
        assert_eq!(result["KEY"], "");
    }

    #[test]
    fn detect_format_explicit() {
        assert_eq!(detect_format("file.txt", Some("json")), "json");
        assert_eq!(detect_format("file.json", Some("env")), "env");
    }

    #[test]
    fn detect_format_from_extension() {
        assert_eq!(detect_format("secrets.json", None), "json");
        assert_eq!(detect_format(".env", None), "env");
        assert_eq!(detect_format("file.txt", None), "env");
    }
}
