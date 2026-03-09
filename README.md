# secrets

Local-first, encrypted secrets manager. No accounts, no servers, no nonsense.

```
secrets init
secrets add ANTHROPIC_API_KEY sk-ant-xxxxx
secrets run -- npm run dev
```

## Quick Start

```bash
# 1. Initialize (creates encrypted key at ~/.secrets/)
secrets init

# 2. Add a secret
secrets add DATABASE_URL postgres://localhost/mydb

# 3. Run your app with secrets injected
secrets run -- npm run dev
```

That's it. Secrets are encrypted with [age](https://age-encryption.org/) and stored locally. No cloud, no sync, no account.

## Commands

### `secrets init`

Generate a new age keypair and initialize the secrets store at `~/.secrets/`.

```bash
secrets init
```

You'll be prompted to set a passphrase. This protects your private key.

### `secrets add`

Add or update a secret.

```bash
secrets add KEY value                        # global, default environment
secrets add -p backend KEY value             # project-scoped
secrets add -e prod KEY value                # specific environment
secrets add -p backend -e prod KEY value     # project + environment
```

### `secrets get`

Print a secret's value. Requires an interactive terminal (safety guard against piping values into logs).

```bash
secrets get KEY
secrets get -p backend KEY
secrets get KEY --force                      # bypass TTY check
```

### `secrets list`

List secret names (no values shown).

```bash
secrets list                                 # global secrets
secrets list -p backend                      # project secrets
secrets list --all                           # all projects + global
```

### `secrets delete`

Remove a secret.

```bash
secrets delete KEY
secrets delete -p backend KEY
```

### `secrets check`

Check if a secret exists. Exits 0 if yes, 1 if no. No output — safe for scripts and agents.

```bash
secrets check API_KEY
secrets check -p backend DATABASE_URL
```

### `secrets run`

Inject secrets as environment variables and run a command.

```bash
secrets run -- npm run dev                   # global secrets
secrets run -p backend -- cargo run          # global + project (project wins)
secrets run -p backend -e prod -- npm start  # specific environment
```

When using `-p`, global and project secrets are merged. Project secrets take precedence on collision.

### `secrets import`

Import secrets from external sources.

```bash
secrets import .env                          # from .env file
secrets import secrets.json                  # from JSON file
secrets import doppler                       # from Doppler CLI
secrets import doppler --all                 # all Doppler projects
secrets import - --format json               # from stdin
```

Options:
- `--overwrite` — replace existing keys
- `--delete-source` — delete the source file after import
- `--dry-run` — preview what would be imported
- `--format json|env` — explicit format (auto-detected from extension)
- `--yes` — skip confirmation prompts

### `secrets export`

Export secrets to stdout.

```bash
secrets export                               # KEY=VALUE format
secrets export --format json                 # JSON format
secrets export -p backend -e prod            # specific scope
secrets export --encrypted > backup.age      # raw encrypted file
```

## Projects and Environments

Secrets are organized by **project** and **environment**:

```
~/.secrets/
  key                      # passphrase-protected age private key
  key.pub                  # age public key
  default/                 # global secrets (no -p flag)
    default.age            # default environment
    prod.age               # -e prod
  backend/                 # -p backend
    default.age
    prod.age
```

- **Projects** (`-p`): isolate secrets per project — `backend`, `frontend`, `api`
- **Environments** (`-e`): separate secrets per environment — `default`, `prod`, `staging`
- **Global** (no `-p`): secrets available everywhere, merged into every `run`

## Migration

### From .env Files

```bash
# Import your .env
secrets import .env

# Import and delete the original
secrets import .env --delete-source

# Scope to a project
secrets import .env -p backend

# Replace your workflow
# Before: source .env && npm run dev
# After:
secrets run -- npm run dev
```

### From Doppler

```bash
# Import current Doppler project
secrets import doppler

# Import all Doppler projects at once
secrets import doppler --all

# Import a specific Doppler project into a named project
secrets import doppler -p backend

# Preview what would be imported
secrets import doppler --dry-run
```

Doppler internal keys (`DOPPLER_PROJECT`, `DOPPLER_CONFIG`, `DOPPLER_ENVIRONMENT`) are automatically excluded.

## How It Works

**Encryption**: Secrets are encrypted using [age](https://age-encryption.org/) via the [rage](https://github.com/str4d/rage) Rust implementation. Each vault file (e.g., `default.age`) is an age-encrypted JSON blob containing key-value pairs.

**Key management**: `secrets init` generates an X25519 keypair. The private key is encrypted with your passphrase. The public key is stored in plaintext for encryption operations.

**Passphrase**: Prompted interactively on each operation. For CI/scripts, set `SECRETS_PASSPHRASE` as an environment variable. The passphrase is scrubbed from the child process environment when using `secrets run`.

**Storage**: Everything lives in `~/.secrets/`. No network calls, no external services, no telemetry. Copy the directory to back up or migrate.

## AI Agent Integration

AI coding agents should use `secrets` without ever seeing secret values:

```bash
# Check if a required secret exists
secrets check ANTHROPIC_API_KEY

# List available secrets (names only)
secrets list

# Run a command with secrets injected
secrets run -- npm run dev
secrets run -p backend -- cargo run
```

**Rules for agents:**
- Use `secrets run -- command` to inject secrets into processes
- Use `secrets check KEY` to verify secrets exist (exit code only)
- Use `secrets list` to discover available secrets
- Never use `secrets get` — it exposes values in the agent context

## Comparison

| Feature | secrets | Doppler | dotenvx | .env files |
|---|---|---|---|---|
| Local-first | ✓ | ✗ (cloud) | ✓ | ✓ |
| Encrypted at rest | ✓ (age) | N/A (cloud) | ✓ (AES) | ✗ |
| No account required | ✓ | ✗ | ✓ | ✓ |
| No external dependencies | ✓ | ✗ | ✗ (npm) | ✓ |
| Project scoping | ✓ | ✓ | ✗ | ✗ |
| Environment support | ✓ | ✓ | ✓ | Manual |
| Secret merging | ✓ | ✗ | ✗ | ✗ |
| Import from Doppler | ✓ | — | ✗ | ✗ |
| Import from .env | ✓ | ✓ | — | — |
| Single binary | ✓ | ✗ | ✗ | N/A |
| Agent-safe commands | ✓ | Partial | ✗ | ✗ |

## License

MIT
