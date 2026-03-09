use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result};

use crate::key;

/// Returns the path to a vault file.
/// Global secrets: `~/.secrets/default/{env}.age`
/// Project secrets: `~/.secrets/{project}/{env}.age`
pub fn vault_path(project: Option<&str>, env: &str) -> PathBuf {
    let dir_name = project.unwrap_or("default");
    key::secrets_home().join(dir_name).join(format!("{env}.age"))
}

/// Creates the directory structure for a vault.
pub fn ensure_dir(project: Option<&str>) -> Result<()> {
    let dir_name = project.unwrap_or("default");
    let path = key::secrets_home().join(dir_name);
    std::fs::create_dir_all(&path)
        .with_context(|| format!("failed to create directory: {}", path.display()))
}

/// Decrypts and deserializes a vault file. Returns an empty map if the file doesn't exist.
pub fn read_vault(
    identity: &age::x25519::Identity,
    project: Option<&str>,
    env: &str,
) -> Result<HashMap<String, String>> {
    let path = vault_path(project, env);
    if !path.exists() {
        return Ok(HashMap::new());
    }

    let encrypted = std::fs::read(&path)
        .with_context(|| format!("failed to read vault: {}", path.display()))?;

    let decrypted = age::decrypt(identity, &encrypted)
        .map_err(|e| anyhow::anyhow!("failed to decrypt vault: {e}"))?;

    serde_json::from_slice(&decrypted).context("failed to parse vault JSON")
}

/// Serializes and encrypts a vault, writing it atomically.
pub fn write_vault(
    recipient: &age::x25519::Recipient,
    project: Option<&str>,
    env: &str,
    data: &HashMap<String, String>,
) -> Result<()> {
    ensure_dir(project)?;
    let path = vault_path(project, env);

    let json = serde_json::to_vec(data).context("failed to serialize vault")?;

    let encrypted =
        age::encrypt(recipient, &json).context("failed to encrypt vault")?;

    // Atomic write: temp file + rename
    let file_name = path
        .file_name()
        .expect("vault path has no file name")
        .to_string_lossy();
    let temp_path = path.with_file_name(format!(".{file_name}.tmp"));

    std::fs::write(&temp_path, &encrypted)
        .with_context(|| format!("failed to write temp file: {}", temp_path.display()))?;
    std::fs::rename(&temp_path, &path)
        .with_context(|| format!("failed to rename temp file to: {}", path.display()))
}

/// Adds or updates a secret in the vault.
pub fn add_secret(
    identity: &age::x25519::Identity,
    recipient: &age::x25519::Recipient,
    project: Option<&str>,
    env: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    let mut data = read_vault(identity, project, env)?;
    data.insert(key.to_string(), value.to_string());
    write_vault(recipient, project, env, &data)
}

/// Retrieves a secret from the vault.
pub fn get_secret(
    identity: &age::x25519::Identity,
    project: Option<&str>,
    env: &str,
    key: &str,
) -> Result<Option<String>> {
    let data = read_vault(identity, project, env)?;
    Ok(data.get(key).cloned())
}

/// Lists all secret keys in the vault, sorted alphabetically.
pub fn list_secrets(
    identity: &age::x25519::Identity,
    project: Option<&str>,
    env: &str,
) -> Result<Vec<String>> {
    let data = read_vault(identity, project, env)?;
    let mut keys: Vec<String> = data.into_keys().collect();
    keys.sort();
    Ok(keys)
}

/// Deletes a secret from the vault. Returns whether the key existed.
pub fn delete_secret(
    identity: &age::x25519::Identity,
    recipient: &age::x25519::Recipient,
    project: Option<&str>,
    env: &str,
    key: &str,
) -> Result<bool> {
    let mut data = read_vault(identity, project, env)?;
    let existed = data.remove(key).is_some();
    if existed {
        write_vault(recipient, project, env, &data)?;
    }
    Ok(existed)
}

/// Checks whether a secret exists in the vault.
pub fn check_secret(
    identity: &age::x25519::Identity,
    project: Option<&str>,
    env: &str,
    key: &str,
) -> Result<bool> {
    let data = read_vault(identity, project, env)?;
    Ok(data.contains_key(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn setup_test_env() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("failed to create temp dir");
        // SAFETY: tests are serialized by TEST_LOCK so no concurrent mutation
        unsafe { std::env::set_var("SECRETS_HOME", dir.path()) };
        dir
    }

    fn test_keypair() -> (age::x25519::Identity, age::x25519::Recipient) {
        let identity = age::x25519::Identity::generate();
        let recipient = identity.to_public();
        (identity, recipient)
    }

    #[test]
    fn vault_read_write_round_trip() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        let mut data = HashMap::new();
        data.insert("DB_HOST".to_string(), "localhost".to_string());
        data.insert("DB_PORT".to_string(), "5432".to_string());

        write_vault(&recipient, None, "default", &data).unwrap();
        let loaded = read_vault(&identity, None, "default").unwrap();

        assert_eq!(loaded, data);
    }

    #[test]
    fn empty_vault_returns_empty_map() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, _) = test_keypair();

        let result = read_vault(&identity, None, "default").unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn add_and_get_secret() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        add_secret(&identity, &recipient, None, "default", "API_KEY", "sk-123").unwrap();

        let value = get_secret(&identity, None, "default", "API_KEY").unwrap();
        assert_eq!(value, Some("sk-123".to_string()));
    }

    #[test]
    fn get_missing_secret_returns_none() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, _) = test_keypair();

        let value = get_secret(&identity, None, "default", "NOPE").unwrap();
        assert_eq!(value, None);
    }

    #[test]
    fn list_secrets_sorted() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        add_secret(&identity, &recipient, None, "default", "ZEBRA", "z").unwrap();
        add_secret(&identity, &recipient, None, "default", "APPLE", "a").unwrap();
        add_secret(&identity, &recipient, None, "default", "MANGO", "m").unwrap();

        let keys = list_secrets(&identity, None, "default").unwrap();
        assert_eq!(keys, vec!["APPLE", "MANGO", "ZEBRA"]);
    }

    #[test]
    fn delete_existing_secret() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        add_secret(&identity, &recipient, None, "default", "TMP", "val").unwrap();
        let existed = delete_secret(&identity, &recipient, None, "default", "TMP").unwrap();
        assert!(existed);

        let value = get_secret(&identity, None, "default", "TMP").unwrap();
        assert_eq!(value, None);
    }

    #[test]
    fn delete_nonexistent_returns_false() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        let existed = delete_secret(&identity, &recipient, None, "default", "NOPE").unwrap();
        assert!(!existed);
    }

    #[test]
    fn check_secret_exists_and_missing() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        assert!(!check_secret(&identity, None, "default", "KEY").unwrap());

        add_secret(&identity, &recipient, None, "default", "KEY", "val").unwrap();
        assert!(check_secret(&identity, None, "default", "KEY").unwrap());
    }

    #[test]
    fn project_scoped_vault_isolation() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        add_secret(&identity, &recipient, None, "default", "SHARED", "global").unwrap();
        add_secret(
            &identity,
            &recipient,
            Some("backend"),
            "default",
            "SHARED",
            "project",
        )
        .unwrap();

        let global = get_secret(&identity, None, "default", "SHARED").unwrap();
        let project = get_secret(&identity, Some("backend"), "default", "SHARED").unwrap();

        assert_eq!(global, Some("global".to_string()));
        assert_eq!(project, Some("project".to_string()));
    }

    #[test]
    fn environment_isolation() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();
        let (identity, recipient) = test_keypair();

        add_secret(&identity, &recipient, None, "default", "DB", "dev-db").unwrap();
        add_secret(&identity, &recipient, None, "prod", "DB", "prod-db").unwrap();

        let dev = get_secret(&identity, None, "default", "DB").unwrap();
        let prod = get_secret(&identity, None, "prod", "DB").unwrap();

        assert_eq!(dev, Some("dev-db".to_string()));
        assert_eq!(prod, Some("prod-db".to_string()));
    }

    #[test]
    fn key_generation_round_trip() {
        let _lock = TEST_LOCK.lock().unwrap();
        let _dir = setup_test_env();

        let passphrase = "test-passphrase-123";
        let (encrypted_key, pub_key_str) = key::generate_keypair(passphrase).unwrap();

        // Write key files
        let home = key::secrets_home();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(key::key_path(), &encrypted_key).unwrap();
        std::fs::write(key::pub_key_path(), &pub_key_str).unwrap();

        // Load them back
        let loaded_identity = key::load_private_key(passphrase).unwrap();
        let loaded_recipient = key::load_public_key().unwrap();

        // The loaded identity's public key should match the loaded recipient
        assert_eq!(loaded_identity.to_public(), loaded_recipient);
    }
}
