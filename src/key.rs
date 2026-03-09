use std::path::PathBuf;

use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{bail, Context, Result};

/// Returns the base directory for secrets storage.
/// Uses `SECRETS_HOME` env var if set, otherwise `~/.secrets/`.
pub fn secrets_home() -> PathBuf {
    std::env::var("SECRETS_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            dirs::home_dir()
                .expect("could not determine home directory")
                .join(".secrets")
        })
}

pub fn key_path() -> PathBuf {
    secrets_home().join("key")
}

pub fn pub_key_path() -> PathBuf {
    secrets_home().join("key.pub")
}

/// Generates an age keypair and encrypts the private key with the given passphrase.
/// Returns (encrypted_private_key_bytes, public_key_string).
pub fn generate_keypair(passphrase: &str) -> Result<(Vec<u8>, String)> {
    let identity = age::x25519::Identity::generate();
    let pubkey = identity.to_public();

    let identity_str = identity.to_string();
    let secret = SecretString::from(passphrase.to_owned());
    let recipient = age::scrypt::Recipient::new(secret);

    let encrypted = age::encrypt(&recipient, identity_str.expose_secret().as_bytes())
        .context("failed to encrypt private key")?;

    Ok((encrypted, pubkey.to_string()))
}

/// Reads the encrypted key file and decrypts it with the given passphrase.
pub fn load_private_key(passphrase: &str) -> Result<age::x25519::Identity> {
    let encrypted = std::fs::read(key_path()).context("failed to read key file")?;

    let secret = SecretString::from(passphrase.to_owned());
    let scrypt_identity = age::scrypt::Identity::new(secret);

    let decrypted = age::decrypt(&scrypt_identity, &encrypted)
        .map_err(|e| anyhow::anyhow!("failed to decrypt key: {e}"))?;

    let identity_str =
        String::from_utf8(decrypted).context("key file contains invalid UTF-8")?;

    identity_str
        .trim()
        .parse::<age::x25519::Identity>()
        .map_err(|e| anyhow::anyhow!("failed to parse identity: {e}"))
}

/// Gets the passphrase from SECRETS_PASSPHRASE env var or interactive prompt.
pub fn get_passphrase() -> Result<String> {
    if let Ok(pass) = std::env::var("SECRETS_PASSPHRASE") {
        return Ok(pass);
    }
    eprint!("Enter passphrase: ");
    rpassword::read_password().context("failed to read passphrase")
}

/// Gets a new passphrase (with confirmation) or from env var.
pub fn get_new_passphrase() -> Result<String> {
    if let Ok(pass) = std::env::var("SECRETS_PASSPHRASE") {
        return Ok(pass);
    }
    eprint!("Enter passphrase: ");
    let pass1 = rpassword::read_password().context("failed to read passphrase")?;
    eprint!("Confirm passphrase: ");
    let pass2 = rpassword::read_password().context("failed to read passphrase")?;
    if pass1 != pass2 {
        bail!("Passphrases don't match.");
    }
    Ok(pass1)
}

/// Reads the public key file.
pub fn load_public_key() -> Result<age::x25519::Recipient> {
    let pubkey_str =
        std::fs::read_to_string(pub_key_path()).context("failed to read public key file")?;

    pubkey_str
        .trim()
        .parse::<age::x25519::Recipient>()
        .map_err(|e| anyhow::anyhow!("failed to parse public key: {e}"))
}
