//! Persistent CLI state at `~/.cryptic/session.json` (mode `0600`).
//!
//! The file holds the opaque session token and the device private keys, so it
//! is created with owner-only permissions and its `Debug` output is redacted.

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::CliError;

/// Environment override for the state directory (used by tests and CI).
pub const HOME_ENV: &str = "CRYPTIC_HOME";

const STATE_DIR: &str = ".cryptic";
const STATE_FILE: &str = "session.json";

/// Everything the CLI remembers between invocations.
#[derive(Clone, Serialize, Deserialize)]
pub struct CliState {
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub ed25519_secret: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_b64")]
    pub x25519_secret: Option<[u8; 32]>,
}

fn default_api_base() -> String {
    crate::DEFAULT_API_BASE.to_string()
}

impl Default for CliState {
    fn default() -> Self {
        Self {
            api_base: default_api_base(),
            session_token: None,
            device_id: None,
            ed25519_secret: None,
            x25519_secret: None,
        }
    }
}

impl fmt::Debug for CliState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliState")
            .field("api_base", &self.api_base)
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "<redacted>"),
            )
            .field("device_id", &self.device_id)
            .field(
                "ed25519_secret",
                &self.ed25519_secret.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "x25519_secret",
                &self.x25519_secret.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

impl Drop for CliState {
    fn drop(&mut self) {
        if let Some(token) = self.session_token.as_mut() {
            token.zeroize();
        }
        if let Some(secret) = self.ed25519_secret.as_mut() {
            secret.zeroize();
        }
        if let Some(secret) = self.x25519_secret.as_mut() {
            secret.zeroize();
        }
    }
}

impl CliState {
    /// `~/.cryptic/session.json`, honouring `CRYPTIC_HOME` when set.
    pub fn path() -> PathBuf {
        let home = std::env::var_os(HOME_ENV)
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::path_in(&home)
    }

    /// State file path for an explicit home directory.
    pub fn path_in(home: &Path) -> PathBuf {
        home.join(STATE_DIR).join(STATE_FILE)
    }

    /// Loads the state file; a missing file yields the default state.
    pub fn load() -> Result<Self, CliError> {
        Self::load_from(&Self::path())
    }

    /// Loads from an explicit path; a missing file yields the default state.
    pub fn load_from(path: &Path) -> Result<Self, CliError> {
        match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|_| CliError::State("state file is corrupt".into())),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(CliError::State(format!("cannot read state file: {err}"))),
        }
    }

    /// Writes the state file with owner-only permissions.
    pub fn save(&self) -> Result<(), CliError> {
        self.save_to(&Self::path())
    }

    /// Writes to an explicit path with owner-only permissions.
    pub fn save_to(&self, path: &Path) -> Result<(), CliError> {
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
        }

        let body = serde_json::to_vec_pretty(self)?;
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        let mut file = options
            .open(path)
            .map_err(|err| CliError::State(format!("cannot open state file: {err}")))?;
        file.write_all(&body)
            .map_err(|err| CliError::State(format!("cannot write state file: {err}")))?;
        file.flush()
            .map_err(|err| CliError::State(format!("cannot flush state file: {err}")))?;

        // `mode` only applies on creation; tighten a pre-existing file too.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|err| CliError::State(format!("cannot chmod state file: {err}")))?;
        }
        Ok(())
    }

    /// Session token, or a fail-closed error when not logged in.
    pub fn require_token(&self) -> Result<&str, CliError> {
        self.session_token.as_deref().ok_or(CliError::NotLoggedIn)
    }

    /// Device id, or a fail-closed error when not enrolled.
    pub fn require_device(&self) -> Result<Uuid, CliError> {
        self.device_id.ok_or(CliError::NotEnrolled)
    }
}

fn create_private_dir(dir: &Path) -> Result<(), CliError> {
    if dir.exists() {
        return Ok(());
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|err| CliError::State(format!("cannot create state directory: {err}")))
}

/// base64 (standard, padded) encoding for the 32-byte secret fields.
mod opt_b64 {
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::keys::{b64, unb64_key};

    pub fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&b64(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let raw = Option::<String>::deserialize(deserializer)?;
        match raw {
            Some(text) => unb64_key(&text).map(Some).map_err(D::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cryptic-cli-test-{tag}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).expect("temp home");
        dir
    }

    fn sample() -> CliState {
        CliState {
            api_base: "http://127.0.0.1:8080".into(),
            session_token: Some("super-secret-session-token".into()),
            device_id: Some(Uuid::new_v4()),
            ed25519_secret: Some([7u8; 32]),
            x25519_secret: Some([9u8; 32]),
        }
    }

    #[test]
    fn debug_redacts_secrets() {
        let state = sample();
        let rendered = format!("{state:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("super-secret-session-token"));
        assert!(!rendered.contains("[7, 7"));
        assert!(!rendered.contains("[9, 9"));
    }

    #[test]
    fn save_load_roundtrip() {
        let home = temp_home("roundtrip");
        let path = CliState::path_in(&home);
        let state = sample();
        state.save_to(&path).expect("saves");

        let loaded = CliState::load_from(&path).expect("loads");
        assert_eq!(loaded.api_base, state.api_base);
        assert_eq!(loaded.session_token, state.session_token);
        assert_eq!(loaded.device_id, state.device_id);
        assert_eq!(loaded.ed25519_secret, state.ed25519_secret);
        assert_eq!(loaded.x25519_secret, state.x25519_secret);

        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn missing_file_yields_default() {
        let home = temp_home("missing");
        let loaded = CliState::load_from(&CliState::path_in(&home)).expect("default");
        assert!(loaded.session_token.is_none());
        assert_eq!(loaded.api_base, crate::DEFAULT_API_BASE);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let home = temp_home("perms");
        let path = CliState::path_in(&home);
        sample().save_to(&path).expect("saves");

        let mode = std::fs::metadata(&path).expect("metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    fn path_honours_home_override() {
        let home = temp_home("home-env");
        // Serialised through a lock: `set_var` is process-global.
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let previous = std::env::var_os(HOME_ENV);
        std::env::set_var(HOME_ENV, &home);
        let path = CliState::path();
        match previous {
            Some(value) => std::env::set_var(HOME_ENV, value),
            None => std::env::remove_var(HOME_ENV),
        }

        assert_eq!(path, home.join(".cryptic").join("session.json"));
        let _ = std::fs::remove_dir_all(&home);
    }
}
