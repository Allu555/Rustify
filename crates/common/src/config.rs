use crate::error::Result;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs;
use std::path::Path;

/// Load a TOML config file or return `T::default()` if the file does not exist.
pub fn load_toml_or_default<T: DeserializeOwned + Default>(path: &Path) -> Result<T> {
    if !path.exists() {
        return Ok(T::default());
    }
    let raw = fs::read_to_string(path)?;
    let parsed = toml::from_str(&raw)
        .map_err(|e| crate::error::CommonError::Serialization(format!("toml parse: {e}")))?;
    Ok(parsed)
}

/// Save a config struct as pretty TOML.
pub fn save_toml<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let raw = toml::to_string_pretty(value)
        .map_err(|e| crate::error::CommonError::Serialization(format!("toml serialize: {e}")))?;
    fs::write(path, raw)?;
    Ok(())
}

/// Trusted On First Use (TOFU) peer fingerprint entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TofuEntry {
    pub device_id: u32,
    pub public_key_hex: String,
    pub fingerprint: String,
    pub first_seen_unix: u64,
}
