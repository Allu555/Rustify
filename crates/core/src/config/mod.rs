use remotedesk_common::config::{load_toml_or_default, save_toml, TofuEntry};
use remotedesk_common::DeviceId;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressBookEntry {
    pub device_id: u32,
    pub alias: String,
    pub favorite: bool,
    pub last_connected_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub device_id: u32,
    pub direction: String,
    pub timestamp_unix: u64,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub server_addr: String,
    pub stun_addr: String,
    pub device_name: String,
    /// Optional Argon2id PHC hash for unattended access to this machine.
    pub unattended_password_hash: Option<String>,
    pub dark_theme: bool,
    pub record_sessions_locally: bool,
    pub recording_dir: PathBuf,
    pub download_dir: PathBuf,
    pub tofu_peers: Vec<TofuEntry>,
    pub address_book: Vec<AddressBookEntry>,
    pub history: Vec<HistoryEntry>,
}

impl Default for AppConfig {
    fn default() -> Self {
        let base = directories::ProjectDirs::from("io", "remotedesk", "RemoteDesk")
            .map(|d| d.data_local_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            server_addr: "127.0.0.1:21116".to_string(),
            stun_addr: "127.0.0.1:21117".to_string(),
            device_name: "My Desktop".to_string(),
            unattended_password_hash: None,
            dark_theme: true,
            record_sessions_locally: false,
            recording_dir: base.join("recordings"),
            download_dir: base.join("downloads"),
            tofu_peers: Vec::new(),
            address_book: Vec::new(),
            history: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn default_config_dir() -> PathBuf {
        directories::ProjectDirs::from("io", "remotedesk", "RemoteDesk")
            .map(|d| d.config_dir().to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."))
    }

    pub fn load(path: &Path) -> remotedesk_common::Result<Self> {
        load_toml_or_default(path)
    }

    pub fn save(&self, path: &Path) -> remotedesk_common::Result<()> {
        save_toml(path, self)
    }

    /// Check or record a TOFU peer fingerprint. Returns `Ok(true)` if newly trusted or matching,
    /// `Ok(false)` if the key changed (MITM warning!).
    pub fn verify_or_trust_tofu(&mut self, id: DeviceId, pubkey: &[u8; 32]) -> (bool, String, bool) {
        let fp = remotedesk_common::format_fingerprint(pubkey);
        let pk_hex = hex::encode(pubkey);
        if let Some(existing) = self.tofu_peers.iter().find(|e| e.device_id == id.0) {
            let matches = existing.public_key_hex == pk_hex;
            return (matches, fp, false);
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.tofu_peers.push(TofuEntry {
            device_id: id.0,
            public_key_hex: pk_hex,
            fingerprint: fp.clone(),
            first_seen_unix: now,
        });
        (true, fp, true)
    }
}
