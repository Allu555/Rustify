use anyhow::{Context, Result};
use remotedesk_common::DeviceId;
use rusqlite::{params, Connection, OptionalExtension};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Mutex;

/// Persistent SQLite store for registered devices and their Ed25519 public keys.
pub struct DeviceStore {
    conn: Mutex<Connection>,
}

impl DeviceStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).context("open sqlite database")?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS devices (
                 device_id INTEGER PRIMARY KEY,
                 public_key BLOB NOT NULL,
                 last_seen_ms INTEGER NOT NULL,
                 last_addr TEXT NOT NULL
             );",
        )
        .context("initialize devices schema")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Register or update a device. Rejects if `device_id` is already bound to a different public key.
    pub fn upsert_device(
        &self,
        device_id: DeviceId,
        public_key: &[u8; 32],
        last_seen_ms: u64,
        addr: SocketAddr,
    ) -> Result<bool> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?;

        let existing: Option<Vec<u8>> = conn
            .query_row(
                "SELECT public_key FROM devices WHERE device_id = ?1",
                params![device_id.0 as i64],
                |row| row.get(0),
            )
            .optional()?;

        if let Some(existing_pk) = existing {
            if existing_pk.as_slice() != public_key {
                return Ok(false);
            }
            conn.execute(
                "UPDATE devices SET last_seen_ms = ?1, last_addr = ?2 WHERE device_id = ?3",
                params![last_seen_ms as i64, addr.to_string(), device_id.0 as i64],
            )?;
        } else {
            conn.execute(
                "INSERT INTO devices (device_id, public_key, last_seen_ms, last_addr) VALUES (?1, ?2, ?3, ?4)",
                params![
                    device_id.0 as i64,
                    public_key.as_slice(),
                    last_seen_ms as i64,
                    addr.to_string()
                ],
            )?;
        }
        Ok(true)
    }

    pub fn get_public_key(&self, device_id: DeviceId) -> Result<Option<[u8; 32]>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?;
        let pk: Option<Vec<u8>> = conn
            .query_row(
                "SELECT public_key FROM devices WHERE device_id = ?1",
                params![device_id.0 as i64],
                |row| row.get(0),
            )
            .optional()?;
        match pk {
            Some(bytes) if bytes.len() == 32 => {
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                Ok(Some(arr))
            }
            Some(_) => Ok(None),
            None => Ok(None),
        }
    }

    pub fn touch_device(&self, device_id: DeviceId, last_seen_ms: u64, addr: SocketAddr) -> Result<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?;
        conn.execute(
            "UPDATE devices SET last_seen_ms = ?1, last_addr = ?2 WHERE device_id = ?3",
            params![last_seen_ms as i64, addr.to_string(), device_id.0 as i64],
        )?;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use remotedesk_common::DeviceIdentity;

    #[test]
    fn store_prevents_key_hijack() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = DeviceStore::open(&dir.path().join("test.db")).expect("open");
        let id1 = DeviceIdentity::generate();
        let id2 = DeviceIdentity::generate();
        let addr: SocketAddr = "127.0.0.1:5000".parse().expect("addr");

        assert!(store
            .upsert_device(id1.device_id(), &id1.public_key_bytes(), 1000, addr)
            .expect("insert"));
        // Same key succeeds
        assert!(store
            .upsert_device(id1.device_id(), &id1.public_key_bytes(), 2000, addr)
            .expect("update"));
        // Different key for same DeviceId is rejected
        assert!(!store
            .upsert_device(id1.device_id(), &id2.public_key_bytes(), 3000, addr)
            .expect("hijack blocked"));
    }
}
