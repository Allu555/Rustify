use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatEntry {
    pub sender_name: String,
    pub timestamp_ms: u64,
    pub text: String,
    pub is_local: bool,
}

/// In-session text chat log.
#[derive(Debug, Default)]
pub struct ChatLog {
    pub entries: Vec<ChatEntry>,
}

impl ChatLog {
    pub fn push_local(&mut self, sender_name: &str, text: String) -> ChatEntry {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let entry = ChatEntry {
            sender_name: sender_name.to_string(),
            timestamp_ms,
            text,
            is_local: true,
        };
        self.entries.push(entry.clone());
        entry
    }

    pub fn push_remote(&mut self, sender_name: String, timestamp_ms: u64, text: String) {
        self.entries.push(ChatEntry {
            sender_name,
            timestamp_ms,
            text,
            is_local: false,
        });
    }
}
