use anyhow::Result;
use arboard::{Clipboard, ImageData};
use remotedesk_common::ClipboardPayload;
use std::borrow::Cow;

/// Platform clipboard provider trait.
pub trait ClipboardProvider: Send {
    fn read_if_changed(&mut self) -> Result<Option<(ClipboardPayload, [u8; 32])>>;
    fn write_remote(&mut self, payload: &ClipboardPayload, content_hash: [u8; 32]) -> Result<()>;
}

/// Cross-platform clipboard provider backed by `arboard` with BLAKE3 loop prevention.
pub struct ArboardClipboard {
    clipboard: Clipboard,
    last_hash: Option<[u8; 32]>,
    enabled: bool,
}

impl ArboardClipboard {
    pub fn new() -> Result<Self> {
        let clipboard = Clipboard::new()?;
        Ok(Self {
            clipboard,
            last_hash: None,
            enabled: true,
        })
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn hash_payload(payload: &ClipboardPayload) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        match payload {
            ClipboardPayload::Text(t) => {
                hasher.update(b"text:");
                hasher.update(t.as_bytes());
            }
            ClipboardPayload::ImageRgba {
                width,
                height,
                rgba,
            } => {
                hasher.update(b"img:");
                hasher.update(&width.to_le_bytes());
                hasher.update(&height.to_le_bytes());
                hasher.update(rgba);
            }
            ClipboardPayload::FileList(files) => {
                hasher.update(b"files:");
                for f in files {
                    hasher.update(f.as_bytes());
                    hasher.update(b"\0");
                }
            }
        }
        *hasher.finalize().as_bytes()
    }
}

impl ClipboardProvider for ArboardClipboard {
    fn read_if_changed(&mut self) -> Result<Option<(ClipboardPayload, [u8; 32])>> {
        if !self.enabled {
            return Ok(None);
        }
        if let Ok(text) = self.clipboard.get_text() {
            if !text.is_empty() {
                let payload = ClipboardPayload::Text(text);
                let hash = Self::hash_payload(&payload);
                if self.last_hash == Some(hash) {
                    return Ok(None);
                }
                self.last_hash = Some(hash);
                return Ok(Some((payload, hash)));
            }
        }
        if let Ok(img) = self.clipboard.get_image() {
            let payload = ClipboardPayload::ImageRgba {
                width: img.width as u32,
                height: img.height as u32,
                rgba: img.bytes.into_owned(),
            };
            let hash = Self::hash_payload(&payload);
            if self.last_hash == Some(hash) {
                return Ok(None);
            }
            self.last_hash = Some(hash);
            return Ok(Some((payload, hash)));
        }
        Ok(None)
    }

    fn write_remote(&mut self, payload: &ClipboardPayload, content_hash: [u8; 32]) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if self.last_hash == Some(content_hash) {
            return Ok(());
        }
        self.last_hash = Some(content_hash);
        match payload {
            ClipboardPayload::Text(text) => {
                self.clipboard.set_text(text.clone())?;
            }
            ClipboardPayload::ImageRgba {
                width,
                height,
                rgba,
            } => {
                self.clipboard.set_image(ImageData {
                    width: *width as usize,
                    height: *height as usize,
                    bytes: Cow::Borrowed(rgba),
                })?;
            }
            ClipboardPayload::FileList(files) => {
                self.clipboard.set_text(files.join("\n"))?;
            }
        }
        Ok(())
    }
}
