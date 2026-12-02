use anyhow::{Context, Result};
use remotedesk_common::FileTransferMessage;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferStatus {
    Pending,
    InProgress,
    Paused,
    Completed,
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct TransferProgress {
    pub transfer_id: u64,
    pub filename: String,
    pub total_bytes: u64,
    pub transferred_bytes: u64,
    pub is_outgoing: bool,
    pub status: TransferStatus,
}

struct OutgoingTransfer {
    path: PathBuf,
    filename: String,
    total_bytes: u64,
    offset: u64,
    chunk_size: u32,
    status: TransferStatus,
}

struct IncomingTransfer {
    part_path: PathBuf,
    final_path: PathBuf,
    filename: String,
    total_bytes: u64,
    expected_blake3: [u8; 32],
    received_bytes: u64,
    status: TransferStatus,
}

/// Chunked, resumable file transfer engine with BLAKE3 integrity verification.
pub struct FileTransferManager {
    download_dir: PathBuf,
    outgoing: HashMap<u64, OutgoingTransfer>,
    incoming: HashMap<u64, IncomingTransfer>,
    next_id: u64,
}

impl FileTransferManager {
    pub fn new(download_dir: PathBuf) -> Self {
        Self {
            download_dir,
            outgoing: HashMap::new(),
            incoming: HashMap::new(),
            next_id: 1,
        }
    }

    /// Initiate an outgoing file transfer offer.
    pub fn create_offer(&mut self, path: &Path) -> Result<FileTransferMessage> {
        let meta = std::fs::metadata(path).context("stat outgoing file")?;
        let total_bytes = meta.len();
        let filename = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin")
            .to_string();

        let blake3_total = hash_file_blake3(path)?;
        let transfer_id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        self.outgoing.insert(
            transfer_id,
            OutgoingTransfer {
                path: path.to_path_buf(),
                filename: filename.clone(),
                total_bytes,
                offset: 0,
                chunk_size: DEFAULT_CHUNK_SIZE,
                status: TransferStatus::Pending,
            },
        );

        Ok(FileTransferMessage::Offer {
            transfer_id,
            filename,
            total_bytes,
            blake3_total,
            chunk_size: DEFAULT_CHUNK_SIZE,
        })
    }

    /// Read the next chunk for an active outgoing transfer.
    pub fn next_outgoing_chunk(&mut self, transfer_id: u64) -> Result<Option<FileTransferMessage>> {
        let Some(tr) = self.outgoing.get_mut(&transfer_id) else {
            return Ok(None);
        };
        if tr.status != TransferStatus::InProgress {
            return Ok(None);
        }
        if tr.offset >= tr.total_bytes {
            tr.status = TransferStatus::Completed;
            return Ok(Some(FileTransferMessage::Complete {
                transfer_id,
                verified: true,
            }));
        }

        let mut file = File::open(&tr.path)?;
        file.seek(SeekFrom::Start(tr.offset))?;
        let to_read = (tr.chunk_size as u64).min(tr.total_bytes - tr.offset) as usize;
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)?;
        let blake3_chunk = *blake3::hash(&buf).as_bytes();
        let offset = tr.offset;
        tr.offset += to_read as u64;

        Ok(Some(FileTransferMessage::Chunk {
            transfer_id,
            offset,
            blake3_chunk,
            data: buf,
        }))
    }

    /// Handle an incoming `FileTransferMessage` and return an optional response message.
    pub fn handle_message(
        &mut self,
        msg: FileTransferMessage,
    ) -> Result<Option<FileTransferMessage>> {
        match msg {
            FileTransferMessage::Offer {
                transfer_id,
                filename,
                total_bytes,
                blake3_total,
                chunk_size: _,
            } => {
                std::fs::create_dir_all(&self.download_dir)?;
                let safe_name = Path::new(&filename)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("received.bin")
                    .to_string();
                let final_path = self.download_dir.join(&safe_name);
                let part_path = self.download_dir.join(format!("{safe_name}.part"));
                let resume_offset = if part_path.exists() {
                    std::fs::metadata(&part_path)?.len().min(total_bytes)
                } else {
                    0
                };
                self.incoming.insert(
                    transfer_id,
                    IncomingTransfer {
                        part_path,
                        final_path,
                        filename: safe_name,
                        total_bytes,
                        expected_blake3: blake3_total,
                        received_bytes: resume_offset,
                        status: TransferStatus::InProgress,
                    },
                );
                Ok(Some(FileTransferMessage::Accept {
                    transfer_id,
                    resume_offset,
                }))
            }
            FileTransferMessage::Accept {
                transfer_id,
                resume_offset,
            } => {
                if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
                    tr.offset = resume_offset.min(tr.total_bytes);
                    tr.status = TransferStatus::InProgress;
                }
                Ok(None)
            }
            FileTransferMessage::Reject {
                transfer_id,
                reason,
            } => {
                if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
                    tr.status = TransferStatus::Failed(reason);
                }
                Ok(None)
            }
            FileTransferMessage::Chunk {
                transfer_id,
                offset,
                blake3_chunk,
                data,
            } => {
                let Some(tr) = self.incoming.get_mut(&transfer_id) else {
                    return Ok(None);
                };
                if tr.status != TransferStatus::InProgress {
                    return Ok(None);
                }
                let actual = *blake3::hash(&data).as_bytes();
                if actual != blake3_chunk {
                    tr.status = TransferStatus::Failed("chunk BLAKE3 mismatch".into());
                    return Ok(Some(FileTransferMessage::Cancel { transfer_id }));
                }
                let mut file = OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .open(&tr.part_path)?;
                file.seek(SeekFrom::Start(offset))?;
                file.write_all(&data)?;
                tr.received_bytes = (offset + data.len() as u64).max(tr.received_bytes);

                if tr.received_bytes >= tr.total_bytes {
                    drop(file);
                    let total_hash = hash_file_blake3(&tr.part_path)?;
                    if total_hash == tr.expected_blake3 {
                        std::fs::rename(&tr.part_path, &tr.final_path)?;
                        tr.status = TransferStatus::Completed;
                        return Ok(Some(FileTransferMessage::Complete {
                            transfer_id,
                            verified: true,
                        }));
                    } else {
                        tr.status = TransferStatus::Failed("final BLAKE3 mismatch".into());
                        return Ok(Some(FileTransferMessage::Complete {
                            transfer_id,
                            verified: false,
                        }));
                    }
                }
                Ok(None)
            }
            FileTransferMessage::Pause { transfer_id } => {
                if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
                    tr.status = TransferStatus::Paused;
                }
                if let Some(tr) = self.incoming.get_mut(&transfer_id) {
                    tr.status = TransferStatus::Paused;
                }
                Ok(None)
            }
            FileTransferMessage::Resume {
                transfer_id,
                offset,
            } => {
                if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
                    tr.offset = offset.min(tr.total_bytes);
                    tr.status = TransferStatus::InProgress;
                }
                if let Some(tr) = self.incoming.get_mut(&transfer_id) {
                    tr.status = TransferStatus::InProgress;
                }
                Ok(None)
            }
            FileTransferMessage::Cancel { transfer_id } => {
                if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
                    tr.status = TransferStatus::Cancelled;
                }
                if let Some(tr) = self.incoming.get_mut(&transfer_id) {
                    tr.status = TransferStatus::Cancelled;
                    let _ = std::fs::remove_file(&tr.part_path);
                }
                Ok(None)
            }
            FileTransferMessage::Complete {
                transfer_id,
                verified,
            } => {
                if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
                    tr.status = if verified {
                        TransferStatus::Completed
                    } else {
                        TransferStatus::Failed("remote verification failed".into())
                    };
                }
                Ok(None)
            }
        }
    }

    pub fn pause(&mut self, transfer_id: u64) -> FileTransferMessage {
        if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
            tr.status = TransferStatus::Paused;
        }
        if let Some(tr) = self.incoming.get_mut(&transfer_id) {
            tr.status = TransferStatus::Paused;
        }
        FileTransferMessage::Pause { transfer_id }
    }

    pub fn resume(&mut self, transfer_id: u64) -> FileTransferMessage {
        let mut off = 0u64;
        if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
            tr.status = TransferStatus::InProgress;
            off = tr.offset;
        }
        if let Some(tr) = self.incoming.get_mut(&transfer_id) {
            tr.status = TransferStatus::InProgress;
            off = tr.received_bytes;
        }
        FileTransferMessage::Resume {
            transfer_id,
            offset: off,
        }
    }

    pub fn cancel(&mut self, transfer_id: u64) -> FileTransferMessage {
        if let Some(tr) = self.outgoing.get_mut(&transfer_id) {
            tr.status = TransferStatus::Cancelled;
        }
        if let Some(tr) = self.incoming.get_mut(&transfer_id) {
            tr.status = TransferStatus::Cancelled;
            let _ = std::fs::remove_file(&tr.part_path);
        }
        FileTransferMessage::Cancel { transfer_id }
    }

    pub fn list_progress(&self) -> Vec<TransferProgress> {
        let mut out = Vec::new();
        for (&id, tr) in &self.outgoing {
            out.push(TransferProgress {
                transfer_id: id,
                filename: tr.filename.clone(),
                total_bytes: tr.total_bytes,
                transferred_bytes: tr.offset,
                is_outgoing: true,
                status: tr.status.clone(),
            });
        }
        for (&id, tr) in &self.incoming {
            out.push(TransferProgress {
                transfer_id: id,
                filename: tr.filename.clone(),
                total_bytes: tr.total_bytes,
                transferred_bytes: tr.received_bytes,
                is_outgoing: false,
                status: tr.status.clone(),
            });
        }
        out.sort_by_key(|t| t.transfer_id);
        out
    }
}

pub fn hash_file_blake3(path: &Path) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(*hasher.finalize().as_bytes())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn chunked_file_transfer_with_blake3_verification() {
        let src_dir = tempfile::tempdir().expect("src");
        let dst_dir = tempfile::tempdir().expect("dst");
        let src_file = src_dir.path().join("payload.bin");
        let data: Vec<u8> = (0..150_000).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src_file, &data).expect("write");

        let mut sender = FileTransferManager::new(src_dir.path().to_path_buf());
        let mut receiver = FileTransferManager::new(dst_dir.path().to_path_buf());

        let offer = sender.create_offer(&src_file).expect("offer");
        let accept = receiver.handle_message(offer).expect("handle").expect("accept");
        sender.handle_message(accept).expect("accept");

        while let Some(msg) = sender.next_outgoing_chunk(1).expect("chunk") {
            let is_done = matches!(msg, FileTransferMessage::Complete { .. });
            if let Some(reply) = receiver.handle_message(msg).expect("recv chunk") {
                sender.handle_message(reply).expect("complete");
            }
            if is_done {
                break;
            }
        }

        let received = std::fs::read(dst_dir.path().join("payload.bin")).expect("read dst");
        assert_eq!(received, data);
    }
}
