use anyhow::Result;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use std::collections::BTreeMap;
use std::sync::mpsc;

/// Captured PCM audio chunk (interleaved f32 -> i16).
#[derive(Debug, Clone)]
pub struct AudioChunk {
    pub sample_rate: u32,
    pub channels: u16,
    pub samples: Vec<i16>,
}

/// Platform audio capture trait.
pub trait AudioCapture: Send {
    fn sample_rate(&self) -> u32;
    fn channels(&self) -> u16;
    fn try_recv(&mut self) -> Option<AudioChunk>;
}

/// Platform audio playback trait.
pub trait AudioPlayback: Send {
    fn push_samples(&mut self, samples: &[i16]);
}

/// Real `cpal` system audio loopback / input capturer.
/// On Windows WASAPI, captures the default output device's loopback stream when available.
pub struct CpalAudioCapture {
    _stream: cpal::Stream,
    rx: mpsc::Receiver<AudioChunk>,
    sample_rate: u32,
    channels: u16,
}

unsafe impl Send for CpalAudioCapture {}

impl CpalAudioCapture {
    pub fn new_loopback_or_input() -> Result<Self> {
        let host = cpal::default_host();
        let device = host
            .default_output_device()
            .or_else(|| host.default_input_device())
            .ok_or_else(|| anyhow::anyhow!("no audio device available"))?;

        let config = device.default_output_config().or_else(|_| device.default_input_config())?;
        let sample_rate = config.sample_rate().0;
        let channels = config.channels();
        let (tx, rx) = mpsc::sync_channel::<AudioChunk>(64);

        let stream_cfg: cpal::StreamConfig = config.into();
        let stream = device.build_input_stream(
            &stream_cfg,
            move |data: &[f32], _| {
                let samples: Vec<i16> = data
                    .iter()
                    .map(|&s| (s.clamp(-1.0, 1.0) * i16::MAX as f32) as i16)
                    .collect();
                let _ = tx.try_send(AudioChunk {
                    sample_rate,
                    channels,
                    samples,
                });
            },
            |err| {
                tracing::debug!(error = %err, "audio capture stream error");
            },
            None,
        )?;
        stream.play()?;

        Ok(Self {
            _stream: stream,
            rx,
            sample_rate,
            channels,
        })
    }
}

impl AudioCapture for CpalAudioCapture {
    fn sample_rate(&self) -> u32 {
        self.sample_rate
    }

    fn channels(&self) -> u16 {
        self.channels
    }

    fn try_recv(&mut self) -> Option<AudioChunk> {
        self.rx.try_recv().ok()
    }
}

/// Adaptive jitter buffer for ordered audio frame playout.
pub struct AudioJitterBuffer {
    frames: BTreeMap<u32, Vec<i16>>,
    next_seq: Option<u32>,
    max_buffered: usize,
}

impl Default for AudioJitterBuffer {
    fn default() -> Self {
        Self::new(8)
    }
}

impl AudioJitterBuffer {
    pub fn new(max_buffered: usize) -> Self {
        Self {
            frames: BTreeMap::new(),
            next_seq: None,
            max_buffered,
        }
    }

    pub fn push(&mut self, seq: u32, pcm: Vec<i16>) {
        if self.next_seq.is_none() {
            self.next_seq = Some(seq);
        }
        self.frames.insert(seq, pcm);
        while self.frames.len() > self.max_buffered {
            if let Some(first_key) = self.frames.keys().next().copied() {
                self.frames.remove(&first_key);
                self.next_seq = Some(first_key.wrapping_add(1));
            }
        }
    }

    pub fn pop_next(&mut self) -> Option<Vec<i16>> {
        let seq = self.next_seq?;
        if let Some(pcm) = self.frames.remove(&seq) {
            self.next_seq = Some(seq.wrapping_add(1));
            Some(pcm)
        } else {
            None
        }
    }
}

/// Compress PCM16 audio frames with Zstd (lossless, zero native C dependencies).
pub fn encode_audio_frame(samples: &[i16]) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for &s in samples {
        bytes.extend_from_slice(&s.to_le_bytes());
    }
    Ok(zstd::encode_all(bytes.as_slice(), 1)?)
}

/// Decompress an encoded audio frame back to PCM16 samples.
pub fn decode_audio_frame(data: &[u8]) -> Result<Vec<i16>> {
    let bytes = zstd::decode_all(data)?;
    let mut samples = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        samples.push(i16::from_le_bytes(*chunk));
    }
    Ok(samples)
}
