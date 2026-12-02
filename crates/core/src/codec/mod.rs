use anyhow::{Context, Result};
use openh264::decoder::Decoder as H264Decoder;
use openh264::encoder::{Encoder as H264Encoder, EncoderConfig};
use openh264::formats::{RgbSliceU8, YUVBuffer, YUVSource};
use remotedesk_common::VideoCodec;

/// Encoded video packet produced by a `VideoEncoder`.
#[derive(Debug, Clone)]
pub struct EncodedPacket {
    pub codec: VideoCodec,
    pub is_keyframe: bool,
    pub width: u32,
    pub height: u32,
    pub data: Vec<u8>,
}

/// Decoded RGBA8 frame produced by a `VideoDecoder`.
#[derive(Debug, Clone)]
pub struct DecodedFrame {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

pub trait VideoEncoder: Send {
    fn codec(&self) -> VideoCodec;
    fn encode(&mut self, width: u32, height: u32, rgba: &[u8]) -> Result<EncodedPacket>;
    fn set_bitrate_bps(&mut self, bitrate_bps: u32);
    fn force_keyframe(&mut self);
}

pub trait VideoDecoder: Send {
    fn decode(&mut self, packet: &EncodedPacket) -> Result<Option<DecodedFrame>>;
}

/// OpenH264 software/SIMD H.264 encoder.
pub struct OpenH264VideoEncoder {
    encoder: Option<H264Encoder>,
    width: u32,
    height: u32,
    bitrate_bps: u32,
    force_idr: bool,
}

impl OpenH264VideoEncoder {
    pub fn new(bitrate_bps: u32) -> Self {
        Self {
            encoder: None,
            width: 0,
            height: 0,
            bitrate_bps,
            force_idr: true,
        }
    }

    fn ensure_encoder(&mut self, width: u32, height: u32) -> Result<&mut H264Encoder> {
        let w = (width & !1).max(2);
        let h = (height & !1).max(2);
        if self.encoder.is_none() || self.width != w || self.height != h {
            let cfg = EncoderConfig::new().max_frame_rate(60.0);
            let enc = H264Encoder::with_api_config(openh264::OpenH264API::from_source(), cfg)
                .context("init OpenH264 encoder")?;
            self.encoder = Some(enc);
            self.width = w;
            self.height = h;
            self.force_idr = true;
        }
        self.encoder
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing H264 encoder"))
    }
}

impl VideoEncoder for OpenH264VideoEncoder {
    fn codec(&self) -> VideoCodec {
        VideoCodec::H264
    }

    fn set_bitrate_bps(&mut self, bitrate_bps: u32) {
        self.bitrate_bps = bitrate_bps;
    }

    fn force_keyframe(&mut self) {
        self.force_idr = true;
    }

    fn encode(&mut self, width: u32, height: u32, rgba: &[u8]) -> Result<EncodedPacket> {
        let w = (width & !1).max(2) as usize;
        let h = (height & !1).max(2) as usize;
        let force_idr = self.force_idr;
        self.force_idr = false;

        let enc = self.ensure_encoder(w as u32, h as u32)?;
        if force_idr {
            enc.force_intra_frame();
        }

        // Convert RGBA to tightly packed YUV420p via openh264's RGBA8Source
        let expected = width as usize * height as usize * 4;
        if rgba.len() < expected {
            anyhow::bail!("rgba buffer smaller than width*height*4");
        }
        let rgb: Vec<u8> = rgba[..expected]
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|px| [px[0], px[1], px[2]])
            .collect();
        let rgb_src = RgbSliceU8::new(&rgb, (w, h));
        let yuv = YUVBuffer::from_rgb_source(rgb_src);
        let bitstream = enc.encode(&yuv).context("openh264 encode")?;
        let is_keyframe = matches!(
            bitstream.frame_type(),
            openh264::encoder::FrameType::IDR | openh264::encoder::FrameType::I
        );
        Ok(EncodedPacket {
            codec: VideoCodec::H264,
            is_keyframe,
            width: w as u32,
            height: h as u32,
            data: bitstream.to_vec(),
        })
    }
}

/// OpenH264 decoder.
pub struct OpenH264VideoDecoder {
    decoder: H264Decoder,
}

impl OpenH264VideoDecoder {
    pub fn new() -> Result<Self> {
        let decoder = H264Decoder::new().context("init OpenH264 decoder")?;
        Ok(Self { decoder })
    }
}

impl VideoDecoder for OpenH264VideoDecoder {
    fn decode(&mut self, packet: &EncodedPacket) -> Result<Option<DecodedFrame>> {
        let Some(yuv) = self
            .decoder
            .decode(&packet.data)
            .context("openh264 decode")?
        else {
            return Ok(None);
        };
        let (w, h) = yuv.dimensions();
        let mut rgba = vec![0u8; w * h * 4];
        yuv.write_rgba8(&mut rgba);
        Ok(Some(DecodedFrame {
            width: w as u32,
            height: h as u32,
            rgba,
        }))
    }
}

/// Dirty-rect tile-delta + Zstd fallback encoder (works identically on all platforms).
pub struct DeltaZstdEncoder {
    prev_frame: Vec<u8>,
    width: u32,
    height: u32,
    force_key: bool,
}

impl Default for DeltaZstdEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeltaZstdEncoder {
    pub fn new() -> Self {
        Self {
            prev_frame: Vec::new(),
            width: 0,
            height: 0,
            force_key: true,
        }
    }
}

impl VideoEncoder for DeltaZstdEncoder {
    fn codec(&self) -> VideoCodec {
        VideoCodec::RawZstd
    }

    fn set_bitrate_bps(&mut self, _bitrate_bps: u32) {}

    fn force_keyframe(&mut self) {
        self.force_key = true;
    }

    fn encode(&mut self, width: u32, height: u32, rgba: &[u8]) -> Result<EncodedPacket> {
        let is_keyframe = self.force_key
            || self.width != width
            || self.height != height
            || self.prev_frame.len() != rgba.len();
        self.force_key = false;

        let mut payload = Vec::new();
        if is_keyframe {
            payload.push(1u8); // full frame
            payload.extend_from_slice(rgba);
            self.prev_frame = rgba.to_vec();
            self.width = width;
            self.height = height;
        } else {
            payload.push(0u8); // XOR delta
            let xor_buf: Vec<u8> = rgba
                .iter()
                .zip(self.prev_frame.iter())
                .map(|(a, b)| a ^ b)
                .collect();
            payload.extend_from_slice(&xor_buf);
            self.prev_frame.copy_from_slice(rgba);
        }

        let compressed = zstd::encode_all(payload.as_slice(), 3)?;
        Ok(EncodedPacket {
            codec: VideoCodec::RawZstd,
            is_keyframe,
            width,
            height,
            data: compressed,
        })
    }
}

/// Decoder for `DeltaZstdEncoder`.
pub struct DeltaZstdDecoder {
    prev_frame: Vec<u8>,
}

impl Default for DeltaZstdDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl DeltaZstdDecoder {
    pub fn new() -> Self {
        Self {
            prev_frame: Vec::new(),
        }
    }
}

impl VideoDecoder for DeltaZstdDecoder {
    fn decode(&mut self, packet: &EncodedPacket) -> Result<Option<DecodedFrame>> {
        let raw = zstd::decode_all(packet.data.as_slice())?;
        if raw.is_empty() {
            return Ok(None);
        }
        let is_key = raw[0] == 1;
        let pixels = &raw[1..];
        if is_key || self.prev_frame.len() != pixels.len() {
            self.prev_frame = pixels.to_vec();
        } else {
            for (dst, d) in self.prev_frame.iter_mut().zip(pixels.iter()) {
                *dst ^= *d;
            }
        }
        Ok(Some(DecodedFrame {
            width: packet.width,
            height: packet.height,
            rgba: self.prev_frame.clone(),
        }))
    }
}

/// Adaptive quality controller adjusting bitrate & target FPS from RTT and packet loss.
#[derive(Debug, Clone)]
pub struct AdaptiveQuality {
    pub bitrate_bps: u32,
    pub target_fps: u16,
    pub scale_percent: u8,
}

impl Default for AdaptiveQuality {
    fn default() -> Self {
        Self {
            bitrate_bps: 4_000_000,
            target_fps: 30,
            scale_percent: 100,
        }
    }
}

impl AdaptiveQuality {
    pub fn update(&mut self, rtt_ms: u32, loss_permille: u16) {
        if loss_permille > 30 || rtt_ms > 200 {
            self.bitrate_bps = (self.bitrate_bps * 3 / 4).max(400_000);
            self.target_fps = self.target_fps.saturating_sub(5).max(12);
            if loss_permille > 60 {
                self.scale_percent = 75;
            }
        } else if loss_permille < 5 && rtt_ms < 60 {
            self.bitrate_bps = (self.bitrate_bps + 250_000).min(12_000_000);
            self.target_fps = (self.target_fps + 2).min(60);
            self.scale_percent = 100;
        }
    }
}
