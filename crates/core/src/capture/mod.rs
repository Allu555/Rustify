use anyhow::Result;
use remotedesk_common::MonitorInfo;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

/// A captured raw RGBA8 frame from a display.
#[derive(Debug, Clone)]
pub struct CapturedFrame {
    pub monitor_id: u32,
    pub width: u32,
    pub height: u32,
    /// Tightly packed RGBA8 pixels (`width * height * 4` bytes).
    pub rgba: Vec<u8>,
}

/// Platform screen capturer trait.
pub trait Capturer: Send {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>>;
    fn select_monitor(&mut self, monitor_id: u32) -> Result<()>;
    fn capture_frame(&mut self) -> Result<Option<CapturedFrame>>;
}

/// Create the native platform capturer.
pub fn create_capturer() -> Result<Box<dyn Capturer>> {
    #[cfg(target_os = "windows")]
    {
        Ok(Box::new(windows::DxgiCapturer::new()?))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxCapturer::new()?))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacCapturer::new()?))
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        anyhow::bail!("unsupported platform for screen capture")
    }
}

/// Deterministic test-pattern capturer used by headless integration tests.
pub struct SyntheticCapturer {
    width: u32,
    height: u32,
    tick: u64,
    monitor_id: u32,
}

impl SyntheticCapturer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            tick: 0,
            monitor_id: 0,
        }
    }
}

impl Capturer for SyntheticCapturer {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        Ok(vec![MonitorInfo {
            id: 0,
            name: "Synthetic-0".into(),
            width: self.width,
            height: self.height,
            x: 0,
            y: 0,
            is_primary: true,
        }])
    }

    fn select_monitor(&mut self, monitor_id: u32) -> Result<()> {
        self.monitor_id = monitor_id;
        Ok(())
    }

    fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
        let mut rgba = vec![0u8; (self.width * self.height * 4) as usize];
        let offset = (self.tick % 255) as u8;
        for y in 0..self.height {
            for x in 0..self.width {
                let idx = ((y * self.width + x) * 4) as usize;
                rgba[idx] = (x as u8).wrapping_add(offset);
                rgba[idx + 1] = (y as u8).wrapping_add(offset / 2);
                rgba[idx + 2] = 128;
                rgba[idx + 3] = 255;
            }
        }
        self.tick = self.tick.wrapping_add(1);
        Ok(Some(CapturedFrame {
            monitor_id: self.monitor_id,
            width: self.width,
            height: self.height,
            rgba,
        }))
    }
}
