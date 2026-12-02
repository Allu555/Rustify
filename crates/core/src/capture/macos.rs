use super::{CapturedFrame, Capturer};
use anyhow::Result;
use core_graphics::display::CGDisplay;
use remotedesk_common::MonitorInfo;

/// macOS CoreGraphics screen capturer.
/// Note: requires Screen Recording permission in System Settings -> Privacy & Security.
pub struct MacCapturer {
    monitors: Vec<MonitorInfo>,
    active_monitor: u32,
}

impl MacCapturer {
    pub fn new() -> Result<Self> {
        let ids = CGDisplay::active_displays()
            .map_err(|e| anyhow::anyhow!("CGGetActiveDisplayList failed: {e}"))?;
        let monitors = ids
            .into_iter()
            .enumerate()
            .map(|(idx, id)| {
                let d = CGDisplay::new(id);
                let bounds = d.bounds();
                MonitorInfo {
                    id,
                    name: format!("macOS-Display-{idx}"),
                    width: bounds.size.width as u32,
                    height: bounds.size.height as u32,
                    x: bounds.origin.x as i32,
                    y: bounds.origin.y as i32,
                    is_primary: d.is_main(),
                }
            })
            .collect::<Vec<_>>();
        let active_monitor = monitors.first().map(|m| m.id).unwrap_or(0);
        Ok(Self {
            monitors,
            active_monitor,
        })
    }
}

impl Capturer for MacCapturer {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        Ok(self.monitors.clone())
    }

    fn select_monitor(&mut self, monitor_id: u32) -> Result<()> {
        if self.monitors.iter().any(|m| m.id == monitor_id) {
            self.active_monitor = monitor_id;
            Ok(())
        } else {
            anyhow::bail!("monitor {monitor_id} not found")
        }
    }

    fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
        let display = CGDisplay::new(self.active_monitor);
        let Some(img) = display.image() else {
            return Ok(None);
        };
        let width = img.width() as u32;
        let height = img.height() as u32;
        let bytes_per_row = img.bytes_per_row();
        let data = img.data();
        let raw = data.bytes();
        let mut rgba = vec![0u8; (width * height * 4) as usize];
        for y in 0..height as usize {
            let row = &raw[y * bytes_per_row..y * bytes_per_row + (width as usize * 4)];
            let dst = &mut rgba[y * (width as usize * 4)..(y + 1) * (width as usize * 4)];
            for x in 0..width as usize {
                let i = x * 4;
                dst[i] = row[i + 2];
                dst[i + 1] = row[i + 1];
                dst[i + 2] = row[i];
                dst[i + 3] = 255;
            }
        }
        Ok(Some(CapturedFrame {
            monitor_id: self.active_monitor,
            width,
            height,
            rgba,
        }))
    }
}
