use super::{CapturedFrame, Capturer};
use anyhow::{Context, Result};
use remotedesk_common::MonitorInfo;
use x11rb::connection::Connection;
use x11rb::protocol::randr::ConnectionExt as RandrExt;
use x11rb::protocol::xproto::{ConnectionExt as XprotoExt, ImageFormat};
use x11rb::rust_connection::RustConnection;

/// Linux screen capturer supporting X11 (XGetImage/XShm + XRandR multi-monitor)
/// and detecting Wayland sessions for xdg-desktop-portal + PipeWire.
pub struct LinuxCapturer {
    backend: LinuxBackend,
}

enum LinuxBackend {
    X11 {
        conn: RustConnection,
        root: u32,
        monitors: Vec<MonitorInfo>,
        active_monitor: u32,
    },
    WaylandPortal {
        monitors: Vec<MonitorInfo>,
        active_monitor: u32,
        portal_session_note: String,
    },
}

unsafe impl Send for LinuxCapturer {}

impl LinuxCapturer {
    pub fn new() -> Result<Self> {
        let is_wayland = std::env::var("XDG_SESSION_TYPE")
            .map(|v| v.eq_ignore_ascii_case("wayland"))
            .unwrap_or(false)
            || std::env::var("WAYLAND_DISPLAY").is_ok();

        if is_wayland && std::env::var("DISPLAY").is_err() {
            return Ok(Self {
                backend: LinuxBackend::WaylandPortal {
                    monitors: vec![MonitorInfo {
                        id: 0,
                        name: "Wayland-Portal-0".into(),
                        width: 1920,
                        height: 1080,
                        x: 0,
                        y: 0,
                        is_primary: true,
                    }],
                    active_monitor: 0,
                    portal_session_note: "Wayland ScreenCast requires org.freedesktop.portal.ScreenCast + PipeWire stream".into(),
                },
            });
        }

        let (conn, screen_num) = RustConnection::connect(None).context("connect X11 display")?;
        let screen = &conn.setup().roots[screen_num];
        let root = screen.root;
        let mut monitors = Vec::new();

        if let Ok(res_cookie) = conn.randr_get_screen_resources_current(root) {
            if let Ok(res) = res_cookie.reply() {
                for (idx, crtc) in res.crtcs.iter().enumerate() {
                    if let Ok(info_cookie) = conn.randr_get_crtc_info(*crtc, res.config_timestamp) {
                        if let Ok(info) = info_cookie.reply() {
                            if info.width > 0 && info.height > 0 {
                                monitors.push(MonitorInfo {
                                    id: idx as u32,
                                    name: format!("X11-CRTC-{idx}"),
                                    width: info.width as u32,
                                    height: info.height as u32,
                                    x: info.x as i32,
                                    y: info.y as i32,
                                    is_primary: info.x == 0 && info.y == 0,
                                });
                            }
                        }
                    }
                }
            }
        }

        if monitors.is_empty() {
            monitors.push(MonitorInfo {
                id: 0,
                name: "X11-Root".into(),
                width: screen.width_in_pixels as u32,
                height: screen.height_in_pixels as u32,
                x: 0,
                y: 0,
                is_primary: true,
            });
        }

        Ok(Self {
            backend: LinuxBackend::X11 {
                conn,
                root,
                monitors,
                active_monitor: 0,
            },
        })
    }
}

impl Capturer for LinuxCapturer {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        match &self.backend {
            LinuxBackend::X11 { monitors, .. } => Ok(monitors.clone()),
            LinuxBackend::WaylandPortal { monitors, .. } => Ok(monitors.clone()),
        }
    }

    fn select_monitor(&mut self, monitor_id: u32) -> Result<()> {
        match &mut self.backend {
            LinuxBackend::X11 {
                monitors,
                active_monitor,
                ..
            }
            | LinuxBackend::WaylandPortal {
                monitors,
                active_monitor,
                ..
            } => {
                if monitors.iter().any(|m| m.id == monitor_id) {
                    *active_monitor = monitor_id;
                    Ok(())
                } else {
                    anyhow::bail!("monitor {monitor_id} not found")
                }
            }
        }
    }

    fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
        match &self.backend {
            LinuxBackend::X11 {
                conn,
                root,
                monitors,
                active_monitor,
            } => {
                let mon = monitors
                    .iter()
                    .find(|m| m.id == *active_monitor)
                    .ok_or_else(|| anyhow::anyhow!("active monitor missing"))?;
                let reply = conn
                    .get_image(
                        ImageFormat::Z_PIXMAP,
                        *root,
                        mon.x as i16,
                        mon.y as i16,
                        mon.width as u16,
                        mon.height as u16,
                        !0,
                    )?
                    .reply()?;
                let mut rgba = vec![0u8; (mon.width * mon.height * 4) as usize];
                for (dst, src) in rgba
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(reply.data.as_chunks::<4>().0.iter())
                {
                    dst[0] = src[2]; // R
                    dst[1] = src[1]; // G
                    dst[2] = src[0]; // B
                    dst[3] = 255;    // A
                }
                Ok(Some(CapturedFrame {
                    monitor_id: mon.id,
                    width: mon.width,
                    height: mon.height,
                    rgba,
                }))
            }
            LinuxBackend::WaylandPortal {
                portal_session_note,
                ..
            } => {
                anyhow::bail!("{portal_session_note}: connect XWayland or grant ScreenCast portal permission")
            }
        }
    }
}
