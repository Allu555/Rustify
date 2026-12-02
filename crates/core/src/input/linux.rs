use super::InputInjector;
use anyhow::{Context, Result};
use remotedesk_common::{InputEvent, MonitorInfo, MouseButton};
use x11rb::connection::Connection;
use x11rb::protocol::xtest::ConnectionExt as XtestExt;
use x11rb::rust_connection::RustConnection;

/// Linux input injector using XTest on X11.
/// On Wayland, input injection requires `org.freedesktop.portal.RemoteDesktop` / `libei`.
pub struct LinuxInputInjector {
    conn: Option<RustConnection>,
    root: u32,
}

unsafe impl Send for LinuxInputInjector {}

impl LinuxInputInjector {
    pub fn new() -> Result<Self> {
        if std::env::var("DISPLAY").is_err() && std::env::var("WAYLAND_DISPLAY").is_ok() {
            return Ok(Self { conn: None, root: 0 });
        }
        let (conn, screen_num) = RustConnection::connect(None).context("connect X11 for input")?;
        let root = conn.setup().roots[screen_num].root;
        Ok(Self {
            conn: Some(conn),
            root,
        })
    }
}

impl InputInjector for LinuxInputInjector {
    fn inject(&mut self, event: &InputEvent, active_monitor: Option<&MonitorInfo>) -> Result<()> {
        let Some(conn) = &self.conn else {
            anyhow::bail!("Wayland input injection requires org.freedesktop.portal.RemoteDesktop / libei session");
        };
        match event {
            InputEvent::MouseMove { x_norm, y_norm } => {
                let (x, y) = if let Some(mon) = active_monitor {
                    (
                        mon.x + (*x_norm * mon.width as f32) as i32,
                        mon.y + (*y_norm * mon.height as f32) as i32,
                    )
                } else {
                    ((*x_norm * 1920.0) as i32, (*y_norm * 1080.0) as i32)
                };
                conn.xtest_fake_input(6, 0, 0, self.root, x as i16, y as i16, 0)?;
                conn.flush()?;
            }
            InputEvent::MouseButton { button, pressed } => {
                let detail = match button {
                    MouseButton::Left => 1,
                    MouseButton::Middle => 2,
                    MouseButton::Right => 3,
                    MouseButton::Back => 8,
                    MouseButton::Forward => 9,
                };
                let ev_type = if *pressed { 4 } else { 5 };
                conn.xtest_fake_input(ev_type, detail, 0, self.root, 0, 0, 0)?;
                conn.flush()?;
            }
            InputEvent::MouseWheel { delta_y, .. } => {
                let detail = if *delta_y >= 0.0 { 4 } else { 5 };
                conn.xtest_fake_input(4, detail, 0, self.root, 0, 0, 0)?;
                conn.xtest_fake_input(5, detail, 0, self.root, 0, 0, 0)?;
                conn.flush()?;
            }
            InputEvent::Key {
                scancode, pressed, ..
            } => {
                let ev_type = if *pressed { 2 } else { 3 };
                let keycode = (*scancode + 8).min(255) as u8;
                conn.xtest_fake_input(ev_type, keycode, 0, self.root, 0, 0, 0)?;
                conn.flush()?;
            }
            InputEvent::SendCtrlAltDel => {}
        }
        Ok(())
    }
}
