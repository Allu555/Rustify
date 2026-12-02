use super::InputInjector;
use anyhow::Result;
use remotedesk_common::{InputEvent, MonitorInfo, MouseButton};
use std::io::Write;
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
    MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
    MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
    MOUSEEVENTF_WHEEL, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, MOUSEINPUT, VIRTUAL_KEY,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
    SM_YVIRTUALSCREEN,
};

pub const SERVICE_PIPE_NAME: &str = r"\\.\pipe\RemoteDeskServiceIPC";

/// Windows input injector using `SendInput` and Named Pipe IPC to `remotedesk-service`
/// for `Ctrl+Alt+Del` (SAS) and secure desktop (UAC/Winlogon) fallback.
pub struct WindowsInputInjector;

impl Default for WindowsInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl WindowsInputInjector {
    pub fn new() -> Self {
        Self
    }

    fn send_to_service(event: &InputEvent) -> Result<()> {
        let payload = serde_json::to_vec(event)?;
        let mut pipe = std::fs::OpenOptions::new()
            .write(true)
            .open(SERVICE_PIPE_NAME)?;
        let len = (payload.len() as u32).to_le_bytes();
        pipe.write_all(&len)?;
        pipe.write_all(&payload)?;
        pipe.flush()?;
        Ok(())
    }
}

impl InputInjector for WindowsInputInjector {
    fn inject(&mut self, event: &InputEvent, active_monitor: Option<&MonitorInfo>) -> Result<()> {
        if matches!(event, InputEvent::SendCtrlAltDel) {
            return Self::send_to_service(event);
        }

        let input = match event {
            InputEvent::MouseMove { x_norm, y_norm } => {
                let (vx, vy, vw, vh) = unsafe {
                    (
                        GetSystemMetrics(SM_XVIRTUALSCREEN),
                        GetSystemMetrics(SM_YVIRTUALSCREEN),
                        GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
                        GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
                    )
                };
                let (px, py) = if let Some(mon) = active_monitor {
                    (
                        mon.x + (*x_norm * mon.width as f32) as i32,
                        mon.y + (*y_norm * mon.height as f32) as i32,
                    )
                } else {
                    (
                        vx + (*x_norm * vw as f32) as i32,
                        vy + (*y_norm * vh as f32) as i32,
                    )
                };
                let abs_x = (((px - vx) as f64 / vw as f64) * 65535.0).clamp(0.0, 65535.0) as i32;
                let abs_y = (((py - vy) as f64 / vh as f64) * 65535.0).clamp(0.0, 65535.0) as i32;
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: abs_x,
                            dy: abs_y,
                            mouseData: 0,
                            dwFlags: MOUSEEVENTF_MOVE
                                | MOUSEEVENTF_ABSOLUTE
                                | MOUSEEVENTF_VIRTUALDESK,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            InputEvent::MouseButton { button, pressed } => {
                let (flags, data) = match (button, pressed) {
                    (MouseButton::Left, true) => (MOUSEEVENTF_LEFTDOWN, 0),
                    (MouseButton::Left, false) => (MOUSEEVENTF_LEFTUP, 0),
                    (MouseButton::Right, true) => (MOUSEEVENTF_RIGHTDOWN, 0),
                    (MouseButton::Right, false) => (MOUSEEVENTF_RIGHTUP, 0),
                    (MouseButton::Middle, true) => (MOUSEEVENTF_MIDDLEDOWN, 0),
                    (MouseButton::Middle, false) => (MOUSEEVENTF_MIDDLEUP, 0),
                    (MouseButton::Back, true) => (MOUSEEVENTF_XDOWN, 1),
                    (MouseButton::Back, false) => (MOUSEEVENTF_XUP, 1),
                    (MouseButton::Forward, true) => (MOUSEEVENTF_XDOWN, 2),
                    (MouseButton::Forward, false) => (MOUSEEVENTF_XUP, 2),
                };
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: data,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            InputEvent::MouseWheel { delta_x, delta_y } => {
                let (flags, data) = if delta_y.abs() >= delta_x.abs() {
                    (MOUSEEVENTF_WHEEL, (*delta_y * 120.0) as i32 as u32)
                } else {
                    (MOUSEEVENTF_HWHEEL, (*delta_x * 120.0) as i32 as u32)
                };
                INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: data,
                            dwFlags: flags,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                }
            }
            InputEvent::Key {
                scancode,
                unicode,
                pressed,
            } => {
                let up_flag = if *pressed {
                    Default::default()
                } else {
                    KEYEVENTF_KEYUP
                };
                if let Some(ch) = unicode {
                    INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: *ch as u16,
                                dwFlags: KEYEVENTF_UNICODE | up_flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    }
                } else {
                    INPUT {
                        r#type: INPUT_KEYBOARD,
                        Anonymous: INPUT_0 {
                            ki: KEYBDINPUT {
                                wVk: VIRTUAL_KEY(0),
                                wScan: *scancode as u16,
                                dwFlags: KEYEVENTF_SCANCODE | up_flag,
                                time: 0,
                                dwExtraInfo: 0,
                            },
                        },
                    }
                }
            }
            InputEvent::SendCtrlAltDel => unreachable!(),
        };

        let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
        if sent == 0 {
            // Likely on UAC / Winlogon secure desktop: forward to privileged Windows service
            let _ = Self::send_to_service(event);
        }
        Ok(())
    }
}
