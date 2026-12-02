use super::InputInjector;
use anyhow::Result;
use core_graphics::event::{CGEvent, CGEventType, CGMouseButton};
use core_graphics::event_source::{CGEventSource, CGEventSourceStateID};
use core_graphics::geometry::CGPoint;
use remotedesk_common::{InputEvent, MonitorInfo, MouseButton};

/// macOS CoreGraphics input injector (requires Accessibility permission).
pub struct MacInputInjector;

impl Default for MacInputInjector {
    fn default() -> Self {
        Self::new()
    }
}

impl MacInputInjector {
    pub fn new() -> Self {
        Self
    }
}

impl InputInjector for MacInputInjector {
    fn inject(&mut self, event: &InputEvent, active_monitor: Option<&MonitorInfo>) -> Result<()> {
        let source = CGEventSource::new(CGEventSourceStateID::HIDSystemState)
            .map_err(|_| anyhow::anyhow!("CGEventSource::new failed"))?;
        match event {
            InputEvent::MouseMove { x_norm, y_norm } => {
                let (x, y) = if let Some(mon) = active_monitor {
                    (
                        mon.x as f64 + (*x_norm as f64 * mon.width as f64),
                        mon.y as f64 + (*y_norm as f64 * mon.height as f64),
                    )
                } else {
                    (*x_norm as f64 * 1920.0, *y_norm as f64 * 1080.0)
                };
                if let Ok(ev) = CGEvent::new_mouse_event(
                    source,
                    CGEventType::MouseMoved,
                    CGPoint::new(x, y),
                    CGMouseButton::Left,
                ) {
                    ev.post(core_graphics::event::CGEventTapLocation::HID);
                }
            }
            InputEvent::MouseButton { button, pressed } => {
                let (ev_type, cg_btn) = match (button, pressed) {
                    (MouseButton::Left, true) => (CGEventType::LeftMouseDown, CGMouseButton::Left),
                    (MouseButton::Left, false) => (CGEventType::LeftMouseUp, CGMouseButton::Left),
                    (MouseButton::Right, true) => {
                        (CGEventType::RightMouseDown, CGMouseButton::Right)
                    }
                    (MouseButton::Right, false) => {
                        (CGEventType::RightMouseUp, CGMouseButton::Right)
                    }
                    (_, true) => (CGEventType::OtherMouseDown, CGMouseButton::Center),
                    (_, false) => (CGEventType::OtherMouseUp, CGMouseButton::Center),
                };
                if let Ok(ev) =
                    CGEvent::new_mouse_event(source, ev_type, CGPoint::new(0.0, 0.0), cg_btn)
                {
                    ev.post(core_graphics::event::CGEventTapLocation::HID);
                }
            }
            InputEvent::Key {
                scancode, pressed, ..
            } => {
                if let Ok(ev) = CGEvent::new_keyboard_event(source, *scancode as u16, *pressed) {
                    ev.post(core_graphics::event::CGEventTapLocation::HID);
                }
            }
            InputEvent::MouseWheel { .. } | InputEvent::SendCtrlAltDel => {}
        }
        Ok(())
    }
}
