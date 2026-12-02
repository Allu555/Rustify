use anyhow::Result;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

/// Visible system tray icon that cannot be hidden during an active host session.
pub struct AppTray {
    tray: TrayIcon,
    show_item_id: tray_icon::menu::MenuId,
    quit_item_id: tray_icon::menu::MenuId,
}

impl AppTray {
    pub fn create() -> Result<Self> {
        let menu = Menu::new();
        let show_item = MenuItem::new("Show RemoteDesk", true, None);
        let quit_item = MenuItem::new("Quit", true, None);
        let show_item_id = show_item.id().clone();
        let quit_item_id = quit_item.id().clone();
        menu.append(&show_item)?;
        menu.append(&quit_item)?;

        // 16x16 RGBA blue-teal icon
        let mut rgba = vec![0u8; 16 * 16 * 4];
        for y in 0..16 {
            for x in 0..16 {
                let idx = (y * 16 + x) * 4;
                let border = x == 0 || y == 0 || x == 15 || y == 15;
                if border {
                    rgba[idx] = 255;
                    rgba[idx + 1] = 255;
                    rgba[idx + 2] = 255;
                    rgba[idx + 3] = 255;
                } else {
                    rgba[idx] = 24;
                    rgba[idx + 1] = 144;
                    rgba[idx + 2] = 255;
                    rgba[idx + 3] = 255;
                }
            }
        }
        let icon = Icon::from_rgba(rgba, 16, 16)?;
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip("RemoteDesk - Ready")
            .with_icon(icon)
            .build()?;

        Ok(Self {
            tray,
            show_item_id,
            quit_item_id,
        })
    }

    pub fn set_session_active(&self, active: bool, peer_label: Option<&str>) {
        let tip = if active {
            format!(
                "RemoteDesk - ACTIVE REMOTE SESSION ({})",
                peer_label.unwrap_or("peer")
            )
        } else {
            "RemoteDesk - Ready".to_string()
        };
        let _ = self.tray.set_tooltip(Some(tip));
    }

    pub fn poll_event(&self) -> Option<TrayAction> {
        if let Ok(ev) = MenuEvent::receiver().try_recv() {
            if ev.id == self.show_item_id {
                return Some(TrayAction::ShowWindow);
            }
            if ev.id == self.quit_item_id {
                return Some(TrayAction::Quit);
            }
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    Quit,
}
