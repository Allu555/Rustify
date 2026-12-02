#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

mod backend;
mod tray;

use backend::{spawn_backend, BackendEvent, BackendHandle, UiCommand};
use eframe::egui;
use remotedesk_common::{
    generate_one_time_password, hash_password, AuthPayload, DeviceId, DeviceIdentity, InputEvent,
    MonitorInfo, MouseButton, ScalingMode, SessionPermissions, VideoCodec,
};
use remotedesk_core::chat::ChatEntry;
use remotedesk_core::config::{AddressBookEntry, AppConfig, HistoryEntry};
use remotedesk_core::files::TransferProgress;
use remotedesk_core::session::ConsentDecision;
use std::path::PathBuf;
use std::time::Instant;
use tray::{AppTray, TrayAction};

const ACCENT_BLUE: egui::Color32 = egui::Color32::from_rgb(24, 144, 255);
const ACCENT_GREEN: egui::Color32 = egui::Color32::from_rgb(46, 204, 113);
const ACCENT_RED: egui::Color32 = egui::Color32::from_rgb(235, 87, 87);
const ACCENT_AMBER: egui::Color32 = egui::Color32::from_rgb(242, 153, 74);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Home,
    Viewer,
    AddressBook,
    Settings,
}

struct ConsentPrompt {
    session_id: u64,
    peer_id: DeviceId,
    peer_fingerprint: String,
    viewer_name: String,
}

struct TofuWarning {
    peer_id: DeviceId,
    fingerprint: String,
    is_new: bool,
    mismatch: bool,
}

struct RemoteDeskApp {
    identity: DeviceIdentity,
    cfg: AppConfig,
    cfg_path: PathBuf,
    backend: BackendHandle,
    tray: Option<AppTray>,

    active_tab: ActiveTab,
    server_status: String,
    server_connected: bool,

    // Connect form
    remote_id_input: String,
    connect_password: String,
    use_password_auth: bool,
    one_time_password: Option<String>,
    copied_id_at: Option<Instant>,
    status_banner: Option<String>,

    // Host active session (non-dismissible banner!)
    host_active_peer: Option<DeviceId>,
    host_permissions: SessionPermissions,
    pending_consent: Option<ConsentPrompt>,

    // Viewer active session
    viewer_host_id: Option<DeviceId>,
    viewer_monitors: Vec<MonitorInfo>,
    viewer_selected_monitor: u32,
    viewer_permissions: SessionPermissions,
    viewer_texture: Option<egui::TextureHandle>,
    viewer_frame_size: [usize; 2],
    last_mouse_norm: Option<(f32, f32)>,
    scaling_mode: ScalingMode,
    fullscreen: bool,
    fullscreen_toolbar_pinned: bool,
    show_stats_overlay: bool,
    stats_rtt_ms: u32,
    stats_fps: u16,
    stats_bitrate_kbps: u32,
    stats_codec: VideoCodec,
    tofu_notice: Option<TofuWarning>,

    // Chat & Files
    show_chat_panel: bool,
    show_files_panel: bool,
    chat_entries: Vec<ChatEntry>,
    chat_input: String,
    file_transfers: Vec<TransferProgress>,

    // Settings
    new_unattended_pw: String,
    new_alias_id: String,
    new_alias_name: String,
}

impl RemoteDeskApp {
    fn new(
        identity: DeviceIdentity,
        cfg: AppConfig,
        cfg_path: PathBuf,
        tray: Option<AppTray>,
    ) -> Self {
        let backend = spawn_backend(identity.clone(), cfg.clone(), cfg_path.clone());
        Self {
            identity,
            cfg,
            cfg_path,
            backend,
            tray,
            active_tab: ActiveTab::Home,
            server_status: "Connecting...".into(),
            server_connected: false,
            remote_id_input: String::new(),
            connect_password: String::new(),
            use_password_auth: false,
            one_time_password: None,
            copied_id_at: None,
            status_banner: None,
            host_active_peer: None,
            host_permissions: SessionPermissions::default(),
            pending_consent: None,
            viewer_host_id: None,
            viewer_monitors: Vec::new(),
            viewer_selected_monitor: 0,
            viewer_permissions: SessionPermissions::default(),
            viewer_texture: None,
            viewer_frame_size: [0, 0],
            last_mouse_norm: None,
            scaling_mode: ScalingMode::Fit,
            fullscreen: false,
            fullscreen_toolbar_pinned: true,
            show_stats_overlay: true,
            stats_rtt_ms: 0,
            stats_fps: 0,
            stats_bitrate_kbps: 0,
            stats_codec: VideoCodec::RawZstd,
            tofu_notice: None,
            show_chat_panel: false,
            show_files_panel: false,
            chat_entries: Vec::new(),
            chat_input: String::new(),
            file_transfers: Vec::new(),
            new_unattended_pw: String::new(),
            new_alias_id: String::new(),
            new_alias_name: String::new(),
        }
    }

    fn apply_theme(&self, ctx: &egui::Context) {
        let mut visuals = if self.cfg.dark_theme {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        visuals.window_rounding = egui::Rounding::same(10.0);
        visuals.widgets.noninteractive.rounding = egui::Rounding::same(8.0);
        visuals.widgets.inactive.rounding = egui::Rounding::same(7.0);
        visuals.widgets.hovered.rounding = egui::Rounding::same(7.0);
        visuals.widgets.active.rounding = egui::Rounding::same(7.0);
        visuals.selection.bg_fill = ACCENT_BLUE;
        ctx.set_visuals(visuals);

        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(10.0, 8.0);
        style.spacing.button_padding = egui::vec2(12.0, 6.0);
        ctx.set_style(style);
    }

    fn toggle_fullscreen(&mut self, ctx: &egui::Context) {
        self.fullscreen = !self.fullscreen;
        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(self.fullscreen));
    }

    fn poll_backend(&mut self, ctx: &egui::Context) {
        let mut latest_frame: Option<(remotedesk_core::codec::DecodedFrame, VideoCodec)> = None;
        while let Ok(ev) = self.backend.evt_rx.try_recv() {
            match ev {
                BackendEvent::ServerStatus { connected, message } => {
                    self.server_connected = connected;
                    self.server_status = message;
                }
                BackendEvent::IncomingConsentPrompt {
                    session_id,
                    peer_id,
                    peer_fingerprint,
                    viewer_name,
                } => {
                    self.pending_consent = Some(ConsentPrompt {
                        session_id,
                        peer_id,
                        peer_fingerprint,
                        viewer_name,
                    });
                }
                BackendEvent::HostSessionStarted {
                    peer_id,
                    permissions,
                } => {
                    self.host_active_peer = Some(peer_id);
                    self.host_permissions = permissions;
                    if let Some(t) = &self.tray {
                        t.set_session_active(true, Some(&peer_id.to_display_string()));
                    }
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    self.cfg.history.push(HistoryEntry {
                        device_id: peer_id.0,
                        direction: "Incoming".into(),
                        timestamp_unix: now,
                        duration_secs: 0,
                    });
                    let _ = self.cfg.save(&self.cfg_path);
                }
                BackendEvent::HostSessionEnded(reason) => {
                    self.host_active_peer = None;
                    self.status_banner = Some(format!("Host session ended: {reason}"));
                    if let Some(t) = &self.tray {
                        t.set_session_active(false, None);
                    }
                }
                BackendEvent::ViewerConnected {
                    host_id,
                    host_pubkey,
                    fingerprint,
                    permissions,
                    monitors,
                } => {
                    let (matches, fp, is_new) =
                        self.cfg.verify_or_trust_tofu(host_id, &host_pubkey);
                    let _ = self.cfg.save(&self.cfg_path);
                    self.tofu_notice = Some(TofuWarning {
                        peer_id: host_id,
                        fingerprint: if fp.is_empty() { fingerprint } else { fp },
                        is_new,
                        mismatch: !matches,
                    });
                    self.viewer_host_id = Some(host_id);
                    self.viewer_permissions = permissions;
                    self.viewer_monitors = monitors;
                    self.viewer_selected_monitor = self
                        .viewer_monitors
                        .first()
                        .map(|m| m.id)
                        .unwrap_or(0);
                    self.active_tab = ActiveTab::Viewer;
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    self.cfg.history.push(HistoryEntry {
                        device_id: host_id.0,
                        direction: "Outgoing".into(),
                        timestamp_unix: now,
                        duration_secs: 0,
                    });
                    let _ = self.cfg.save(&self.cfg_path);
                }
                BackendEvent::ViewerFrame { frame, codec } => {
                    latest_frame = Some((frame, codec));
                }
                BackendEvent::ViewerStats {
                    rtt_ms,
                    fps,
                    bitrate_kbps,
                    codec,
                } => {
                    self.stats_rtt_ms = rtt_ms;
                    self.stats_fps = fps;
                    self.stats_bitrate_kbps = bitrate_kbps;
                    self.stats_codec = codec;
                }
                BackendEvent::ViewerPermissionsUpdated(p) => {
                    self.viewer_permissions = p;
                }
                BackendEvent::ViewerDisconnected(reason) => {
                    self.viewer_host_id = None;
                    self.viewer_texture = None;
                    if self.fullscreen {
                        self.fullscreen = false;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(false));
                    }
                    self.status_banner = Some(format!("Disconnected: {reason}"));
                    self.active_tab = ActiveTab::Home;
                }
                BackendEvent::ChatReceived(entry) => {
                    self.chat_entries.push(entry);
                    self.show_chat_panel = true;
                }
                BackendEvent::FileProgressUpdated(list) => {
                    self.file_transfers = list;
                    self.show_files_panel = true;
                }
            }
        }
        if let Some((frame, codec)) = latest_frame {
            self.stats_codec = codec;
            let size = [frame.width as usize, frame.height as usize];
            self.viewer_frame_size = size;
            let color_img = egui::ColorImage::from_rgba_unmultiplied(size, &frame.rgba);
            match &mut self.viewer_texture {
                Some(tex) => tex.set(color_img, egui::TextureOptions::LINEAR),
                None => {
                    self.viewer_texture = Some(ctx.load_texture(
                        "remote-screen",
                        color_img,
                        egui::TextureOptions::LINEAR,
                    ));
                }
            }
        }
    }

    fn connect_to_entered_id(&mut self) {
        match DeviceId::parse_display(&self.remote_id_input) {
            Ok(target) => {
                let auth = if self.use_password_auth && !self.connect_password.is_empty() {
                    AuthPayload::PasswordAuth {
                        password: self.connect_password.clone(),
                    }
                } else {
                    AuthPayload::InteractiveConsentRequest {
                        viewer_name: self.cfg.device_name.clone(),
                    }
                };
                let _ = self
                    .backend
                    .cmd_tx
                    .try_send(UiCommand::ConnectToPeer { target, auth });
                self.status_banner = Some(format!("Connecting to {target}..."));
            }
            Err(e) => {
                self.status_banner = Some(format!("Invalid ID: {e}"));
            }
        }
    }
}

impl eframe::App for RemoteDeskApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_backend(ctx);
        self.apply_theme(ctx);
        let repaint_ms = if self.viewer_host_id.is_some() || self.host_active_peer.is_some() {
            16
        } else {
            100
        };
        ctx.request_repaint_after(std::time::Duration::from_millis(repaint_ms));

        // Keyboard shortcuts: F11 toggles fullscreen in Viewer, Escape exits fullscreen
        if self.active_tab == ActiveTab::Viewer
            && self.viewer_host_id.is_some()
            && (ctx.input(|i| i.key_pressed(egui::Key::F11))
                || (self.fullscreen && ctx.input(|i| i.key_pressed(egui::Key::Escape))))
        {
            self.toggle_fullscreen(ctx);
        }

        #[cfg(target_os = "linux")]
        while gtk::events_pending() {
            gtk::main_iteration_do(false);
        }

        if let Some(tray) = &self.tray {
            if let Some(action) = tray.poll_event() {
                match action {
                    TrayAction::ShowWindow => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    TrayAction::Quit => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }

        // Drag-and-drop file transfer anywhere on window
        let dropped_files = ctx.input(|i| i.raw.dropped_files.clone());
        for f in dropped_files {
            if let Some(path) = f.path {
                let _ = self.backend.cmd_tx.try_send(UiCommand::SendFile(path));
            }
        }

        // NON-DISMISSIBLE HOST SESSION BANNER (safety rule)
        if let Some(peer_id) = self.host_active_peer {
            egui::TopBottomPanel::top("host_active_banner").show(ctx, |ui| {
                ui.add_space(2.0);
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        ACCENT_RED,
                        format!("● ACTIVE REMOTE SESSION — Controlled by {peer_id}"),
                    );
                    ui.separator();
                    let mut changed = false;
                    changed |= ui
                        .checkbox(&mut self.host_permissions.view_screen, "Screen")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.host_permissions.control_input, "Input")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.host_permissions.clipboard_sync, "Clipboard")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.host_permissions.file_transfer, "Files")
                        .changed();
                    changed |= ui
                        .checkbox(&mut self.host_permissions.audio_stream, "Audio")
                        .changed();
                    if changed {
                        let _ = self
                            .backend
                            .cmd_tx
                            .try_send(UiCommand::UpdateHostPermissions(self.host_permissions));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(egui::Button::new("End Session").fill(ACCENT_RED))
                            .clicked()
                        {
                            let _ = self.backend.cmd_tx.try_send(UiCommand::DisconnectHost);
                        }
                    });
                });
                ui.add_space(2.0);
            });
        }

        // Hide top navigation bar in fullscreen Viewer mode for edge-to-edge display
        if !(self.fullscreen && self.active_tab == ActiveTab::Viewer) {
            egui::TopBottomPanel::top("nav_bar").show(ctx, |ui| {
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("RemoteDesk")
                            .size(19.0)
                            .strong()
                            .color(ACCENT_BLUE),
                    );
                    ui.separator();
                    if ui
                        .selectable_label(self.active_tab == ActiveTab::Home, "Home")
                        .clicked()
                    {
                        self.active_tab = ActiveTab::Home;
                    }
                    if self.viewer_host_id.is_some()
                        && ui
                            .selectable_label(self.active_tab == ActiveTab::Viewer, "Remote View")
                            .clicked()
                    {
                        self.active_tab = ActiveTab::Viewer;
                    }
                    if ui
                        .selectable_label(
                            self.active_tab == ActiveTab::AddressBook,
                            "Address Book",
                        )
                        .clicked()
                    {
                        self.active_tab = ActiveTab::AddressBook;
                    }
                    if ui
                        .selectable_label(self.active_tab == ActiveTab::Settings, "Settings")
                        .clicked()
                    {
                        self.active_tab = ActiveTab::Settings;
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if !self.server_connected && ui.small_button("Reconnect").clicked() {
                            let _ = self.backend.cmd_tx.try_send(UiCommand::ReconnectServer);
                        }
                        let (color, dot) = if self.server_connected {
                            (ACCENT_GREEN, "●")
                        } else {
                            (ACCENT_RED, "●")
                        };
                        ui.colored_label(color, format!("{dot} {}", self.server_status));
                    });
                });
                ui.add_space(4.0);
            });
        }

        // Consent modal for incoming connections
        if let Some(prompt) = &self.pending_consent {
            let sid = prompt.session_id;
            let pid = prompt.peer_id;
            let fp = prompt.peer_fingerprint.clone();
            let name = prompt.viewer_name.clone();
            egui::Window::new("Incoming Remote Connection")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.label(
                        egui::RichText::new(format!("{name} ({pid}) wants to control this desk."))
                            .strong(),
                    );
                    ui.add_space(4.0);
                    ui.monospace(format!("Fingerprint: {fp}"));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(egui::Button::new("Accept").fill(ACCENT_GREEN))
                            .clicked()
                        {
                            let _ = self.backend.cmd_tx.try_send(UiCommand::RespondConsent {
                                session_id: sid,
                                decision: ConsentDecision::Accept,
                            });
                            self.pending_consent = None;
                        }
                        if ui
                            .add(egui::Button::new("Decline").fill(ACCENT_RED))
                            .clicked()
                        {
                            let _ = self.backend.cmd_tx.try_send(UiCommand::RespondConsent {
                                session_id: sid,
                                decision: ConsentDecision::Decline,
                            });
                            self.pending_consent = None;
                        }
                    });
                });
        }

        // TOFU fingerprint modal
        if let Some(notice) = &self.tofu_notice {
            let mut close = false;
            egui::Window::new("Peer Fingerprint Verification (TOFU)")
                .collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .show(ctx, |ui| {
                    if notice.mismatch {
                        ui.colored_label(
                            ACCENT_RED,
                            "WARNING: Remote host public key changed since last connection!",
                        );
                    } else if notice.is_new {
                        ui.label("First connection to this device. Verify fingerprint:");
                    } else {
                        ui.colored_label(ACCENT_GREEN, "Verified known peer fingerprint:");
                    }
                    ui.monospace(format!("{} -> {}", notice.peer_id, notice.fingerprint));
                    ui.add_space(6.0);
                    if ui.button("OK").clicked() {
                        close = true;
                    }
                });
            if close {
                self.tofu_notice = None;
            }
        }

        let panel_frame = if self.fullscreen && self.active_tab == ActiveTab::Viewer {
            egui::Frame::none().fill(egui::Color32::BLACK)
        } else {
            egui::Frame::central_panel(&ctx.style())
        };

        egui::CentralPanel::default()
            .frame(panel_frame)
            .show(ctx, |ui| {
                if !self.fullscreen {
                    if let Some(banner) = self.status_banner.clone() {
                        ui.horizontal(|ui| {
                            ui.colored_label(ACCENT_AMBER, &banner);
                            if ui.small_button("✕").clicked() {
                                self.status_banner = None;
                            }
                        });
                        ui.add_space(4.0);
                    }
                }

                match self.active_tab {
                    ActiveTab::Home => self.render_home(ui),
                    ActiveTab::Viewer => self.render_viewer(ui, ctx),
                    ActiveTab::AddressBook => self.render_address_book(ui),
                    ActiveTab::Settings => self.render_settings(ui),
                }
            });
    }
}

impl RemoteDeskApp {
    fn render_home(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.columns(2, |cols| {
            cols[0].group(|ui| {
                ui.set_min_height(210.0);
                ui.label(egui::RichText::new("This Desk (Host)").size(17.0).strong());
                ui.add_space(8.0);
                ui.label(egui::RichText::new("Your ID").weak());
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(self.identity.device_id().to_display_string())
                            .size(28.0)
                            .strong()
                            .monospace(),
                    );
                    if ui.button("Copy ID").clicked() {
                        ui.output_mut(|o| {
                            o.copied_text = self.identity.device_id().to_display_string();
                        });
                        self.copied_id_at = Some(Instant::now());
                    }
                    if let Some(at) = self.copied_id_at {
                        if at.elapsed().as_secs() < 2 {
                            ui.colored_label(ACCENT_GREEN, "Copied!");
                        }
                    }
                });
                ui.monospace(format!("Fingerprint: {}", self.identity.fingerprint()));
                ui.add_space(6.0);
                let unattended_label = if self.cfg.unattended_password_hash.is_some() {
                    ("Unattended Access: Enabled", ACCENT_GREEN)
                } else {
                    ("Unattended Access: Off (Consent Required)", ACCENT_AMBER)
                };
                ui.colored_label(unattended_label.1, unattended_label.0);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Generate One-Time Password").clicked() {
                        let otp = generate_one_time_password();
                        self.one_time_password = Some(otp.clone());
                        let _ = self
                            .backend
                            .cmd_tx
                            .try_send(UiCommand::SetOneTimePassword(Some(otp)));
                    }
                    if let Some(otp) = &self.one_time_password {
                        ui.monospace(format!("OTP: {otp}"));
                        if ui.small_button("Clear").clicked() {
                            self.one_time_password = None;
                            let _ = self
                                .backend
                                .cmd_tx
                                .try_send(UiCommand::SetOneTimePassword(None));
                        }
                    }
                });
            });

            cols[1].group(|ui| {
                ui.set_min_height(210.0);
                ui.label(egui::RichText::new("Remote Desk (Viewer)").size(17.0).strong());
                ui.add_space(8.0);
                ui.label(egui::RichText::new("Enter Remote ID").weak());
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.remote_id_input)
                        .hint_text("e.g. 187 785 756")
                        .desired_width(f32::INFINITY),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.connect_to_entered_id();
                }
                ui.checkbox(&mut self.use_password_auth, "Use unattended / OTP password");
                if self.use_password_auth {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.connect_password)
                            .password(true)
                            .hint_text("Remote password")
                            .desired_width(f32::INFINITY),
                    );
                }
                ui.add_space(8.0);
                if ui
                    .add_sized(
                        [140.0, 34.0],
                        egui::Button::new(
                            egui::RichText::new("Connect").strong().color(egui::Color32::WHITE),
                        )
                        .fill(ACCENT_BLUE),
                    )
                    .clicked()
                {
                    self.connect_to_entered_id();
                }
            });
        });

        let favorites: Vec<AddressBookEntry> = self
            .cfg
            .address_book
            .iter()
            .filter(|e| e.favorite)
            .cloned()
            .collect();
        if !favorites.is_empty() {
            ui.add_space(12.0);
            ui.group(|ui| {
                ui.label(egui::RichText::new("Quick Connect (Favorites)").strong());
                ui.horizontal_wrapped(|ui| {
                    for fav in favorites {
                        let id_str = DeviceId(fav.device_id).to_display_string();
                        if ui
                            .button(format!("★ {} ({id_str})", fav.alias))
                            .clicked()
                        {
                            self.remote_id_input = id_str;
                            self.connect_to_entered_id();
                        }
                    }
                });
            });
        }
    }

    fn render_viewer_toolbar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(
                    egui::Button::new(
                        egui::RichText::new("Disconnect").color(egui::Color32::WHITE),
                    )
                    .fill(ACCENT_RED),
                )
                .clicked()
            {
                let _ = self.backend.cmd_tx.try_send(UiCommand::DisconnectViewer);
            }
            let fs_label = if self.fullscreen {
                "Exit Fullscreen (F11)"
            } else {
                "Fullscreen (F11)"
            };
            if ui.button(fs_label).clicked() {
                self.toggle_fullscreen(ctx);
            }
            egui::ComboBox::from_id_salt("scale_combo")
                .selected_text(format!("Scale: {:?}", self.scaling_mode))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.scaling_mode, ScalingMode::Fit, "Fit");
                    ui.selectable_value(&mut self.scaling_mode, ScalingMode::Original, "Original");
                    ui.selectable_value(&mut self.scaling_mode, ScalingMode::Stretch, "Stretch");
                });
            if !self.viewer_monitors.is_empty() {
                egui::ComboBox::from_id_salt("monitor_combo")
                    .selected_text(format!("Display {}", self.viewer_selected_monitor))
                    .show_ui(ui, |ui| {
                        for m in &self.viewer_monitors {
                            if ui
                                .selectable_value(&mut self.viewer_selected_monitor, m.id, &m.name)
                                .clicked()
                            {
                                let _ = self
                                    .backend
                                    .cmd_tx
                                    .try_send(UiCommand::SelectMonitor(m.id));
                            }
                        }
                    });
            }
            if ui.button("Ctrl+Alt+Del").clicked() {
                let _ = self
                    .backend
                    .cmd_tx
                    .try_send(UiCommand::SendInput(InputEvent::SendCtrlAltDel));
            }
            if ui.button("Send File").clicked() {
                if let Some(path) = rfd::FileDialog::new().pick_file() {
                    let _ = self.backend.cmd_tx.try_send(UiCommand::SendFile(path));
                }
            }
            if ui.button("Rotate Keys").clicked() {
                let _ = self.backend.cmd_tx.try_send(UiCommand::RotateKeys);
            }
            ui.checkbox(&mut self.show_chat_panel, "Chat");
            ui.checkbox(&mut self.show_files_panel, "Files");
            ui.checkbox(&mut self.show_stats_overlay, "Stats");
        });
    }

    fn render_viewer(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if !self.fullscreen {
            ui.group(|ui| {
                self.render_viewer_toolbar(ui, ctx);
            });
        } else {
            // Floating compact fullscreen toolbar at top-center
            egui::Area::new(egui::Id::new("fullscreen_toolbar"))
                .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 8.0))
                .order(egui::Order::Foreground)
                .show(ctx, |ui| {
                    egui::Frame::popup(ui.style())
                        .fill(egui::Color32::from_rgba_unmultiplied(20, 24, 32, 225))
                        .show(ui, |ui| {
                            if self.fullscreen_toolbar_pinned {
                                ui.horizontal(|ui| {
                                    self.render_viewer_toolbar(ui, ctx);
                                    if ui.small_button("▲").clicked() {
                                        self.fullscreen_toolbar_pinned = false;
                                    }
                                });
                            } else if ui.small_button("▼ Controls (F11)").clicked() {
                                self.fullscreen_toolbar_pinned = true;
                            }
                        });
                });
        }

        if self.show_files_panel && !self.file_transfers.is_empty() {
            egui::SidePanel::right("files_drawer")
                .resizable(true)
                .show_inside(ui, |ui| {
                    ui.heading("File Transfers");
                    for tr in &self.file_transfers {
                        let pct = if tr.total_bytes > 0 {
                            tr.transferred_bytes as f32 / tr.total_bytes as f32
                        } else {
                            1.0
                        };
                        ui.group(|ui| {
                            ui.label(&tr.filename);
                            ui.add(egui::ProgressBar::new(pct).show_percentage());
                            ui.small(format!("{:?}", tr.status));
                        });
                    }
                });
        }

        if self.show_chat_panel {
            egui::SidePanel::right("chat_drawer")
                .resizable(true)
                .show_inside(ui, |ui| {
                    ui.heading("Session Chat");
                    egui::ScrollArea::vertical()
                        .max_height(360.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            for entry in &self.chat_entries {
                                let align = if entry.is_local {
                                    egui::Color32::LIGHT_BLUE
                                } else {
                                    egui::Color32::LIGHT_GREEN
                                };
                                ui.horizontal_wrapped(|ui| {
                                    ui.colored_label(align, format!("{}:", entry.sender_name));
                                    ui.label(&entry.text);
                                });
                            }
                        });
                    ui.horizontal(|ui| {
                        let resp = ui.text_edit_singleline(&mut self.chat_input);
                        let enter = resp.lost_focus()
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.button("Send").clicked() || enter) && !self.chat_input.is_empty() {
                            let text = std::mem::take(&mut self.chat_input);
                            self.chat_entries.push(ChatEntry {
                                sender_name: self.cfg.device_name.clone(),
                                timestamp_ms: 0,
                                text: text.clone(),
                                is_local: true,
                            });
                            let _ = self.backend.cmd_tx.try_send(UiCommand::SendChat(text));
                        }
                    });
                });
        }

        if let Some(tex) = &self.viewer_texture {
            let avail = ui.available_size();
            let [fw, fh] = self.viewer_frame_size;
            let draw_size = match self.scaling_mode {
                ScalingMode::Original => egui::vec2(fw as f32, fh as f32),
                ScalingMode::Stretch => avail,
                ScalingMode::Fit => {
                    let aspect = fw.max(1) as f32 / fh.max(1) as f32;
                    let w = avail.x.min(avail.y * aspect);
                    let h = w / aspect;
                    egui::vec2(w, h)
                }
            };
            let centered = ui.centered_and_justified(|ui| {
                ui.add(egui::Image::new((tex.id(), draw_size)).sense(egui::Sense::click_and_drag()))
            });
            let resp = centered.inner;

            if self.viewer_permissions.control_input {
                if let Some(pos) = resp.hover_pos() {
                    let rect = resp.rect;
                    let x_norm = ((pos.x - rect.min.x) / rect.width().max(1.0)).clamp(0.0, 1.0);
                    let y_norm = ((pos.y - rect.min.y) / rect.height().max(1.0)).clamp(0.0, 1.0);
                    let moved = match self.last_mouse_norm {
                        Some((lx, ly)) => (x_norm - lx).abs() > 0.0005 || (y_norm - ly).abs() > 0.0005,
                        None => true,
                    };
                    if moved {
                        self.last_mouse_norm = Some((x_norm, y_norm));
                        let _ = self.backend.cmd_tx.try_send(UiCommand::SendInput(
                            InputEvent::MouseMove { x_norm, y_norm },
                        ));
                    }
                }
                let hovered = resp.hovered() || resp.dragged();
                ctx.input(|i| {
                    if hovered {
                        let ptr = &i.pointer;
                        for (btn, down, up) in [
                            (
                                MouseButton::Left,
                                ptr.button_pressed(egui::PointerButton::Primary),
                                ptr.button_released(egui::PointerButton::Primary),
                            ),
                            (
                                MouseButton::Right,
                                ptr.button_pressed(egui::PointerButton::Secondary),
                                ptr.button_released(egui::PointerButton::Secondary),
                            ),
                            (
                                MouseButton::Middle,
                                ptr.button_pressed(egui::PointerButton::Middle),
                                ptr.button_released(egui::PointerButton::Middle),
                            ),
                        ] {
                            if down {
                                let _ = self.backend.cmd_tx.try_send(UiCommand::SendInput(
                                    InputEvent::MouseButton {
                                        button: btn,
                                        pressed: true,
                                    },
                                ));
                            }
                            if up {
                                let _ = self.backend.cmd_tx.try_send(UiCommand::SendInput(
                                    InputEvent::MouseButton {
                                        button: btn,
                                        pressed: false,
                                    },
                                ));
                            }
                        }
                    }
                    if i.raw_scroll_delta != egui::Vec2::ZERO {
                        let _ = self.backend.cmd_tx.try_send(UiCommand::SendInput(
                            InputEvent::MouseWheel {
                                delta_x: i.raw_scroll_delta.x / 40.0,
                                delta_y: i.raw_scroll_delta.y / 40.0,
                            },
                        ));
                    }
                    for ev in &i.events {
                        match ev {
                            egui::Event::Text(t) => {
                                for ch in t.chars() {
                                    for pressed in [true, false] {
                                        let _ = self.backend.cmd_tx.try_send(UiCommand::SendInput(
                                            InputEvent::Key {
                                                scancode: 0,
                                                unicode: Some(ch),
                                                pressed,
                                            },
                                        ));
                                    }
                                }
                            }
                            egui::Event::Key {
                                key,
                                pressed,
                                repeat: false,
                                ..
                            } => {
                                if let Some(scancode) = egui_key_to_scancode(*key) {
                                    let _ = self.backend.cmd_tx.try_send(UiCommand::SendInput(
                                        InputEvent::Key {
                                            scancode,
                                            unicode: None,
                                            pressed: *pressed,
                                        },
                                    ));
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }

            // Floating semi-transparent stats HUD
            if self.show_stats_overlay {
                egui::Area::new(egui::Id::new("stats_hud"))
                    .anchor(egui::Align2::LEFT_BOTTOM, egui::vec2(12.0, -12.0))
                    .order(egui::Order::Foreground)
                    .show(ctx, |ui| {
                        egui::Frame::popup(ui.style())
                            .fill(egui::Color32::from_rgba_unmultiplied(15, 18, 25, 200))
                            .show(ui, |ui| {
                                ui.monospace(format!(
                                    "RTT: {} ms | {} FPS | {} kbps | {:?} | Control: {}",
                                    self.stats_rtt_ms,
                                    self.stats_fps,
                                    self.stats_bitrate_kbps,
                                    self.stats_codec,
                                    if self.viewer_permissions.control_input {
                                        "ON"
                                    } else {
                                        "VIEW-ONLY"
                                    }
                                ));
                            });
                    });
            }
        } else {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.spinner();
                    ui.label("Waiting for remote video stream...");
                });
            });
        }
    }

    fn render_address_book(&mut self, ui: &mut egui::Ui) {
        ui.heading("Address Book & Favorites");
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label("ID:");
                ui.text_edit_singleline(&mut self.new_alias_id);
                ui.label("Alias:");
                ui.text_edit_singleline(&mut self.new_alias_name);
                if ui.button("Add Contact").clicked() {
                    if let Ok(id) = DeviceId::parse_display(&self.new_alias_id) {
                        self.cfg.address_book.push(AddressBookEntry {
                            device_id: id.0,
                            alias: self.new_alias_name.clone(),
                            favorite: true,
                            last_connected_unix: None,
                        });
                        let _ = self.cfg.save(&self.cfg_path);
                        self.new_alias_id.clear();
                        self.new_alias_name.clear();
                    }
                }
            });
        });
        ui.add_space(6.0);
        let mut connect_id: Option<String> = None;
        for entry in &mut self.cfg.address_book {
            ui.horizontal(|ui| {
                ui.checkbox(&mut entry.favorite, "★");
                ui.label(
                    egui::RichText::new(format!(
                        "{} ({})",
                        entry.alias,
                        DeviceId(entry.device_id).to_display_string()
                    ))
                    .strong(),
                );
                if ui.button("Connect").clicked() {
                    connect_id = Some(DeviceId(entry.device_id).to_display_string());
                }
            });
        }
        if let Some(id_str) = connect_id {
            self.remote_id_input = id_str;
            self.connect_to_entered_id();
        }
        ui.add_space(12.0);
        ui.heading("Connection History");
        for h in self.cfg.history.iter().rev().take(20) {
            ui.monospace(format!(
                "{} — {} (unix {})",
                h.direction,
                DeviceId(h.device_id).to_display_string(),
                h.timestamp_unix
            ));
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Settings");
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label("Device Name:");
                ui.text_edit_singleline(&mut self.cfg.device_name);
            });
            ui.horizontal(|ui| {
                ui.label("Rendezvous Server:");
                ui.text_edit_singleline(&mut self.cfg.server_addr);
            });
            ui.horizontal(|ui| {
                ui.label("STUN Server:");
                ui.text_edit_singleline(&mut self.cfg.stun_addr);
            });
            ui.checkbox(&mut self.cfg.dark_theme, "Dark Theme");
            ui.checkbox(
                &mut self.cfg.record_sessions_locally,
                "Record sessions locally (.rdrec)",
            );
        });
        ui.add_space(8.0);
        ui.group(|ui| {
            ui.label(egui::RichText::new("Unattended Access Password (Argon2id)").strong());
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_unattended_pw)
                        .password(true)
                        .hint_text("New unattended password"),
                );
                if ui.button("Save Password").clicked() && !self.new_unattended_pw.is_empty() {
                    if let Ok(hash) = hash_password(&self.new_unattended_pw) {
                        self.cfg.unattended_password_hash = Some(hash);
                        self.new_unattended_pw.clear();
                        self.status_banner = Some("Unattended Argon2id password updated".into());
                    }
                }
                if ui.button("Disable Unattended").clicked() {
                    self.cfg.unattended_password_hash = None;
                }
            });
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add(egui::Button::new("Save All Settings").fill(ACCENT_BLUE))
                .clicked()
            {
                let _ = self.cfg.save(&self.cfg_path);
                let _ = self
                    .backend
                    .cmd_tx
                    .try_send(UiCommand::UpdateConfig(Box::new(self.cfg.clone())));
                self.status_banner = Some("Settings saved".into());
            }
            ui.hyperlink_to(
                "Download / Check for Updates (GitHub)",
                "https://github.com/Allu555/Rustify/releases/latest",
            );
        });
    }
}

fn egui_key_to_scancode(key: egui::Key) -> Option<u32> {
    match key {
        egui::Key::Escape => Some(0x01),
        egui::Key::Backspace => Some(0x0E),
        egui::Key::Tab => Some(0x0F),
        egui::Key::Enter => Some(0x1C),
        egui::Key::F1 => Some(0x3B),
        egui::Key::F2 => Some(0x3C),
        egui::Key::F3 => Some(0x3D),
        egui::Key::F4 => Some(0x3E),
        egui::Key::F5 => Some(0x3F),
        egui::Key::F6 => Some(0x40),
        egui::Key::F7 => Some(0x41),
        egui::Key::F8 => Some(0x42),
        egui::Key::F9 => Some(0x43),
        egui::Key::F10 => Some(0x44),
        egui::Key::Home => Some(0x47),
        egui::Key::ArrowUp => Some(0x48),
        egui::Key::PageUp => Some(0x49),
        egui::Key::ArrowLeft => Some(0x4B),
        egui::Key::ArrowRight => Some(0x4D),
        egui::Key::End => Some(0x4F),
        egui::Key::ArrowDown => Some(0x50),
        egui::Key::PageDown => Some(0x51),
        egui::Key::Delete => Some(0x53),
        egui::Key::F11 => Some(0x57),
        egui::Key::F12 => Some(0x58),
        _ => None,
    }
}

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                tracing_subscriber::EnvFilter::new("info,wgpu_core=warn,wgpu_hal=warn,naga=warn")
            }),
        )
        .init();

    let cfg_dir = AppConfig::default_config_dir();
    let cfg_path = cfg_dir.join("config.toml");
    let key_path = cfg_dir.join("identity.key");

    let identity = DeviceIdentity::load_or_generate(&key_path)?;
    let cfg = AppConfig::load(&cfg_path)?;
    #[cfg(target_os = "linux")]
    let tray = if gtk::init().is_ok() {
        AppTray::create().ok()
    } else {
        None
    };
    #[cfg(not(target_os = "linux"))]
    let tray = AppTray::create().ok();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1060.0, 700.0])
            .with_title("RemoteDesk"),
        ..Default::default()
    };

    eframe::run_native(
        "RemoteDesk",
        options,
        Box::new(move |_cc| Ok(Box::new(RemoteDeskApp::new(identity, cfg, cfg_path, tray)))),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;

    Ok(())
}
