use anyhow::Result;
use tracing::info;

#[cfg(target_os = "windows")]
mod win_svc {
    use super::*;
    use remotedesk_common::InputEvent;
    use remotedesk_core::input::windows::WindowsInputInjector;
    use remotedesk_core::input::InputInjector;
    use std::ffi::OsString;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{ReadFile, PIPE_ACCESS_INBOUND};
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE,
        PIPE_WAIT,
    };
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, OpenInputDesktop, SetThreadDesktop, DESKTOP_ACCESS_FLAGS,
    };

    unsafe fn invoke_send_sas() {
        let dll: Vec<u16> = "sas.dll\0".encode_utf16().collect();
        if let Ok(module) = LoadLibraryW(PCWSTR(dll.as_ptr())) {
            if let Some(proc) = GetProcAddress(module, windows::core::s!("SendSAS")) {
                let func: unsafe extern "system" fn(i32) = std::mem::transmute(proc);
                func(0);
            }
        }
    }
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    const SERVICE_NAME: &str = "RemoteDeskService";

    define_windows_service!(ffi_service_main, service_main);

    pub fn run() -> Result<()> {
        if std::env::args().any(|a| a == "--console") {
            let stop = Arc::new(AtomicBool::new(false));
            return run_ipc_loop(stop);
        }
        service_dispatcher::start(SERVICE_NAME, ffi_service_main)
            .map_err(|e| anyhow::anyhow!("service_dispatcher::start failed: {e}"))
    }

    fn service_main(_args: Vec<OsString>) {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);

        let handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    stop_clone.store(true, Ordering::SeqCst);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let Ok(status_handle) = service_control_handler::register(SERVICE_NAME, handler) else {
            return;
        };

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        let _ = run_ipc_loop(stop);

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });
    }

    fn run_ipc_loop(stop: Arc<AtomicBool>) -> Result<()> {
        info!("RemoteDesk Windows Service IPC listening");
        let pipe_name: Vec<u16> = r"\\.\pipe\RemoteDeskServiceIPC\0"
            .encode_utf16()
            .collect();
        let mut injector = WindowsInputInjector::new();

        while !stop.load(Ordering::SeqCst) {
            let pipe: HANDLE = unsafe {
                CreateNamedPipeW(
                    PCWSTR(pipe_name.as_ptr()),
                    PIPE_ACCESS_INBOUND,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                    4,
                    4096,
                    4096,
                    0,
                    None,
                )
            };
            if pipe.is_invalid() {
                std::thread::sleep(Duration::from_millis(200));
                continue;
            }

            let connected = unsafe { ConnectNamedPipe(pipe, None).is_ok() };
            if connected {
                let mut len_buf = [0u8; 4];
                let mut read_bytes = 0u32;
                let ok = unsafe { ReadFile(pipe, Some(&mut len_buf), Some(&mut read_bytes), None) };
                if ok.is_ok() && read_bytes == 4 {
                    let msg_len = u32::from_le_bytes(len_buf) as usize;
                    if msg_len <= 64 * 1024 {
                        let mut payload = vec![0u8; msg_len];
                        let mut n = 0u32;
                        if unsafe { ReadFile(pipe, Some(&mut payload), Some(&mut n), None) }.is_ok() {
                            if let Ok(ev) = serde_json::from_slice::<InputEvent>(&payload[..n as usize]) {
                                handle_privileged_input(&ev, &mut injector);
                            }
                        }
                    }
                }
            }

            unsafe {
                let _ = DisconnectNamedPipe(pipe);
                let _ = CloseHandle(pipe);
            }
        }
        Ok(())
    }

    fn handle_privileged_input(ev: &InputEvent, injector: &mut WindowsInputInjector) {
        if matches!(ev, InputEvent::SendCtrlAltDel) {
            unsafe {
                invoke_send_sas();
            }
            return;
        }
        // Switch thread to active input desktop (Winlogon / UAC secure desktop) before SendInput
        unsafe {
            if let Ok(desk) = OpenInputDesktop(Default::default(), false, DESKTOP_ACCESS_FLAGS(0x01FF)) {
                let _ = SetThreadDesktop(desk);
                let _ = injector.inject(ev, None);
                let _ = CloseDesktop(desk);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod unix_svc {
    use super::*;
    use std::time::Duration;

    pub fn run() -> Result<()> {
        info!("RemoteDesk Linux/macOS service helper running");
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    #[cfg(target_os = "windows")]
    {
        win_svc::run()
    }
    #[cfg(not(target_os = "windows"))]
    {
        unix_svc::run()
    }
}
