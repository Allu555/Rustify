use anyhow::Result;
use remotedesk_common::{InputEvent, MonitorInfo};

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(target_os = "windows")]
pub mod windows;

/// Platform input injection trait.
pub trait InputInjector: Send {
    fn inject(&mut self, event: &InputEvent, active_monitor: Option<&MonitorInfo>) -> Result<()>;
}

/// Create the native platform input injector.
pub fn create_injector() -> Result<Box<dyn InputInjector>> {
    #[cfg(target_os = "windows")]
    {
        Ok(Box::new(windows::WindowsInputInjector::new()))
    }
    #[cfg(target_os = "linux")]
    {
        Ok(Box::new(linux::LinuxInputInjector::new()?))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(Box::new(macos::MacInputInjector::new()))
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        Ok(Box::new(NoopInjector))
    }
}

/// Headless / view-only no-op injector for testing.
pub struct NoopInjector;

impl InputInjector for NoopInjector {
    fn inject(&mut self, _event: &InputEvent, _active_monitor: Option<&MonitorInfo>) -> Result<()> {
        Ok(())
    }
}
