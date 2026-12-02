use super::{CapturedFrame, Capturer};
use anyhow::{Context, Result};
use remotedesk_common::MonitorInfo;
use windows::core::Interface;
use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, ID3D11Texture2D,
    D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
};
use windows::Win32::Graphics::Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM;
use windows::Win32::Graphics::Dxgi::{
    CreateDXGIFactory1, IDXGIFactory1, IDXGIOutput1, IDXGIOutputDuplication, IDXGIResource,
    DXGI_ERROR_ACCESS_LOST, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
};

/// Windows DXGI Desktop Duplication capturer with multi-monitor support.
pub struct DxgiCapturer {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    duplication: Option<IDXGIOutputDuplication>,
    staging: Option<ID3D11Texture2D>,
    monitors: Vec<MonitorInfo>,
    active_monitor: u32,
    width: u32,
    height: u32,
}

unsafe impl Send for DxgiCapturer {}

impl DxgiCapturer {
    pub fn new() -> Result<Self> {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                None,
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .context("D3D11CreateDevice failed")?;
        }
        let device = device.ok_or_else(|| anyhow::anyhow!("missing ID3D11Device"))?;
        let context = context.ok_or_else(|| anyhow::anyhow!("missing ID3D11DeviceContext"))?;

        let monitors = enumerate_dxgi_monitors()?;
        let mut cap = Self {
            device,
            context,
            duplication: None,
            staging: None,
            monitors,
            active_monitor: 0,
            width: 0,
            height: 0,
        };
        if !cap.monitors.is_empty() {
            cap.init_duplication(0)?;
        }
        Ok(cap)
    }

    fn init_duplication(&mut self, monitor_id: u32) -> Result<()> {
        self.duplication = None;
        self.staging = None;
        unsafe {
            let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
            let mut idx = 0u32;
            let mut adapter_idx = 0u32;
            while let Ok(adapter) = factory.EnumAdapters1(adapter_idx) {
                let mut out_idx = 0u32;
                while let Ok(output) = adapter.EnumOutputs(out_idx) {
                    if idx == monitor_id {
                        let output1: IDXGIOutput1 = output.cast()?;
                        let desc = output1.GetDesc()?;
                        let rect = desc.DesktopCoordinates;
                        self.width = (rect.right - rect.left).max(1) as u32;
                        self.height = (rect.bottom - rect.top).max(1) as u32;
                        let dupl = output1.DuplicateOutput(&self.device)?;
                        self.duplication = Some(dupl);
                        self.active_monitor = monitor_id;
                        return Ok(());
                    }
                    idx += 1;
                    out_idx += 1;
                }
                adapter_idx += 1;
            }
        }
        anyhow::bail!("monitor {monitor_id} not found")
    }

    fn ensure_staging(&mut self, width: u32, height: u32) -> Result<ID3D11Texture2D> {
        if let Some(tex) = &self.staging {
            return Ok(tex.clone());
        }
        let desc = D3D11_TEXTURE2D_DESC {
            Width: width,
            Height: height,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut tex: Option<ID3D11Texture2D> = None;
        unsafe {
            self.device.CreateTexture2D(&desc, None, Some(&mut tex))?;
        }
        let tex = tex.ok_or_else(|| anyhow::anyhow!("CreateTexture2D returned null"))?;
        self.staging = Some(tex.clone());
        Ok(tex)
    }
}

impl Capturer for DxgiCapturer {
    fn list_monitors(&self) -> Result<Vec<MonitorInfo>> {
        Ok(self.monitors.clone())
    }

    fn select_monitor(&mut self, monitor_id: u32) -> Result<()> {
        self.init_duplication(monitor_id)
    }

    fn capture_frame(&mut self) -> Result<Option<CapturedFrame>> {
        let Some(dupl) = self.duplication.clone() else {
            return Ok(None);
        };
        let mut frame_info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        let res = unsafe { dupl.AcquireNextFrame(16, &mut frame_info, &mut resource) };
        if let Err(e) = res {
            if e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                return Ok(None);
            }
            if e.code() == DXGI_ERROR_ACCESS_LOST {
                let id = self.active_monitor;
                let _ = self.init_duplication(id);
                return Ok(None);
            }
            return Err(e.into());
        }

        let Some(resource) = resource else {
            unsafe {
                let _ = dupl.ReleaseFrame();
            }
            return Ok(None);
        };

        let tex: ID3D11Texture2D = resource.cast()?;
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        unsafe { tex.GetDesc(&mut desc) };

        let staging = self.ensure_staging(desc.Width, desc.Height)?;
        let mut rgba = vec![0u8; (desc.Width * desc.Height * 4) as usize];

        unsafe {
            self.context.CopyResource(&staging, &tex);
            let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
            self.context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))?;

            let src_ptr = mapped.pData as *const u8;
            let row_pitch = mapped.RowPitch as usize;
            let w = desc.Width as usize;
            let h = desc.Height as usize;
            for y in 0..h {
                let row = std::slice::from_raw_parts(src_ptr.add(y * row_pitch), w * 4);
                let dst_row = &mut rgba[y * w * 4..(y + 1) * w * 4];
                for x in 0..w {
                    let s = x * 4;
                    dst_row[s] = row[s + 2];     // R
                    dst_row[s + 1] = row[s + 1]; // G
                    dst_row[s + 2] = row[s];     // B
                    dst_row[s + 3] = 255;        // A
                }
            }
            self.context.Unmap(&staging, 0);
            let _ = dupl.ReleaseFrame();
        }

        Ok(Some(CapturedFrame {
            monitor_id: self.active_monitor,
            width: desc.Width,
            height: desc.Height,
            rgba,
        }))
    }
}

fn enumerate_dxgi_monitors() -> Result<Vec<MonitorInfo>> {
    let mut list = Vec::new();
    unsafe {
        let factory: IDXGIFactory1 = CreateDXGIFactory1()?;
        let mut idx = 0u32;
        let mut adapter_idx = 0u32;
        while let Ok(adapter) = factory.EnumAdapters1(adapter_idx) {
            let mut out_idx = 0u32;
            while let Ok(output) = adapter.EnumOutputs(out_idx) {
                let desc = output.GetDesc()?;
                let rect = desc.DesktopCoordinates;
                let name = String::from_utf16_lossy(&desc.DeviceName)
                    .trim_end_matches('\0')
                    .to_string();
                list.push(MonitorInfo {
                    id: idx,
                    name,
                    width: (rect.right - rect.left).max(1) as u32,
                    height: (rect.bottom - rect.top).max(1) as u32,
                    x: rect.left,
                    y: rect.top,
                    is_primary: rect.left == 0 && rect.top == 0,
                });
                idx += 1;
                out_idx += 1;
            }
            adapter_idx += 1;
        }
    }
    Ok(list)
}
