use crate::constants;

fn options(viewport: eframe::egui::ViewportBuilder) -> eframe::NativeOptions {
    let options = eframe::NativeOptions {
        // Keep Windows on DirectComposition. An opaque swap chain can switch to a
        // hardware plane and cause G-SYNC flicker as the window starts and stops drawing.
        viewport: viewport.with_transparent(cfg!(windows)),
        renderer: eframe::Renderer::Wgpu,
        // `system_fonts::SystemFonts` takes its place.
        system_font_fallback: false,
        ..Default::default()
    };
    #[cfg(windows)]
    let options = {
        use eframe::egui_wgpu::{WgpuSetup, WgpuSetupCreateNew};

        let mut options = options;
        let mut setup = WgpuSetupCreateNew::without_display_handle();
        setup.instance_descriptor = wgpu::InstanceDescriptor::new_without_display_handle();
        setup.instance_descriptor.backends = wgpu::Backends::DX12;
        setup
            .instance_descriptor
            .backend_options
            .dx12
            .shader_compiler = wgpu::Dx12Compiler::Fxc;
        setup
            .instance_descriptor
            .backend_options
            .dx12
            .presentation_system = wgpu::Dx12SwapchainKind::DxgiFromVisual;
        setup.power_preference = wgpu::PowerPreference::LowPower;
        // The default reserves GPU memory in blocks meant for games: about 170 MB of commit
        // that this window never uses.
        let describe = setup.device_descriptor;
        setup.device_descriptor = std::sync::Arc::new(move |adapter| wgpu::DeviceDescriptor {
            memory_hints: wgpu::MemoryHints::MemoryUsage,
            ..describe(adapter)
        });
        options.wgpu_options.wgpu_setup = WgpuSetup::CreateNew(setup);
        options.wgpu_options.surface.present_mode = wgpu::PresentMode::AutoVsync;
        tracing::info!(
            frame_latency = ?options.wgpu_options.surface.desired_maximum_frame_latency,
            "graphics surface configuration"
        );
        options.wgpu_options.on_surface_status = surface_status_handler();
        options
    };
    options
}

pub(crate) fn run(
    viewport: eframe::egui::ViewportBuilder,
    creator: eframe::AppCreator<'_>,
) -> eframe::Result {
    let result = eframe::run_native(
        constants::TITLE,
        options(viewport),
        Box::new(move |cc| {
            if let Some(state) = &cc.wgpu_render_state {
                let info = state.adapter.get_info();
                tracing::info!(renderer = "wgpu", backend = ?info.backend, "GUI renderer selected");
                tracing::debug!(adapter = %info.name, "GUI graphics adapter");
            }
            creator(cc)
        }),
    );
    if let Err(error) = &result {
        // Driver errors may include local paths. Record only the error category.
        tracing::error!(error = failure_kind(error), "GUI initialization failed");
    }
    result
}

fn failure_kind(error: &eframe::Error) -> &'static str {
    match error {
        eframe::Error::Wgpu(error) => match error {
            eframe::egui_wgpu::WgpuError::RequestAdapterError(_) => "adapter unavailable",
            eframe::egui_wgpu::WgpuError::RequestDeviceError(_) => "device creation failed",
            eframe::egui_wgpu::WgpuError::CreateSurfaceError(_) => "surface creation failed",
            eframe::egui_wgpu::WgpuError::NoSurfaceFormatsAvailable => "surface format unavailable",
            _ => "graphics initialization failed",
        },
        _ => "window initialization failed",
    }
}

#[cfg(windows)]
fn surface_status_handler() -> std::sync::Arc<
    dyn Fn(&wgpu::CurrentSurfaceTexture) -> eframe::egui_wgpu::SurfaceErrorAction + Send + Sync,
> {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    use eframe::egui_wgpu::SurfaceErrorAction;
    use wgpu::CurrentSurfaceTexture;

    let warnings = Mutex::new([crate::logging::RepeatedWarning::default(); 2]);
    Arc::new(move |status| {
        crate::frame_stats::SURFACE.record(status);
        match status {
            CurrentSurfaceTexture::Outdated => {
                tracing::trace!("graphics surface outdated; reconfiguring");
                SurfaceErrorAction::Reconfigure
            }
            CurrentSurfaceTexture::Lost => {
                tracing::debug!("graphics surface lost; recreating");
                SurfaceErrorAction::RecreateSurface
            }
            CurrentSurfaceTexture::Timeout | CurrentSurfaceTexture::Validation => {
                let (index, event) = if matches!(status, CurrentSurfaceTexture::Timeout) {
                    (0, "timeout")
                } else {
                    (1, "validation")
                };
                let count = warnings
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)[index]
                    .observe(Instant::now());
                if let Some(count) = count {
                    tracing::warn!(event, count, "dropped graphics frames");
                }
                SurfaceErrorAction::SkipFrame
            }
            _ => SurfaceErrorAction::SkipFrame,
        }
    })
}

#[test]
fn only_windows_requests_a_transparent_window() {
    let options = options(eframe::egui::ViewportBuilder::default());
    assert_eq!(options.viewport.transparent, Some(cfg!(windows)));
}
