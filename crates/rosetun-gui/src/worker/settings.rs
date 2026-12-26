use super::*;

impl WorkerDispatcher {
    pub(crate) fn set_interface_scale(&self, percent: u16) {
        self.spawn_complete("rosetun-set-interface-scale", move |store| {
            WorkerEvent::Settings(SettingsEvent::SetInterfaceScale(set_interface_scale(
                store, percent,
            )))
        });
    }

    pub(crate) fn set_language(&self, language: LanguageSetting) {
        self.spawn_complete("rosetun-set-language", move |store| {
            WorkerEvent::Settings(SettingsEvent::SetLanguage(set_language(store, language)))
        });
    }

    pub(crate) fn set_accent(&self, accent: AccentPreset) {
        self.spawn_complete("rosetun-set-accent", move |store| {
            WorkerEvent::Settings(SettingsEvent::SetAccent(set_accent(store, accent)))
        });
    }

    pub(crate) fn change_setting(&self, change: SettingChange) {
        self.spawn_complete("rosetun-change-setting", move |store| {
            let result = rosetun_core::change_setting(store, change.clone());
            WorkerEvent::Settings(SettingsEvent::Setting(change, result))
        });
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn load_autostart(&self) {
        self.spawn_task("rosetun-load-autostart", publish_autostart);
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn set_autostart(&self, enabled: bool) {
        self.spawn_task("rosetun-set-autostart", move |publisher| {
            let _order = autostart_order();
            let result = (|| {
                let exe = std::env::current_exe()?;
                if enabled {
                    #[cfg(any(windows, target_os = "linux"))]
                    {
                        let description = tr!("autostart-task-description");
                        rosetun_shell::enable_autostart(&autostart(&exe, &description))?;
                    }
                    #[cfg(target_os = "macos")]
                    rosetun_shell::enable_autostart(&exe)?;
                } else {
                    rosetun_shell::disable_autostart()?;
                }
                rosetun_shell::autostart_state(&exe)
            })()
            .inspect_err(|error| {
                #[cfg(target_os = "macos")]
                tracing::warn!(%error, enabled, "could not change autostart");
                #[cfg(not(target_os = "macos"))]
                tracing::warn!(
                    code = error.raw_os_error(),
                    enabled,
                    "could not change autostart"
                );
            });
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Settings(SettingsEvent::SetAutostart(result)),
            );
        });
    }

    /// Moves autostart of an earlier version from the Run value to the
    /// sign-in task, without telling the user. Runs at every start until it
    /// succeeds; nothing is left to move after that. Autostart is read
    /// afterwards: before the move it would look turned off.
    #[cfg(windows)]
    pub(crate) fn move_autostart_to_task(&self) {
        self.spawn_task("rosetun-move-autostart", move |publisher| {
            let description = tr!("autostart-task-description");
            let result = std::env::current_exe().and_then(|exe| {
                rosetun_shell::move_autostart_to_task(&autostart(&exe, &description))
            });
            match result {
                Ok(true) => tracing::info!("autostart moved to the sign-in task"),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(code = error.raw_os_error(), "could not move autostart");
                }
            }
            publish_autostart(publisher);
        });
    }

    pub(crate) fn skip_version(&self, version: String) {
        self.spawn_complete("rosetun-skip-version", move |store| {
            WorkerEvent::Settings(SettingsEvent::SkipVersion(rosetun_core::skip_version(
                store,
                Some(version),
            )))
        });
    }

    #[cfg(any(windows, target_os = "linux", test))]
    pub(crate) fn announce_update(&self, version: String) {
        self.spawn_complete("rosetun-announce-update", move |store| {
            if rosetun_core::record_update_announced(store, version).is_err() {
                tracing::warn!("could not save the announced update");
            }
            WorkerEvent::Settings(SettingsEvent::AnnounceUpdate)
        });
    }

    pub(crate) fn set_dns(&self, dns: DnsSettings) {
        self.spawn_complete("rosetun-set-dns", move |store| {
            WorkerEvent::Settings(SettingsEvent::SetDns(set_dns(store, dns)))
        });
    }

    pub(crate) fn reset_settings(&self) {
        self.spawn_complete("rosetun-reset-settings", move |store| {
            WorkerEvent::Settings(SettingsEvent::ResetSettings(reset_settings(store)))
        });
    }

    pub(crate) fn set_verbose_log(&self, on: bool) {
        self.spawn_task("rosetun-set-verbose-log", move |publisher| {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|value| value.as_secs())
                .unwrap_or_default();
            let result = set_verbose_log(&publisher.store, on, now_unix);
            publisher.complete(WorkerEvent::Settings(SettingsEvent::SetVerboseLog(result)));
        });
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    pub(crate) fn open_folder(&self, folder: PathBuf) {
        self.spawn_task("rosetun-open-folder", move |publisher| {
            #[cfg(windows)]
            let result = Command::new("explorer.exe").arg(folder).spawn().map(|_| ());
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let result = rosetun_shell::open_folder(&folder);
            emit(
                &publisher.tx,
                &publisher.repaint,
                WorkerEvent::Settings(SettingsEvent::OpenFolder(result)),
            );
        });
    }
}

/// Held while autostart is read or changed and the result is sent, so that an older reading never
/// arrives after a newer one.
#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn autostart_order() -> std::sync::MutexGuard<'static, ()> {
    static ORDER: Mutex<()> = Mutex::new(());
    ORDER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(any(windows, target_os = "linux", target_os = "macos"))]
fn publish_autostart(publisher: ConfigPublisher) {
    let _order = autostart_order();
    let result = std::env::current_exe()
        .and_then(|exe| rosetun_shell::autostart_state(&exe))
        .inspect_err(|error| {
            #[cfg(target_os = "macos")]
            tracing::warn!(%error, "could not read autostart");
            #[cfg(not(target_os = "macos"))]
            tracing::warn!(code = error.raw_os_error(), "could not read autostart");
        });
    emit(
        &publisher.tx,
        &publisher.repaint,
        WorkerEvent::Settings(SettingsEvent::AutostartLoaded(result)),
    );
}

#[cfg(any(windows, target_os = "linux"))]
fn autostart<'a>(exe: &'a Path, description: &'a str) -> rosetun_shell::Autostart<'a> {
    rosetun_shell::Autostart {
        exe,
        argument: crate::HIDDEN_ARG,
        description,
    }
}
