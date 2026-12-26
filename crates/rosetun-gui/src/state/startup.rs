//! Lockdown keeps the network closed from the moment the system starts. Where Rosetun does not
//! start and connect by itself, the computer is offline after a restart and nothing says why.

use rosetun_shell::AutostartState;

use super::{Action, SettingsAction, State};

pub(crate) struct StartupState {
    /// The check box in the Lockdown dialog.
    pub(crate) wanted: bool,
    /// The answer to that check box, until the confirmed Lockdown is on.
    after_lockdown: Option<bool>,
    /// The answer to the reminder is being saved.
    pub(super) answering: bool,
}

impl Default for StartupState {
    fn default() -> Self {
        Self {
            wanted: true,
            after_lockdown: None,
            answering: false,
        }
    }
}

impl State {
    /// Autostart that has not been read yet counts as fine: a guess must not warn. Another copy
    /// that starts connects as well: it reads the same settings.
    fn offline_after_restart(&self) -> bool {
        self.config_ready
            && self.settings.screen.autostart.is_some_and(|autostart| {
                autostart == AutostartState::Off || !self.config.interface.connect_on_start
            })
    }

    pub(crate) fn startup_offered(&self) -> bool {
        self.lockdown_confirmation == Some(true) && self.offline_after_restart()
    }

    /// Once answered it is gone, although the answer is still being saved: the one from the
    /// Lockdown dialog is saved right after Lockdown turns on, and the reminder must not flash in
    /// between. Other saves leave it where it is.
    pub(crate) fn startup_reminder_shown(&self) -> bool {
        self.lockdown_active()
            && !self.config.interface.startup_reminder_hidden
            && !(self.startup.answering && self.settings_pending())
            && self.offline_after_restart()
    }

    pub(super) fn remember_startup_choice(&mut self) {
        self.startup.after_lockdown = self.startup_offered().then_some(self.startup.wanted);
    }

    /// The Lockdown command ended; a declined or failed one changes nothing about startup.
    pub(super) fn apply_startup_choice(&mut self, lockdown_on: bool) {
        let choice = self.startup.after_lockdown.take();
        if !lockdown_on {
            return;
        }
        match choice {
            Some(true) => self.queue_connect_at_sign_in(),
            Some(false) => {
                self.startup.answering = true;
                self.queue_setting(Action::Settings(SettingsAction::HideStartupReminder));
            }
            None => {}
        }
    }

    pub(super) fn queue_connect_at_sign_in(&mut self) {
        self.startup.answering = true;
        self.queue_setting(Action::Settings(SettingsAction::SetConnectOnStart(true)));
        self.queue_setting(Action::Settings(SettingsAction::SetAutostart(true)));
    }
}
