use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Lets engine lines below WARN and dataplane debug/trace lines into the log
/// only while the verbose log is on: at INFO sing-box writes a line for every
/// connection with its destination, and dataplane debug emits per-flow diagnostics.
#[derive(Debug, Clone, Default)]
pub(crate) struct VerboseGate(Arc<AtomicU64>);

impl VerboseGate {
    /// Opens the gate until a Unix time in seconds.
    pub(crate) fn open_until(&self, until_unix: u64) {
        self.0.store(until_unix, Ordering::Release);
    }

    pub(crate) fn close(&self) {
        self.0.store(0, Ordering::Release);
    }

    pub(crate) fn deadline(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.0)
    }

    pub(crate) fn allows(&self, metadata: &tracing::Metadata<'_>) -> bool {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or_default();
        line_allowed(
            metadata.target(),
            *metadata.level(),
            now_unix,
            self.0.load(Ordering::Acquire),
        )
    }

    #[cfg(test)]
    pub(crate) fn is_open(&self, now_unix: u64) -> bool {
        now_unix < self.0.load(Ordering::Acquire)
    }
}

fn line_allowed(target: &str, level: tracing::Level, now_unix: u64, until_unix: u64) -> bool {
    let verbose_only = if target == rosetun_engines::ENGINE_OUTPUT_TARGET {
        level > tracing::Level::WARN
    } else if target == "rosetun_dataplane" || target.starts_with("rosetun_dataplane::") {
        level > tracing::Level::INFO
    } else {
        false
    };
    !verbose_only || now_unix < until_unix
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_engine_lines_are_always_allowed() {
        for level in [
            tracing::Level::ERROR,
            tracing::Level::WARN,
            tracing::Level::INFO,
            tracing::Level::DEBUG,
            tracing::Level::TRACE,
        ] {
            assert!(line_allowed("rosetun_helper_privileged", level, 100, 0));
        }
    }

    #[test]
    fn engine_warnings_and_errors_are_always_allowed() {
        for level in [tracing::Level::ERROR, tracing::Level::WARN] {
            assert!(line_allowed(
                rosetun_engines::ENGINE_OUTPUT_TARGET,
                level,
                100,
                0
            ));
            assert!(line_allowed(
                rosetun_engines::ENGINE_OUTPUT_TARGET,
                level,
                100,
                100
            ));
        }
    }

    #[test]
    fn engine_info_debug_and_trace_require_an_unexpired_deadline() {
        for level in [
            tracing::Level::INFO,
            tracing::Level::DEBUG,
            tracing::Level::TRACE,
        ] {
            assert!(line_allowed(
                rosetun_engines::ENGINE_OUTPUT_TARGET,
                level,
                99,
                100
            ));
            assert!(!line_allowed(
                rosetun_engines::ENGINE_OUTPUT_TARGET,
                level,
                100,
                100
            ));
            assert!(!line_allowed(
                rosetun_engines::ENGINE_OUTPUT_TARGET,
                level,
                101,
                100
            ));
            assert!(!line_allowed(
                rosetun_engines::ENGINE_OUTPUT_TARGET,
                level,
                0,
                0
            ));
        }
    }

    #[test]
    fn dataplane_debug_requires_verbose_gate_while_info_passes() {
        for target in ["rosetun_dataplane", "rosetun_dataplane::tun::runtime"] {
            assert!(line_allowed(target, tracing::Level::INFO, 100, 0));
            assert!(line_allowed(target, tracing::Level::WARN, 100, 0));
            assert!(line_allowed(target, tracing::Level::DEBUG, 99, 100));
            assert!(!line_allowed(target, tracing::Level::DEBUG, 100, 100));
            assert!(!line_allowed(target, tracing::Level::TRACE, 0, 0));
        }
    }

    #[test]
    fn cloned_gate_shares_its_deadline() {
        let gate = VerboseGate::default();
        let clone = gate.clone();
        gate.open_until(100);
        assert!(clone.is_open(99));
        assert!(!clone.is_open(100));
        clone.close();
        assert!(!gate.is_open(99));
    }
}
