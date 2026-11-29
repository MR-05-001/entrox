use entrox_core::secret::SecretBytes;
use serde::Serialize;

#[derive(Default, Serialize)]
pub(super) struct ProcessControls {
    pub(super) core_limit_zero: Option<bool>,
    pub(super) dumpable_disabled: Option<bool>,
    pub(super) crash_ui_suppressed: Option<bool>,
}

impl ProcessControls {
    pub(super) fn dump_suppression_observed(&self) -> bool {
        self.core_limit_zero == Some(true)
            && (!cfg!(any(target_os = "linux", target_os = "android"))
                || self.dumpable_disabled == Some(true))
    }
}

/// Observe the process controls without changing them or the host reporting policy.
pub(super) fn process_controls() -> ProcessControls {
    let mut controls = ProcessControls::default();
    #[cfg(unix)]
    {
        use rustix::process::{getrlimit, Resource};

        controls.core_limit_zero = Some(getrlimit(Resource::Core).current == Some(0));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::process::{dumpable_behavior, DumpableBehavior};

        controls.dumpable_disabled = dumpable_behavior()
            .ok()
            .map(|mode| mode == DumpableBehavior::NotDumpable);
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_NOGPFAULTERRORBOX};

        // SAFETY: `GetErrorMode` reads this process's error mode and takes no arguments.
        let mode = unsafe { GetErrorMode() };
        controls.crash_ui_suppressed = Some(mode & SEM_NOGPFAULTERRORBOX != 0);
    }
    controls
}

/// Apply best-effort process dump-suppression controls (V7).
///
/// Limitation: on Windows, `SetErrorMode` suppresses crash-reporting UI dialogs and
/// `WerAddExcludedApplication` requests WER exclusion by executable name, which does not
/// block kernel/external crash dumps under privileged debuggers. On Unix, disabling
/// `RLIMIT_CORE` and Linux `PR_SET_DUMPABLE` prevents standard core dumps.
pub(super) fn harden_process() {
    #[cfg(unix)]
    {
        let _ = rustix::process::setrlimit(
            rustix::process::Resource::Core,
            rustix::process::Rlimit {
                current: Some(0),
                maximum: Some(0),
            },
        );
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let _ = rustix::process::set_dumpable_behavior(
                rustix::process::DumpableBehavior::NotDumpable,
            );
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
        };
        use windows_sys::Win32::System::ErrorReporting::WerAddExcludedApplication;

        // SAFETY: `SetErrorMode` accepts process-wide bitflags with no pointer arguments.
        unsafe {
            SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(name) = exe.file_name() {
                let wide: Vec<u16> = name.encode_wide().chain(std::iter::once(0)).collect();
                // SAFETY: `wide` is a NUL-terminated UTF-16 string valid for the duration of the call.
                let _ = unsafe { WerAddExcludedApplication(wide.as_ptr(), 0) };
            }
        }
    }
}

/// Best-effort attempt to lock key buffer pages in RAM (V7).
pub(super) fn lock_secret(secret: &SecretBytes) {
    let bytes = secret.expose();
    if bytes.is_empty() {
        return;
    }

    #[cfg(unix)]
    {
        // SAFETY: `bytes.as_ptr()` is valid and immutable for `bytes.len()` bytes.
        let _ = unsafe { rustix::mm::mlock(bytes.as_ptr().cast_mut().cast(), bytes.len()) };
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::VirtualLock;
        // SAFETY: `bytes.as_ptr()` points to a live allocation of `bytes.len()` bytes.
        let _ = unsafe { VirtualLock(bytes.as_ptr().cast(), bytes.len()) };
    }
}
