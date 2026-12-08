//! The DPAPI store as the CLI uses it: construction, the availability
//! preflight, and the mapping of store errors to user-facing ones.

use dpapi_store::{Backend, DistroGuid, Doctor, Error, ErrorKind, Store};

use crate::api::ApiError;

/// The tool name every binding and lock directory carries.
pub const TOOL: &str = "servicenow-cli";

/// User-scope override for the PowerShell the WSL bridge runs.
pub const POWERSHELL_ENV: &str = "SERVICENOW_POWERSHELL";

/// Where a sign-in lives: the backend and, on WSL, the distro and user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub backend: Backend,
    pub distro: Option<String>,
    pub uid: Option<u32>,
}

impl Identity {
    pub fn of(store: &Store) -> Self {
        #[cfg(unix)]
        {
            Self {
                backend: store.backend(),
                distro: store.distro().map(str::to_string),
                uid: Some(store.uid()),
            }
        }
        #[cfg(windows)]
        {
            Self {
                backend: store.backend(),
                distro: None,
                uid: None,
            }
        }
    }

    #[cfg(test)]
    pub fn windows() -> Self {
        Self {
            backend: Backend::WindowsDpapi,
            distro: None,
            uid: None,
        }
    }
}

/// Whether the DPAPI store can serve this process: native Windows, or WSL
/// with `WSL_DISTRO_NAME`, which every binding carries. A WSL kernel without
/// it (cron, `sudo`, a container on a WSL 2 host) is plain Linux here.
pub fn is_dpapi_platform() -> bool {
    cfg!(windows)
        || (crate::browser::is_wsl()
            && std::env::var_os("WSL_DISTRO_NAME").is_some_and(|name| !name.is_empty()))
}

/// The backend a profile without a record reports when its marker is `dpapi`.
pub fn platform_backend() -> Backend {
    if cfg!(windows) {
        Backend::WindowsDpapi
    } else {
        Backend::WslDpapi
    }
}

/// Opens the DPAPI store for this platform. Opening checks nothing: the
/// preflight does.
pub fn open_store() -> Result<Store, ApiError> {
    #[cfg(unix)]
    {
        let powershell = std::env::var_os(POWERSHELL_ENV)
            .filter(|value| !value.is_empty())
            .map(|path| {
                dpapi_store::TrustedPowershellPath::from_user_scope(path).map_err(|error| {
                    ApiError::InvalidInput(format!("{POWERSHELL_ENV}: {}", error.detail()))
                })
            })
            .transpose()?;
        Ok(Store::wsl(dpapi_store::WslOptions {
            powershell,
            on_warning: None,
        }))
    }
    #[cfg(windows)]
    {
        Ok(Store::windows(dpapi_store::WindowsOptions::default()))
    }
}

/// Why a doctor report means the store cannot be used, or `Ok`. The root
/// flush is best effort and never fails the check.
pub fn store_usable(doctor: &Doctor) -> Result<(), String> {
    if let Err(error) = &doctor.lock_dir {
        return Err(format!("the lock directory is unusable ({error})"));
    }
    match &doctor.probe {
        Err(error) => Err(format!("the store probe failed ({error})")),
        Ok(report) if !report.posix_rename => {
            Err("the store volume does not support POSIX rename, which the store needs".into())
        }
        Ok(report) if !report.posix_delete => {
            Err("the store volume does not support POSIX delete, which the store needs".into())
        }
        Ok(_) => Ok(()),
    }
}

fn unusable(reason: &str) -> ApiError {
    ApiError::InvalidInput(format!(
        "the DPAPI store is not usable: {reason}; use `--credential-store plaintext` to keep the credential in the config file, `--credential-store keyring` if a Secret Service is running, or set the SERVICENOW_* environment variables"
    ))
}

/// The secret-free availability check that runs before any secret is read or
/// browser started. On WSL it also returns the distro's registration GUID,
/// which the binding carries.
pub fn preflight(store: &Store) -> Result<Option<DistroGuid>, ApiError> {
    #[cfg(unix)]
    let guid = Some(store.identify().map_err(|error| {
        if error.kind() == ErrorKind::WrongEnvironment {
            ApiError::InvalidInput(format!(
                "the DPAPI store is not available here ({}); use `--credential-store keyring` or `plaintext`, or set the SERVICENOW_* environment variables",
                error.detail()
            ))
        } else if error.kind() == ErrorKind::Unavailable || error.kind() == ErrorKind::BridgeLaunch
        {
            unusable(&error.to_string())
        } else {
            store_error(&error)
        }
    })?);
    #[cfg(windows)]
    let guid = None;
    store_usable(&store.doctor(TOOL)).map_err(|reason| unusable(&reason))?;
    Ok(guid)
}

/// The one message per error kind. Retryable kinds say to retry; none says
/// "not signed in", which only an absent entry means.
fn describe(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::Unavailable => "the DPAPI store is unavailable",
        ErrorKind::Locked => {
            "the Windows user's DPAPI keys are not loaded (sign in to Windows interactively)"
        }
        ErrorKind::AccessDenied => "Windows refused access to the stored sign-in",
        ErrorKind::Io => "reading or writing the DPAPI store failed",
        ErrorKind::Corrupt => "the stored sign-in cannot be decrypted or checked; sign in again",
        ErrorKind::TooLarge => "the sign-in is too large for the DPAPI store; nothing was stored",
        ErrorKind::Busy => "another process is changing the stored sign-in; retry",
        ErrorKind::BridgeLaunch => {
            "the PowerShell bridge did not start (is Windows interop enabled?); retry"
        }
        ErrorKind::Bridge => "the PowerShell bridge failed; retry",
        ErrorKind::LockTimeout => {
            "another servicenow process holds the stored sign-in's lock; retry"
        }
        ErrorKind::WrongEnvironment => {
            "this sign-in belongs to another distro or user; sign in again here"
        }
        ErrorKind::OutcomeUnknown => {
            "the result of the store change is unknown; run `servicenow auth verify`"
        }
        _ => "the DPAPI store reported an error",
    }
}

/// Maps a store error to the CLI's error.
/// An entry that cannot be decrypted or belongs to another environment is
/// fixed by signing in again, so it is an authentication error.
pub fn store_error(error: &Error) -> ApiError {
    let message = format!("{} ({})", describe(error.kind()), error.detail());
    match error.kind() {
        ErrorKind::Corrupt | ErrorKind::WrongEnvironment => ApiError::Auth(message),
        _ => ApiError::Other(message),
    }
}

/// The one constructor for "there is no credential for this profile".
pub fn not_signed_in(profile: &str) -> ApiError {
    ApiError::InvalidInput(format!(
        "Not signed in for profile '{profile}'; run `{}`",
        crate::profile::login_command(profile)
    ))
}

/// The declared maximum serialized size of a stored credential per kind.
fn size_limit(kind: &str) -> usize {
    match kind {
        "basic" => 4 * 1024,
        "bearer" => 16 * 1024,
        "oauth" => 32 * 1024,
        _ => 48 * 1024,
    }
}

/// Rejects serialized credentials above the kind's limit, whatever path
/// produced them.
pub fn check_size(kind: &str, bytes: &[u8]) -> Result<(), ApiError> {
    let limit = size_limit(kind);
    if bytes.len() > limit {
        return Err(ApiError::InvalidInput(format!(
            "the {kind} sign-in is larger than {} KiB, the most the DPAPI store keeps for it; nothing was stored",
            limit / 1024
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use dpapi_store::ProbeReport;

    use super::*;

    fn doctor(lock_dir: bool, probe: Result<ProbeReport, ()>) -> Doctor {
        Doctor {
            backend: Backend::WslDpapi,
            inside_guarantee: true,
            lock_dir: if lock_dir {
                Ok(PathBuf::from("locks"))
            } else {
                Err(Error::new(ErrorKind::Io, "no lock dir"))
            },
            powershell: None,
            interop_disabled: None,
            probe: probe.map_err(|()| Error::new(ErrorKind::Unavailable, "probe failed")),
        }
    }

    fn report(posix_rename: bool, posix_delete: bool, root_flush: bool) -> ProbeReport {
        ProbeReport {
            posix_rename,
            posix_delete,
            root_flush,
        }
    }

    #[test]
    fn the_store_is_usable_only_with_a_lock_dir_and_posix_rename_and_delete() {
        assert!(store_usable(&doctor(true, Ok(report(true, true, true)))).is_ok());
        assert!(
            store_usable(&doctor(true, Ok(report(true, true, false)))).is_ok(),
            "the root flush is informational"
        );
        let failing = [
            doctor(true, Err(())),
            doctor(false, Ok(report(true, true, true))),
            doctor(true, Ok(report(false, true, true))),
            doctor(true, Ok(report(true, false, true))),
        ];
        for doctor in &failing {
            assert!(store_usable(doctor).is_err(), "{doctor:?}");
        }
        assert!(
            store_usable(&failing[2])
                .unwrap_err()
                .contains("POSIX rename")
        );
        assert!(
            store_usable(&failing[3])
                .unwrap_err()
                .contains("POSIX delete")
        );
    }

    #[test]
    fn every_error_kind_has_its_own_message_and_retryable_ones_say_retry() {
        let kinds = [
            ErrorKind::Unavailable,
            ErrorKind::Locked,
            ErrorKind::AccessDenied,
            ErrorKind::Io,
            ErrorKind::Corrupt,
            ErrorKind::TooLarge,
            ErrorKind::Busy,
            ErrorKind::BridgeLaunch,
            ErrorKind::Bridge,
            ErrorKind::LockTimeout,
            ErrorKind::WrongEnvironment,
            ErrorKind::OutcomeUnknown,
        ];
        let mut seen = std::collections::BTreeSet::new();
        for kind in kinds {
            let message = store_error(&Error::new(kind, "detail")).to_string();
            assert!(seen.insert(describe(kind)), "{kind:?} shares a message");
            assert!(message.contains("detail"));
            assert!(
                !message.to_lowercase().contains("not signed in"),
                "{message}"
            );
            assert_eq!(
                message.contains("retry"),
                kind.is_retryable(),
                "{kind:?}: {message}"
            );
        }
    }

    #[test]
    fn not_signed_in_names_the_login_command() {
        let message = not_signed_in("work").to_string();
        assert_eq!(
            message,
            "Not signed in for profile 'work'; run `servicenow auth login --profile work`"
        );
    }

    #[test]
    fn credentials_over_the_kind_limit_are_refused() {
        for (kind, limit) in [
            ("basic", 4 * 1024),
            ("bearer", 16 * 1024),
            ("oauth", 32 * 1024),
            ("browser", 48 * 1024),
        ] {
            assert!(check_size(kind, &vec![b'x'; limit]).is_ok(), "{kind}");
            assert!(check_size(kind, &vec![b'x'; limit + 1]).is_err(), "{kind}");
        }
    }
}
