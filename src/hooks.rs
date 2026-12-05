//! Test hooks. They compile only with the `test-bridge` feature; without it
//! every function is a no-op, so a release build has no fault or pause path.
//!
//! - `SERVICENOW_TEST_WRITE_FAULT`: comma-separated `<file>:<point>[:<nth>]`
//!   specs, parsed from the right (an optional trailing number is `nth`, the
//!   field before it is the point, the rest is the file). The point fires on
//!   the nth write of that file in the process (default 1).
//! - `SERVICENOW_TEST_PAUSE=<name>`: blocks at the named point until
//!   `<name>.go` appears in the config directory, after creating
//!   `<name>.reached` there.

#[cfg(feature = "test-bridge")]
mod enabled {
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use dpapi_store::Commit;

    use crate::api::ApiError;

    const PAUSE_BOUND: Duration = Duration::from_secs(60);

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Point {
        BeforeRename,
        NotConfirmed,
        LeaveStaged,
    }

    struct Spec {
        file: String,
        point: Point,
        nth: u32,
    }

    fn parse(spec: &str) -> Option<Spec> {
        let mut parts: Vec<&str> = spec.split(':').collect();
        let nth = match parts.last().and_then(|last| last.parse::<u32>().ok()) {
            Some(nth) => {
                parts.pop();
                nth
            }
            None => 1,
        };
        let point = match parts.pop()? {
            "before-rename" => Point::BeforeRename,
            "not-confirmed" => Point::NotConfirmed,
            "leave-staged" => Point::LeaveStaged,
            _ => return None,
        };
        (!parts.is_empty()).then(|| Spec {
            file: parts.join(":"),
            point,
            nth,
        })
    }

    static COUNTS: Mutex<Option<HashMap<String, u32>>> = Mutex::new(None);

    /// Applies a configured fault to this write. `Ok(None)` means no fault
    /// fired and the caller writes normally.
    pub fn write_fault(key: &str, path: &Path, bytes: &[u8]) -> Result<Option<Commit>, ApiError> {
        let Ok(specs) = std::env::var("SERVICENOW_TEST_WRITE_FAULT") else {
            return Ok(None);
        };
        let count = {
            let mut guard = COUNTS
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let counts = guard.get_or_insert_with(HashMap::new);
            let count = counts.entry(key.to_string()).or_insert(0);
            *count += 1;
            *count
        };
        let fired = specs
            .split(',')
            .filter_map(parse)
            .find(|spec| spec.file == key && spec.nth == count);
        let Some(spec) = fired else {
            return Ok(None);
        };
        match spec.point {
            Point::BeforeRename => Err(ApiError::Other(format!(
                "injected write fault before renaming {key}"
            ))),
            Point::NotConfirmed => {
                dpapi_store::durable::write_atomic(path, bytes)
                    .map_err(|error| ApiError::Other(format!("failed to write {key}: {error}")))?;
                Ok(Some(Commit::NotConfirmed))
            }
            Point::LeaveStaged => {
                let name = path
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let staged = path.with_file_name(format!("{name}.0123456789abcdef.tmp"));
                let _ = std::fs::write(staged, bytes);
                std::process::exit(86);
            }
        }
    }

    /// Blocks at the pause point `name` when `SERVICENOW_TEST_PAUSE` names it.
    pub fn pause(name: &str) -> Result<(), ApiError> {
        if std::env::var("SERVICENOW_TEST_PAUSE").as_deref() != Ok(name) {
            return Ok(());
        }
        let Some(dir) = crate::config::config_dir() else {
            return Ok(());
        };
        std::fs::create_dir_all(&dir)
            .and_then(|()| {
                dpapi_store::durable::write_atomic(&dir.join(format!("{name}.reached")), b"")
                    .map(|_| ())
                    .map_err(std::io::Error::other)
            })
            .map_err(|error| ApiError::Other(format!("test pause '{name}': {error}")))?;
        let go = dir.join(format!("{name}.go"));
        let started = Instant::now();
        while !go.exists() {
            if started.elapsed() > PAUSE_BOUND {
                eprintln!("test pause '{name}' was not released within 60 s");
                std::process::exit(70);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn spec_parsing_takes_the_point_and_nth_from_the_right() {
            let spec = parse("keyring:work:before-rename").unwrap();
            assert_eq!(spec.file, "keyring:work");
            assert!(spec.point == Point::BeforeRename);
            assert_eq!(spec.nth, 1);
            let spec = parse("config.toml:not-confirmed:2").unwrap();
            assert_eq!((spec.file.as_str(), spec.nth), ("config.toml", 2));
            assert!(spec.point == Point::NotConfirmed);
            assert!(parse("config.toml:nowhere").is_none());
        }
    }
}

#[cfg(feature = "test-bridge")]
pub use enabled::{pause, write_fault};

#[cfg(not(feature = "test-bridge"))]
pub fn pause(_name: &str) -> Result<(), crate::api::ApiError> {
    Ok(())
}

#[cfg(not(feature = "test-bridge"))]
pub fn write_fault(
    _key: &str,
    _path: &std::path::Path,
    _bytes: &[u8],
) -> Result<Option<dpapi_store::Commit>, crate::api::ApiError> {
    Ok(None)
}
