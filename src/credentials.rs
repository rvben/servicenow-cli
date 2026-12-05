use serde::{Deserialize, Serialize};

use crate::api::ApiError;

const SERVICE: &str = "servicenow-cli";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoredCredential {
    Basic {
        password: String,
    },
    Browser {
        cookie: String,
        user_token: String,
    },
    Bearer {
        access_token: String,
    },
    #[serde(rename = "oauth")]
    OAuth {
        access_token: String,
        refresh_token: Option<String>,
        expires_at: Option<u64>,
        client_secret: Option<String>,
    },
}

impl StoredCredential {
    pub fn secret(&self) -> &str {
        match self {
            Self::Basic { password } => password,
            Self::Browser { cookie, .. } => cookie,
            Self::Bearer { access_token } | Self::OAuth { access_token, .. } => access_token,
        }
    }
}

/// A directory standing in for the OS keychain, for tests built with the
/// `test-bridge` feature. The value `unavailable` makes the keychain
/// unavailable.
#[cfg(feature = "test-bridge")]
mod fake {
    use std::path::PathBuf;

    pub enum Mode {
        Real,
        Unavailable,
        Dir(PathBuf),
    }

    pub fn mode() -> Mode {
        match std::env::var_os("SERVICENOW_TEST_KEYRING_DIR") {
            None => Mode::Real,
            Some(value) if value == "unavailable" => Mode::Unavailable,
            Some(value) => Mode::Dir(PathBuf::from(value)),
        }
    }

    pub fn path(dir: &std::path::Path, profile: &str) -> PathBuf {
        dir.join(format!("{profile}.json"))
    }
}

pub fn store(profile: &str, credential: &StoredCredential) -> Result<(), ApiError> {
    let encoded = serde_json::to_string(credential)
        .map_err(|error| ApiError::Other(format!("failed to encode credential: {error}")))?;
    #[cfg(feature = "test-bridge")]
    match fake::mode() {
        fake::Mode::Unavailable => {
            return Err(unavailable_error("the test keychain is unavailable"));
        }
        fake::Mode::Dir(dir) => {
            return crate::files::write_keyed(
                &format!("keyring:{profile}"),
                &fake::path(&dir, profile),
                encoded.as_bytes(),
            )
            .map(|_| ());
        }
        fake::Mode::Real => {}
    }
    entry(profile)?
        .set_password(&encoded)
        .map_err(|error| keyring_error(profile, "store", error))
}

pub fn load(profile: &str) -> Result<StoredCredential, ApiError> {
    #[cfg(feature = "test-bridge")]
    let encoded = match fake::mode() {
        fake::Mode::Unavailable => {
            return Err(unavailable_error("the test keychain is unavailable"));
        }
        fake::Mode::Dir(dir) => match std::fs::read_to_string(fake::path(&dir, profile)) {
            Ok(encoded) => encoded,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(keyring_error(profile, "read", keyring::Error::NoEntry));
            }
            Err(error) => {
                return Err(ApiError::Other(format!(
                    "failed to read the test keychain: {error}"
                )));
            }
        },
        fake::Mode::Real => entry(profile)?
            .get_password()
            .map_err(|error| keyring_error(profile, "read", error))?,
    };
    #[cfg(not(feature = "test-bridge"))]
    let encoded = entry(profile)?
        .get_password()
        .map_err(|error| keyring_error(profile, "read", error))?;
    serde_json::from_str(&encoded)
        .map_err(|error| ApiError::Other(format!("credential in keychain is invalid: {error}")))
}

pub fn delete(profile: &str) -> Result<bool, ApiError> {
    #[cfg(feature = "test-bridge")]
    match fake::mode() {
        fake::Mode::Unavailable => {
            return Err(unavailable_error("the test keychain is unavailable"));
        }
        fake::Mode::Dir(dir) => {
            return match std::fs::remove_file(fake::path(&dir, profile)) {
                Ok(()) => Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(ApiError::Other(format!(
                    "failed to remove the test keychain entry: {error}"
                ))),
            };
        }
        fake::Mode::Real => {}
    }
    match entry(profile)?.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring::Error::NoEntry) => Ok(false),
        Err(error) => Err(keyring_error(profile, "delete", error)),
    }
}

pub fn available() -> Result<(), ApiError> {
    #[cfg(feature = "test-bridge")]
    match fake::mode() {
        fake::Mode::Unavailable => {
            return Err(unavailable_error("the test keychain is unavailable"));
        }
        fake::Mode::Dir(_) => return Ok(()),
        fake::Mode::Real => {}
    }
    keyring::Entry::store_status()
        .as_ref()
        .map_err(|error| unavailable_error(&error.to_string()))
        .map(|_| ())
}

fn unavailable_error(detail: &str) -> ApiError {
    if detail.contains("org.freedesktop.secrets") && detail.contains("ServiceUnknown") {
        ApiError::InvalidInput(
            "OS credential store is unavailable: no Secret Service provider is running".into(),
        )
    } else {
        ApiError::InvalidInput(format!("OS credential store is unavailable: {detail}"))
    }
}

fn entry(profile: &str) -> Result<keyring::Entry, ApiError> {
    keyring::Entry::new(SERVICE, &format!("profile:{profile}"))
        .map_err(|error| keyring_error(profile, "open", error))
}

fn keyring_error(profile: &str, operation: &str, error: keyring::Error) -> ApiError {
    match error {
        keyring::Error::NoEntry => crate::dpapi::not_signed_in(profile),
        other => ApiError::InvalidInput(format!(
            "failed to {operation} OS-keychain credential: {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_credentials_never_expose_a_common_secret_field() {
        let credential = StoredCredential::OAuth {
            access_token: "access".into(),
            refresh_token: Some("refresh".into()),
            expires_at: Some(42),
            client_secret: Some("client".into()),
        };
        let encoded = serde_json::to_value(&credential).unwrap();
        assert_eq!(encoded["kind"], "oauth");
        assert!(encoded.get("secret").is_none());
        assert_eq!(credential.secret(), "access");

        let browser = StoredCredential::Browser {
            cookie: "JSESSIONID=synthetic".into(),
            user_token: "synthetic-user-token".into(),
        };
        let encoded = serde_json::to_value(&browser).unwrap();
        assert_eq!(encoded["kind"], "browser");
        assert!(encoded.get("secret").is_none());
        assert_eq!(browser.secret(), "JSESSIONID=synthetic");
    }

    #[test]
    fn missing_linux_secret_service_has_a_human_error() {
        let error = unavailable_error(
            "Platform failure: zbus error: org.freedesktop.DBus.Error.ServiceUnknown: \
             The name org.freedesktop.secrets was not provided by any .service files",
        );
        assert_eq!(
            error.to_string(),
            "OS credential store is unavailable: no Secret Service provider is running"
        );
        assert!(!error.to_string().contains("zbus"));
    }
}
