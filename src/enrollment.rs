//! The enrollment record: which profiles keep their credential in the DPAPI
//! store, and the binding each entry belongs to.
//!
//! `<config dir>/enrollment.toml` holds one secret-free table per profile. A
//! profile with a table authenticates from the store whatever its config
//! marker says, and every binding is built from the table, never from current
//! configuration or overrides.

use std::collections::BTreeMap;
use std::path::PathBuf;

use dpapi_store::{Backend, Binding, BindingFields, Commit, DistroGuid, OAuthClient, Origin};
use serde::{Deserialize, Serialize};

use crate::api::{ApiError, normalize_instance};
use crate::config::{AuthType, config_dir};
use crate::dpapi::{Identity, TOOL};
use crate::files::{ConfigLock, persist};

const RECORDS_FILE: &str = "enrollment.toml";

pub fn records_path() -> PathBuf {
    config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join(RECORDS_FILE)
}

/// One profile's enrollment: the binding fields and, on WSL, the identity of
/// the distro and user that signed in.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Enrollment {
    pub backend: String,
    pub scheme: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distro: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
}

/// What a profile's record table is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordState {
    Absent,
    Valid(Box<Enrollment>),
    /// A table that does not parse as an enrollment; the text says why.
    Unreadable(String),
}

/// The origin of an instance as the binding records it: the scheme, the
/// lower-cased host and the port when it is not the scheme's default. The
/// same function canonicalizes at enrollment, migration and every check.
pub fn origin_of(instance: &str) -> Result<Origin, ApiError> {
    let normalized = normalize_instance(instance)?;
    let url = reqwest::Url::parse(&normalized)
        .map_err(|error| ApiError::InvalidInput(format!("invalid ServiceNow instance: {error}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| ApiError::InvalidInput("ServiceNow instance has no host".into()))?
        .to_ascii_lowercase();
    Ok(Origin {
        scheme: url.scheme().to_string(),
        host,
        port: url.port(),
    })
}

fn authority_of(origin: &Origin) -> String {
    match origin.port {
        Some(port) => format!("{}://{}:{port}", origin.scheme, origin.host),
        None => format!("{}://{}", origin.scheme, origin.host),
    }
}

/// The profile values a binding is built from.
pub struct Facts<'a> {
    pub instance: &'a str,
    pub auth_type: AuthType,
    pub username: Option<&'a str>,
    pub client_id: Option<&'a str>,
}

impl Enrollment {
    /// The enrollment a sign-in with `facts` creates on this machine. `guid`
    /// is the distro GUID from the preflight (WSL only).
    pub fn new(
        facts: &Facts<'_>,
        identity: &Identity,
        guid: Option<&DistroGuid>,
    ) -> Result<Self, ApiError> {
        let origin = origin_of(facts.instance)?;
        let basic_like = matches!(facts.auth_type, AuthType::Basic | AuthType::Browser);
        let oauth = matches!(facts.auth_type, AuthType::OAuth);
        if oauth && facts.client_id.is_none() {
            return Err(ApiError::InvalidInput(
                "an OAuth sign-in needs a client ID".into(),
            ));
        }
        Ok(Self {
            backend: identity.backend.name().into(),
            authority: oauth.then(|| authority_of(&origin)),
            scheme: origin.scheme,
            host: origin.host,
            port: origin.port,
            account: facts.username.filter(|_| basic_like).map(str::to_string),
            kind: facts.auth_type.as_str().into(),
            client_id: facts.client_id.filter(|_| oauth).map(str::to_string),
            distro: identity.distro.clone(),
            guid: guid.map(|guid| guid.as_str().to_string()),
            uid: identity.uid,
        })
    }

    /// The enrollment record of an existing binding, as migration writes it.
    pub fn from_binding(binding: &Binding) -> Self {
        let fields = binding.fields();
        let identity = binding.wsl_identity();
        Self {
            backend: binding.backend().name().into(),
            scheme: fields.origin.scheme.clone(),
            host: fields.origin.host.clone(),
            port: fields.origin.port,
            account: fields.account.clone(),
            kind: fields.kind.clone(),
            authority: fields.oauth.as_ref().map(|oauth| oauth.authority.clone()),
            client_id: fields.oauth.as_ref().map(|oauth| oauth.client_id.clone()),
            distro: identity.map(|identity| identity.distro.clone()),
            guid: identity.map(|identity| identity.guid.as_str().to_string()),
            uid: identity.map(|identity| identity.uid),
        }
    }

    pub fn binding(&self, profile: &str) -> Result<Binding, ApiError> {
        let oauth = match (&self.authority, &self.client_id) {
            (Some(authority), Some(client_id)) => Some(OAuthClient {
                authority: authority.clone(),
                client_id: client_id.clone(),
            }),
            (None, None) => None,
            _ => {
                return Err(ApiError::InvalidInput(format!(
                    "the enrollment record for '{profile}' has an incomplete OAuth client"
                )));
            }
        };
        let fields = BindingFields {
            tool: TOOL.into(),
            profile: profile.into(),
            origin: Origin {
                scheme: self.scheme.clone(),
                host: self.host.clone(),
                port: self.port,
            },
            account: self.account.clone(),
            kind: self.kind.clone(),
            resource: None,
            oauth,
        };
        let built = if self.backend == Backend::WslDpapi.name() {
            let (Some(distro), Some(guid), Some(uid)) = (&self.distro, &self.guid, self.uid) else {
                return Err(ApiError::InvalidInput(format!(
                    "the enrollment record for '{profile}' lacks its distro identity"
                )));
            };
            let guid = DistroGuid::parse(guid).map_err(|error| {
                ApiError::InvalidInput(format!(
                    "the enrollment record for '{profile}' has an invalid distro GUID: {error}"
                ))
            })?;
            Binding::wsl(
                fields,
                dpapi_store::WslIdentity {
                    distro: distro.clone(),
                    guid,
                    uid,
                },
            )
        } else if self.backend == Backend::WindowsDpapi.name() {
            Binding::windows(fields)
        } else {
            return Err(ApiError::InvalidInput(format!(
                "the enrollment record for '{profile}' names the unknown backend '{}'",
                self.backend
            )));
        };
        built.map_err(|error| {
            ApiError::InvalidInput(format!(
                "the enrollment record for '{profile}' is not valid: {error}"
            ))
        })
    }

    /// Whether the sign-in belongs to another backend, distro or user than the
    /// current process.
    pub fn is_foreign(&self, local: &Identity) -> bool {
        self.backend != local.backend.name() || self.distro != local.distro || self.uid != local.uid
    }

    /// The place the sign-in lives, for messages.
    pub fn owner(&self) -> String {
        match (&self.distro, self.uid) {
            (Some(distro), Some(uid)) => format!("{distro}/user {uid}"),
            _ => "native Windows".into(),
        }
    }

    /// "HOST/USER/KIND/CLIENT" as the effective-value error names it.
    fn describe(&self) -> String {
        let host = match self.port {
            Some(port) => format!("{}:{port}", self.host),
            None => self.host.clone(),
        };
        format!(
            "{host}/{}/{}/{}",
            self.account.as_deref().unwrap_or("-"),
            self.kind,
            self.client_id.as_deref().unwrap_or("-")
        )
    }

    /// Refuses a use whose effective values differ from the ones this sign-in
    /// was made for.
    pub fn check_effective(
        &self,
        profile: &str,
        instance: &str,
        auth_type: AuthType,
        username: Option<&str>,
        client_id: Option<&str>,
    ) -> Result<(), ApiError> {
        let origin = origin_of(instance)?;
        let mut same = origin.scheme == self.scheme
            && origin.host == self.host
            && origin.port == self.port
            && auth_type.as_str() == self.kind;
        if let Some(account) = &self.account {
            same &= username == Some(account.as_str());
        }
        if self.authority.is_some() {
            same &= self.authority.as_deref() == Some(authority_of(&origin).as_str())
                && self.client_id.as_deref() == client_id;
        }
        if same {
            Ok(())
        } else {
            Err(ApiError::InvalidInput(format!(
                "the saved sign-in for {profile} is for {}; sign in again or use the environment variables",
                self.describe()
            )))
        }
    }
}

/// The parsed `enrollment.toml`: one raw table per profile, so a table that
/// does not parse is kept as it is when another profile's table is written.
#[derive(Clone, Debug, Default)]
pub struct Records {
    tables: BTreeMap<String, toml::Value>,
}

impl Records {
    pub fn parse(content: &str) -> Result<Self, ApiError> {
        let tables: BTreeMap<String, toml::Value> = toml::from_str(content).map_err(|error| {
            ApiError::InvalidInput(format!(
                "failed to parse {}: {}; fix the file or move it aside (moving it aside exposes any plaintext still kept in config.toml)",
                records_path().display(),
                crate::config::parse_error(content, &error)
            ))
        })?;
        Ok(Self { tables })
    }

    pub fn load() -> Result<Self, ApiError> {
        let path = records_path();
        match std::fs::read_to_string(&path) {
            Ok(content) => Self::parse(&content),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(ApiError::Other(format!(
                "failed to read {}: {error}",
                path.display()
            ))),
        }
    }

    pub fn state(&self, profile: &str) -> RecordState {
        match self.tables.get(profile) {
            None => RecordState::Absent,
            Some(value) => match value.clone().try_into::<Enrollment>() {
                Ok(enrollment) => RecordState::Valid(Box::new(enrollment)),
                Err(error) => RecordState::Unreadable(error.to_string()),
            },
        }
    }

    pub fn set(&mut self, profile: &str, enrollment: &Enrollment) -> Result<(), ApiError> {
        let value = toml::Value::try_from(enrollment)
            .map_err(|error| ApiError::Other(format!("failed to encode the record: {error}")))?;
        self.tables.insert(profile.into(), value);
        Ok(())
    }

    pub fn remove(&mut self, profile: &str) -> bool {
        self.tables.remove(profile).is_some()
    }

    pub fn profiles(&self) -> impl Iterator<Item = &str> {
        self.tables.keys().map(String::as_str)
    }

    pub fn is_empty(&self) -> bool {
        self.tables.is_empty()
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, ApiError> {
        toml::to_string_pretty(&self.tables)
            .map(String::into_bytes)
            .map_err(|error| ApiError::Other(format!("failed to encode the records: {error}")))
    }

    pub fn save(&self, lock: &ConfigLock) -> Result<Commit, ApiError> {
        persist(&records_path(), &self.to_bytes()?, lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn basic(instance: &str) -> Enrollment {
        Enrollment::new(
            &Facts {
                instance,
                auth_type: AuthType::Basic,
                username: Some("admin"),
                client_id: None,
            },
            &Identity::windows(),
            None,
        )
        .unwrap()
    }

    #[test]
    fn shorthand_and_url_instances_give_one_origin() {
        let short = origin_of("dev1").unwrap();
        let url = origin_of("https://Dev1.service-now.com/").unwrap();
        let explicit_port = origin_of("https://dev1.service-now.com:443").unwrap();
        assert_eq!(short, url);
        assert_eq!(short, explicit_port);
        assert_eq!(short.port, None);
        let custom = origin_of("http://127.0.0.1:8080").unwrap();
        assert_eq!(custom.port, Some(8080));
    }

    #[test]
    fn oauth_authority_is_rendered_from_the_canonical_origin() {
        let enrollment = Enrollment::new(
            &Facts {
                instance: "https://Dev.Example.com",
                auth_type: AuthType::OAuth,
                username: Some("ignored"),
                client_id: Some("client"),
            },
            &Identity::windows(),
            None,
        )
        .unwrap();
        assert_eq!(
            enrollment.authority.as_deref(),
            Some("https://dev.example.com")
        );
        assert_eq!(enrollment.account, None);
        enrollment
            .check_effective(
                "p",
                "https://Dev.Example.com",
                AuthType::OAuth,
                None,
                Some("client"),
            )
            .unwrap();
        let error = enrollment
            .check_effective(
                "p",
                "https://Dev.Example.com",
                AuthType::OAuth,
                None,
                Some("other"),
            )
            .unwrap_err();
        assert!(error.to_string().contains("sign in again"), "{error}");
    }

    #[test]
    fn a_bearer_or_oauth_profile_with_a_saved_username_passes_the_effective_check() {
        for (auth, client) in [(AuthType::Bearer, None), (AuthType::OAuth, Some("client"))] {
            let enrollment = Enrollment::new(
                &Facts {
                    instance: "dev1",
                    auth_type: auth,
                    username: Some("saved-at-sign-in"),
                    client_id: client,
                },
                &Identity::windows(),
                None,
            )
            .unwrap();
            assert_eq!(enrollment.account, None);
            for username in [None, Some("saved-at-sign-in"), Some("another")] {
                enrollment
                    .check_effective("p", "dev1", auth, username, client)
                    .unwrap();
            }
        }
    }

    #[test]
    fn effective_values_must_match_the_binding() {
        let enrollment = basic("dev1");
        let check =
            |instance, auth, user| enrollment.check_effective("p", instance, auth, user, None);
        check("dev1", AuthType::Basic, Some("admin")).unwrap();
        assert!(check("dev2", AuthType::Basic, Some("admin")).is_err());
        assert!(check("dev1", AuthType::Bearer, Some("admin")).is_err());
        assert!(check("dev1", AuthType::Basic, Some("other")).is_err());
        assert!(check("dev1", AuthType::Basic, None).is_err());
    }

    #[test]
    fn a_record_for_another_user_is_foreign() {
        let mut enrollment = basic("dev1");
        assert!(!enrollment.is_foreign(&Identity::windows()));
        enrollment.uid = Some(1000);
        assert!(enrollment.is_foreign(&Identity::windows()));
    }

    #[test]
    fn an_unreadable_table_is_kept_when_another_is_written() {
        let mut records =
            Records::parse("[broken]\nbackend = 3\n[fine]\nbackend = \"windows-dpapi\"\nscheme = \"https\"\nhost = \"h\"\nkind = \"basic\"\n")
                .unwrap();
        assert!(matches!(
            records.state("broken"),
            RecordState::Unreadable(_)
        ));
        assert!(matches!(records.state("fine"), RecordState::Valid(_)));
        records.set("new", &basic("dev1")).unwrap();
        let again =
            Records::parse(std::str::from_utf8(&records.to_bytes().unwrap()).unwrap()).unwrap();
        assert!(matches!(again.state("broken"), RecordState::Unreadable(_)));
        assert!(matches!(again.state("new"), RecordState::Valid(_)));
        assert_eq!(again.state("missing"), RecordState::Absent);
    }
}
