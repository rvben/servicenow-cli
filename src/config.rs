use std::collections::BTreeMap;
use std::path::PathBuf;
use std::str::FromStr;

use dpapi_store::{Binding, Commit, Version};
use serde::{Deserialize, Serialize};

use crate::api::ApiError;
use crate::credentials::{self, StoredCredential};
use crate::enrollment::{RecordState, Records, origin_of, records_path};
use crate::files::{ConfigLock, SharedLock, persist, shared_lock};
use crate::profile::AutoMigrated;

/// An environment variable users can set, as `servicenow schema` lists it.
pub struct EnvVar {
    pub name: &'static str,
    pub description: &'static str,
}

/// Every environment variable meant for users, in the order of the README's
/// configuration table.
pub const ENVIRONMENT: &[EnvVar] = &[
    EnvVar {
        name: "SERVICENOW_INSTANCE",
        description: "Instance name, hostname, or full base URL.",
    },
    EnvVar {
        name: "SERVICENOW_USERNAME",
        description: "Basic-auth username.",
    },
    EnvVar {
        name: "SERVICENOW_PASSWORD",
        description: "Basic-auth password.",
    },
    EnvVar {
        name: "SERVICENOW_COOKIE",
        description: "Ephemeral ServiceNow browser-session cookie.",
    },
    EnvVar {
        name: "SERVICENOW_USER_TOKEN",
        description: "Matching browser anti-CSRF token for write requests.",
    },
    EnvVar {
        name: "SERVICENOW_TOKEN",
        description: "Bearer/OAuth access token.",
    },
    EnvVar {
        name: "SERVICENOW_AUTH_TYPE",
        description: "browser, basic, bearer, or oauth.",
    },
    EnvVar {
        name: "SERVICENOW_BROWSER",
        description: "chrome, edge, chromium, firefox, a platform executable path, or a windows-* WSL override.",
    },
    EnvVar {
        name: crate::browser::BROWSER_PROFILE_ENV,
        description: "Browser profile directory kept between browser sign-ins, so single sign-on carries over.",
    },
    EnvVar {
        name: "SERVICENOW_PROFILE",
        description: "Named profile.",
    },
    EnvVar {
        name: "SERVICENOW_READ_ONLY",
        description: "Block all actual mutations when true.",
    },
    EnvVar {
        name: "SERVICENOW_VERBOSE",
        description: "Report secret-free browser sign-in milestones on stderr when true, like --verbose.",
    },
    EnvVar {
        name: "SERVICENOW_CONFIG_DIR",
        description: "Directory that holds config.toml, overriding the platform default.",
    },
    EnvVar {
        name: "SERVICENOW_CACHE_DIR",
        description: "Override the metadata cache root.",
    },
    EnvVar {
        name: crate::dpapi::POWERSHELL_ENV,
        description: "Absolute path of the Windows PowerShell the WSL bridge runs, overriding the default.",
    },
];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum AuthType {
    #[default]
    Basic,
    #[value(alias = "session", alias = "sso")]
    Browser,
    Bearer,
    #[value(name = "oauth", alias = "o-auth")]
    OAuth,
}

impl AuthType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Browser => "browser",
            Self::Bearer => "bearer",
            Self::OAuth => "oauth",
        }
    }
}

impl FromStr for AuthType {
    type Err = ApiError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "basic" => Ok(Self::Basic),
            "browser" | "session" | "sso" => Ok(Self::Browser),
            "bearer" | "token" => Ok(Self::Bearer),
            "oauth" => Ok(Self::OAuth),
            _ => Err(ApiError::InvalidInput(format!(
                "invalid auth type '{value}'; expected browser, basic, bearer, or oauth"
            ))),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct ProfileConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_store: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential: Option<StoredCredential>,

    // Legacy 0.1 fields. They are read, and written back unchanged so that
    // rewriting the file never deletes a credential the user has not migrated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) token: Option<String>,
}

impl ProfileConfig {
    /// The section with its identity fields (instance, auth type, username,
    /// client id) and OAuth redirect URI read as `Config::load` reads them:
    /// trimmed, and blank as absent. Records and checks built from a section
    /// use this, so they match what every command later compares them with.
    /// The OAuth scope is trimmed but a blank one is kept: `auth login
    /// --scope=''` saves it to request no scope, which differs from the
    /// default scope an absent one means.
    pub(crate) fn trimmed(&self) -> ProfileConfig {
        let mut section = self.clone();
        section.instance = normalize(section.instance);
        section.auth_type = normalize(section.auth_type);
        section.username = normalize(section.username);
        section.client_id = normalize(section.client_id);
        section.oauth_scope = section.oauth_scope.map(|scope| scope.trim().to_owned());
        section.redirect_uri = normalize(section.redirect_uri);
        section
    }

    /// Whether no field is set. The top-level `[default]` section always
    /// parses, so this is what tells an absent default profile from one that
    /// holds settings or a secret without an instance (which
    /// `SERVICENOW_INSTANCE` or `--instance` then supplies).
    pub(crate) fn is_blank(&self) -> bool {
        let ProfileConfig {
            instance,
            username,
            auth_type,
            read_only,
            credential_store,
            client_id,
            oauth_scope,
            redirect_uri,
            credential,
            password,
            token,
        } = self;
        instance.is_none()
            && username.is_none()
            && auth_type.is_none()
            && read_only.is_none()
            && credential_store.is_none()
            && client_id.is_none()
            && oauth_scope.is_none()
            && redirect_uri.is_none()
            && credential.is_none()
            && password.is_none()
            && token.is_none()
    }

    /// Whether the section keeps a credential in plaintext. A blank legacy
    /// field holds none: the sign-in reads it as unset.
    pub(crate) fn holds_plaintext(&self) -> bool {
        self.credential.is_some() || holds_secret(&self.password) || holds_secret(&self.token)
    }

    /// Drops the inline credential and the legacy fields.
    pub(crate) fn clear_plaintext(&mut self) {
        self.credential = None;
        self.password = None;
        self.token = None;
    }

    /// Drops the inline credential and the legacy field `auth_type` reads:
    /// the plaintext a check against the stored credential covers. Returns
    /// whether that removed a secret, and the names of the legacy fields
    /// another sign-in method reads that hold one, which stay. A blank
    /// legacy field holds none.
    pub(crate) fn clear_superseded(&mut self, auth_type: AuthType) -> (bool, Vec<&'static str>) {
        let legacy = match auth_type {
            AuthType::Basic => self.password.take(),
            AuthType::Bearer | AuthType::OAuth => self.token.take(),
            AuthType::Browser => None,
        };
        let removed = self.credential.take().is_some() || holds_secret(&legacy);
        let kept = [("password", &self.password), ("token", &self.token)]
            .into_iter()
            .filter(|(_, value)| holds_secret(value))
            .map(|(name, _)| name)
            .collect();
        (removed, kept)
    }

    /// The legacy inline secret for `auth_type`, if any.
    pub(crate) fn legacy_secret(&self, auth_type: AuthType) -> Option<String> {
        match auth_type {
            AuthType::Basic => normalize(self.password.clone()),
            AuthType::Browser => None,
            AuthType::Bearer | AuthType::OAuth => normalize(self.token.clone()),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct RawConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) active_profile: Option<String>,
    #[serde(default)]
    pub(crate) default: ProfileConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) profiles: BTreeMap<String, ProfileConfig>,
}

impl RawConfig {
    /// The section of `name`, if the file has one. `[default]` counts when
    /// any field is set, with or without an instance: it can hold a secret
    /// either way.
    pub(crate) fn section(&self, name: &str) -> Option<&ProfileConfig> {
        if name == "default" {
            (!self.default.is_blank()).then_some(&self.default)
        } else {
            self.profiles.get(name)
        }
    }

    pub(crate) fn set_section(&mut self, name: &str, profile: ProfileConfig) {
        if name == "default" {
            self.default = profile;
        } else {
            self.profiles.insert(name.into(), profile);
        }
    }

    /// Removes the section of `name`; true if there was one.
    pub(crate) fn remove_section(&mut self, name: &str) -> bool {
        let removed = if name == "default" {
            let existed = !self.default.is_blank();
            self.default = ProfileConfig::default();
            existed
        } else {
            self.profiles.remove(name).is_some()
        };
        if removed && self.active_profile.as_deref() == Some(name) {
            self.active_profile = None;
        }
        removed
    }
}

/// Both files a profile's credential source is decided from, read together.
#[derive(Clone, Debug, Default)]
pub(crate) struct Pair {
    pub(crate) file: RawConfig,
    pub(crate) records: Records,
}

fn read_pair() -> Result<Pair, ApiError> {
    let file = load_file()?;
    crate::hooks::pause("between-reads")?;
    let records = Records::load()?;
    Ok(Pair { file, records })
}

/// Reads `config.toml` and `enrollment.toml` under the shared config lock, so
/// a concurrent change is seen entirely or not at all.
pub(crate) fn load_pair() -> Result<Pair, ApiError> {
    let _lock: SharedLock = shared_lock()?;
    read_pair()
}

/// The same read for a caller that already holds the exclusive lock.
pub(crate) fn load_pair_locked(_lock: &ConfigLock) -> Result<Pair, ApiError> {
    read_pair()
}

/// A credential as written, compared to decide whether a write-back is stale.
/// It prints no content.
#[derive(Clone, PartialEq, Eq)]
pub struct Fingerprint(String);

impl Fingerprint {
    pub(crate) fn of(credential: &StoredCredential) -> Self {
        Self(serde_json::to_string(credential).unwrap_or_default())
    }
}

impl std::fmt::Debug for Fingerprint {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Fingerprint(..)")
    }
}

/// What a command loaded, so a write-back can tell the profile changed.
#[derive(Clone, Debug, Default)]
struct Loaded {
    marker: Option<String>,
    origin: Option<dpapi_store::Origin>,
    username: Option<String>,
    auth_type: Option<String>,
    client_id: Option<String>,
    credential: Option<Fingerprint>,
}

impl Loaded {
    fn of(section: &ProfileConfig, credential: Option<&StoredCredential>) -> Self {
        Self {
            marker: section.credential_store.clone(),
            origin: section
                .instance
                .as_deref()
                .and_then(|instance| origin_of(instance).ok()),
            username: section.username.clone(),
            auth_type: section.auth_type.clone(),
            client_id: section.client_id.clone(),
            credential: credential.map(Fingerprint::of),
        }
    }

    fn matches(&self, section: &ProfileConfig, credential: Option<&StoredCredential>) -> bool {
        let now = Self::of(section, credential);
        self.marker == now.marker
            && self.origin == now.origin
            && self.username == now.username
            && self.auth_type == now.auth_type
            && self.client_id == now.client_id
            && self.credential == now.credential
    }
}

/// Where the credential a command authenticates with came from.
#[derive(Clone, Debug)]
enum Source {
    None,
    Environment,
    Legacy,
    Keyring,
    Plaintext,
    Dpapi {
        binding: Box<Binding>,
        version: Version,
    },
}

/// Whether a load reads the credential, and whether it may migrate one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadMode {
    /// Reads the credential and migrates legacy plaintext where a DPAPI store applies.
    Credentials,
    /// Reads the credential without migrating.
    CredentialsOnly,
    /// Reads no credential from any store.
    Metadata,
    /// Reads the credential from the environment, the config file and the
    /// OS keychain, never from the DPAPI store: for an enrolled profile the
    /// enrollment record, checked against this distro and user and the
    /// effective values, stands for the entry. A profile with no credential
    /// fails as it does in the credential modes.
    Offline,
}

#[derive(Clone, Debug)]
pub struct OAuthSession {
    pub refresh_token: Option<String>,
    pub expires_at: Option<u64>,
    pub client_secret: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub instance: String,
    pub username: Option<String>,
    pub secret: String,
    pub auth_type: AuthType,
    pub read_only: bool,
    pub profile: String,
    pub client_id: Option<String>,
    pub oauth_scope: Option<String>,
    pub redirect_uri: Option<String>,
    pub oauth: Option<OAuthSession>,
    pub browser_user_token: Option<String>,
    credential_store: String,
    source: Source,
    loaded: Loaded,
    plaintext_notice: Option<String>,
    migration_advised: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProfileSummary {
    pub name: String,
    pub active: bool,
    pub instance: Option<String>,
    pub username: Option<String>,
    pub auth_type: String,
    pub read_only: bool,
    pub credential_store: String,
}

#[derive(Clone, Debug)]
pub struct ProfileDefaults {
    pub instance: String,
    pub username: Option<String>,
    pub auth_type: Option<String>,
    pub read_only: Option<bool>,
    pub client_id: Option<String>,
    pub oauth_scope: Option<String>,
    pub redirect_uri: Option<String>,
    pub credential_store: Option<String>,
}

impl Config {
    pub fn load(
        instance_arg: Option<String>,
        username_arg: Option<String>,
        profile_arg: Option<String>,
    ) -> Result<Self, ApiError> {
        Self::load_with(
            LoadMode::Credentials,
            instance_arg,
            username_arg,
            profile_arg,
        )
    }

    pub fn load_with(
        mode: LoadMode,
        instance_arg: Option<String>,
        username_arg: Option<String>,
        profile_arg: Option<String>,
    ) -> Result<Self, ApiError> {
        let mut pair = load_pair()?;
        let requested_profile = normalize(profile_arg)
            .or_else(|| env("SERVICENOW_PROFILE"))
            .or_else(|| normalize(pair.file.active_profile.clone()));
        let profile_name = requested_profile.unwrap_or_else(|| "default".into());
        validate_profile_name(&profile_name)?;
        let mut file_profile = profile_from(&pair.file, &profile_name)?.clone();

        let instance = normalize(instance_arg)
            .or_else(|| env("SERVICENOW_INSTANCE"))
            .or_else(|| normalize(file_profile.instance.clone()))
            .ok_or_else(|| ApiError::InvalidInput("No ServiceNow instance configured.".into()))?;
        let auth_type = effective_auth_type(&file_profile)?;
        let username = normalize(username_arg)
            .or_else(|| env("SERVICENOW_USERNAME"))
            .or_else(|| normalize(file_profile.username.clone()));

        let env_secret = match auth_type {
            AuthType::Basic => env("SERVICENOW_PASSWORD"),
            AuthType::Browser => env("SERVICENOW_COOKIE"),
            AuthType::Bearer | AuthType::OAuth => env("SERVICENOW_TOKEN"),
        };
        let uses_env_secret = env_secret.is_some();

        let dpapi_platform = crate::dpapi::is_dpapi_platform();
        let migration = if mode == LoadMode::Credentials
            && env_secret.is_none()
            && matches!(pair.records.state(&profile_name), RecordState::Absent)
            && dpapi_platform
            && crate::profile::has_legacy_credential(&file_profile, auth_type)
        {
            crate::profile::migrate_automatically(&profile_name)?
        } else {
            AutoMigrated::Unchanged
        };
        if migration != AutoMigrated::Unchanged {
            pair = load_pair()?;
            file_profile = profile_from(&pair.file, &profile_name)?.clone();
        }

        let client_id = normalize(file_profile.client_id.clone());
        let record = pair.records.state(&profile_name);
        let reading = mode != LoadMode::Metadata && env_secret.is_none();
        let enrolled_unread = matches!(record, RecordState::Valid(_))
            && env_secret.is_none()
            && mode == LoadMode::Offline;
        let mut stored_credential = None;
        let (source, credential_store) = if env_secret.is_some() {
            (Source::Environment, "environment".to_string())
        } else if let RecordState::Valid(record) = &record {
            if reading && !enrolled_unread {
                let (credential, binding, version) = crate::profile::read_enrolled(
                    &profile_name,
                    record,
                    &instance,
                    auth_type,
                    username.as_deref(),
                    client_id.as_deref(),
                )?;
                stored_credential = Some(credential);
                (
                    Source::Dpapi {
                        binding: Box::new(binding),
                        version,
                    },
                    record.backend.clone(),
                )
            } else {
                if enrolled_unread {
                    crate::profile::check_enrolled(
                        &profile_name,
                        record,
                        &instance,
                        auth_type,
                        username.as_deref(),
                        client_id.as_deref(),
                    )?;
                }
                (Source::None, record.backend.clone())
            }
        } else if let RecordState::Unreadable(reason) = &record {
            return Err(ApiError::InvalidInput(format!(
                "the enrollment record for {profile_name} in {} is unreadable ({reason}); run `{}` to replace it",
                records_path().display(),
                crate::profile::login_command(&profile_name)
            )));
        } else if file_profile.legacy_secret(auth_type).is_some() {
            if reading {
                check_local(
                    &profile_name,
                    &file_profile,
                    &instance,
                    auth_type,
                    username.as_deref(),
                    client_id.as_deref(),
                )?;
            }
            (Source::Legacy, "legacy-config".to_string())
        } else {
            match file_profile.credential_store.as_deref() {
                Some("keyring") => {
                    if reading {
                        check_local(
                            &profile_name,
                            &file_profile,
                            &instance,
                            auth_type,
                            username.as_deref(),
                            client_id.as_deref(),
                        )?;
                        stored_credential = Some(credentials::load(&profile_name)?);
                    }
                    (Source::Keyring, "os-keychain".to_string())
                }
                Some("file" | "plaintext") => {
                    if reading {
                        check_local(
                            &profile_name,
                            &file_profile,
                            &instance,
                            auth_type,
                            username.as_deref(),
                            client_id.as_deref(),
                        )?;
                        stored_credential = file_profile.credential.clone();
                    }
                    (Source::Plaintext, "config-file".to_string())
                }
                Some("dpapi") => {
                    if reading {
                        return Err(crate::dpapi::not_signed_in(&profile_name));
                    }
                    (Source::None, crate::dpapi::platform_backend().name().into())
                }
                None => (Source::None, "none".to_string()),
                Some(other) => return Err(unknown_marker(&profile_name, other)),
            }
        };
        let plaintext_notice =
            if mode == LoadMode::Credentials && migration != AutoMigrated::Advised {
                match &source {
                    // The `plaintext` marker is a choice only while the profile
                    // reads from it: an enrolled one reads the DPAPI store.
                    Source::Legacy | Source::Plaintext
                        if file_profile.credential_store.as_deref() == Some("plaintext") =>
                    {
                        None
                    }
                    Source::Legacy | Source::Plaintext => {
                        let used = ProfileConfig {
                            instance: Some(instance.clone()),
                            username: username.clone(),
                            ..file_profile.clone()
                        };
                        Some(crate::profile::legacy_plaintext_notice(
                            &profile_name,
                            &file_profile,
                            &used,
                            auth_type,
                            &config_path(),
                            dpapi_platform,
                        ))
                    }
                    Source::Dpapi { .. } => {
                        let RecordState::Valid(enrolled) = &record else {
                            unreachable!("a DPAPI source is read through a valid record")
                        };
                        crate::profile::dpapi_plaintext_notice(
                            &profile_name,
                            &file_profile,
                            &pair.file,
                            enrolled,
                            auth_type,
                            stored_credential
                                .as_ref()
                                .expect("a DPAPI source carries the credential it read"),
                        )
                    }
                    Source::None | Source::Environment | Source::Keyring => None,
                }
            } else {
                None
            };
        let legacy_secret = matches!(source, Source::Legacy)
            .then(|| file_profile.legacy_secret(auth_type))
            .flatten();
        let loaded = Loaded::of(&file_profile, stored_credential.as_ref());
        let secret = if mode == LoadMode::Metadata || enrolled_unread {
            String::new()
        } else {
            env_secret
                .or(legacy_secret)
                .or_else(|| {
                    stored_credential
                        .as_ref()
                        .map(|value| value.secret().into())
                })
                .ok_or_else(|| {
                    ApiError::InvalidInput(match auth_type {
                        AuthType::Basic => "No password configured.".into(),
                        AuthType::Browser => "No browser session configured.".into(),
                        AuthType::Bearer | AuthType::OAuth => "No access token configured.".into(),
                    })
                })?
        };
        if mode != LoadMode::Metadata && matches!(auth_type, AuthType::Basic) && username.is_none()
        {
            return Err(ApiError::InvalidInput("No username configured.".into()));
        }
        let read_only = env("SERVICENOW_READ_ONLY")
            .map(|value| parse_bool(&value))
            .transpose()?
            .unwrap_or(file_profile.read_only.unwrap_or(false));
        let browser_user_token = if uses_env_secret {
            env("SERVICENOW_USER_TOKEN")
        } else {
            match stored_credential.as_ref() {
                Some(StoredCredential::Browser { user_token, .. }) => Some(user_token.clone()),
                _ => None,
            }
        };
        let oauth = match stored_credential {
            Some(StoredCredential::OAuth {
                refresh_token,
                expires_at,
                client_secret,
                ..
            }) => Some(OAuthSession {
                refresh_token,
                expires_at,
                client_secret,
            }),
            _ => None,
        };

        Ok(Self {
            instance,
            username,
            secret,
            auth_type,
            read_only,
            profile: profile_name,
            client_id,
            oauth_scope: normalize(file_profile.oauth_scope),
            redirect_uri: normalize(file_profile.redirect_uri),
            oauth,
            browser_user_token,
            credential_store,
            source,
            loaded,
            plaintext_notice,
            migration_advised: migration == AutoMigrated::Advised,
        })
    }

    pub fn require_writable(&self) -> Result<(), ApiError> {
        if self.read_only {
            Err(ApiError::InvalidInput(format!(
                "write operation blocked: profile '{}' is read-only",
                self.profile
            )))
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test(instance: &str, read_only: bool) -> Self {
        Self {
            instance: instance.into(),
            username: Some("api-user".into()),
            secret: "test-secret".into(),
            auth_type: AuthType::Basic,
            read_only,
            profile: "work".into(),
            client_id: None,
            oauth_scope: None,
            redirect_uri: None,
            oauth: None,
            browser_user_token: None,
            credential_store: "environment".into(),
            source: Source::Environment,
            loaded: Loaded::default(),
            plaintext_notice: None,
            migration_advised: false,
        }
    }

    /// Whether a rotated or refreshed credential is written back.
    pub fn uses_persistent_store(&self) -> bool {
        matches!(
            self.source,
            Source::Keyring | Source::Plaintext | Source::Dpapi { .. }
        )
    }

    pub fn credential_store(&self) -> &str {
        &self.credential_store
    }

    /// The one-line notice for a credential this load read while a plaintext
    /// copy the user never chose remains: an inline legacy field, the legacy
    /// `file` marker, or a copy left after migration to the DPAPI store. Set
    /// only by a [`LoadMode::Credentials`] load; a profile saved with
    /// `--credential-store plaintext` keeps its plaintext by choice.
    pub fn plaintext_notice(&self) -> Option<&str> {
        self.plaintext_notice.as_deref()
    }

    /// Whether this load moved a legacy profile into the DPAPI store and
    /// printed the advice on the plaintext copies it left.
    pub fn migration_advised(&self) -> bool {
        self.migration_advised
    }

    /// Persist a server-rotated browser cookie without changing credentials
    /// supplied through environment variables or legacy configuration.
    pub fn persist_browser_cookie(&mut self, cookie: &str) -> Result<bool, ApiError> {
        if !matches!(self.auth_type, AuthType::Browser)
            || !self.uses_persistent_store()
            || cookie == self.secret
        {
            return Ok(false);
        }
        let user_token = self.browser_user_token.clone().ok_or_else(|| {
            ApiError::Other("stored browser credential has no matching user token".into())
        })?;
        let credential = StoredCredential::Browser {
            cookie: cookie.into(),
            user_token,
        };
        let written = match &mut self.source {
            Source::Dpapi { binding, version } => {
                match crate::profile::rotate_cookie(binding, version, &credential)? {
                    Some(next) => {
                        *version = next;
                        true
                    }
                    None => false,
                }
            }
            _ => self.write_back_local(&credential)?,
        };
        if written {
            self.secret = cookie.into();
        }
        Ok(written)
    }

    /// Writes a refreshed credential of a keyring or plaintext profile, only if
    /// the profile is exactly as this command loaded it.
    pub(crate) fn write_back_local(&self, credential: &StoredCredential) -> Result<bool, ApiError> {
        let lock = ConfigLock::acquire()?;
        let mut pair = load_pair_locked(&lock)?;
        let unchanged = matches!(pair.records.state(&self.profile), RecordState::Absent)
            && match pair.file.section(&self.profile) {
                None => false,
                Some(section) => match self.source {
                    Source::Keyring => credentials::load(&self.profile)
                        .is_ok_and(|current| self.loaded.matches(section, Some(&current))),
                    _ => self.loaded.matches(section, section.credential.as_ref()),
                },
            };
        if !unchanged {
            crate::profile::note(
                "the profile changed while the command ran; the new credential was not saved",
            );
            return Ok(false);
        }
        crate::hooks::pause("writeback-compare")?;
        match self.source {
            Source::Keyring => credentials::store(&self.profile, credential)?,
            _ => {
                let section = section_mut(&mut pair.file, &self.profile)?;
                section.credential = Some(credential.clone());
                crate::profile::warn_unconfirmed(save_file(&pair.file, &lock)?);
            }
        }
        Ok(true)
    }

    /// The enrolled entry and version the credential was read from, when it
    /// came from the DPAPI store.
    pub(crate) fn dpapi_entry(&self) -> Option<(&Binding, &Version)> {
        match &self.source {
            Source::Dpapi { binding, version } => Some((binding, version)),
            _ => None,
        }
    }
}

pub fn config_path() -> PathBuf {
    config_dir()
        .unwrap_or_else(|| PathBuf::from(".config"))
        .join("config.toml")
}

pub fn cache_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("SERVICENOW_CACHE_DIR") {
        return PathBuf::from(path);
    }
    dirs::cache_dir()
        .unwrap_or_else(|| PathBuf::from(".cache"))
        .join("servicenow")
}

pub fn init_document() -> serde_json::Value {
    let path = config_path();
    serde_json::json!({
        "configPath": path,
        "configExists": path.exists(),
        "example": {
            "active_profile": "work",
            "profiles": {
                "work": {
                    "instance": "company",
                    "username": "api-user",
                    "auth_type": "oauth",
                    "credential_store": "keyring",
                    "read_only": false
                }
            }
        },
        "initCommand": "servicenow init work",
        "secretStorage": "operating-system credential store"
    })
}

pub fn profile_defaults(name: &str) -> Result<Option<ProfileDefaults>, ApiError> {
    validate_profile_name(name)?;
    let file = load_file()?;
    let profile = if name == "default" {
        &file.default
    } else if let Some(profile) = file.profiles.get(name) {
        profile
    } else {
        return Ok(None);
    };
    Ok(defaults_of(profile))
}

/// The saved values a sign-in resumes. Blank values read as unset, as
/// `Config::load` reads them, except the instance and the OAuth scope: a
/// saved section is resumed whenever it names an instance, and the sign-in
/// asks again for a blank one, so settings such as `read_only` carry over; a
/// blank scope is resumed as blank, as [`ProfileConfig::trimmed`] says.
fn defaults_of(profile: &ProfileConfig) -> Option<ProfileDefaults> {
    let trimmed = profile.trimmed();
    profile.instance.as_ref().map(|instance| ProfileDefaults {
        instance: instance.clone(),
        username: trimmed.username,
        auth_type: trimmed.auth_type,
        read_only: trimmed.read_only,
        client_id: trimmed.client_id,
        oauth_scope: trimmed.oauth_scope,
        redirect_uri: trimmed.redirect_uri,
        credential_store: trimmed.credential_store,
    })
}

pub fn profile_summaries() -> Result<Vec<ProfileSummary>, ApiError> {
    let file = load_file()?;
    let active = file.active_profile.as_deref().unwrap_or("default");
    let mut profiles = Vec::new();
    if !file.default.is_blank() {
        profiles.push(summary("default", active, &file.default));
    }
    profiles.extend(
        file.profiles
            .iter()
            .map(|(name, profile)| summary(name, active, profile)),
    );
    Ok(profiles)
}

pub fn active_profile_name() -> Result<String, ApiError> {
    Ok(load_file()?
        .active_profile
        .unwrap_or_else(|| "default".into()))
}

pub fn use_profile(name: &str) -> Result<(), ApiError> {
    validate_profile_name(name)?;
    let lock = ConfigLock::acquire()?;
    let mut file = load_file()?;
    profile_from(&file, name)?;
    file.active_profile = Some(name.into());
    crate::profile::warn_unconfirmed(save_file(&file, &lock)?);
    Ok(())
}

pub fn validate_profile_name(name: &str) -> Result<(), ApiError> {
    if !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        Ok(())
    } else {
        Err(ApiError::InvalidInput(format!(
            "invalid profile name '{name}'; use letters, digits, '-' and '_'"
        )))
    }
}

fn profile_from<'a>(file: &'a RawConfig, name: &str) -> Result<&'a ProfileConfig, ApiError> {
    if name == "default" {
        return Ok(&file.default);
    }
    file.profiles.get(name).ok_or_else(|| {
        let available = file
            .profiles
            .keys()
            .map(String::as_str)
            .chain((!file.default.is_blank()).then_some("default"))
            .collect::<Vec<_>>()
            .join(", ");
        ApiError::NotFound(format!(
            "config profile '{name}'. Available: {}",
            if available.is_empty() {
                "none defined"
            } else {
                &available
            }
        ))
    })
}

pub(crate) fn section_mut<'a>(
    file: &'a mut RawConfig,
    name: &str,
) -> Result<&'a mut ProfileConfig, ApiError> {
    if name == "default" {
        return (!file.default.is_blank())
            .then_some(&mut file.default)
            .ok_or_else(|| {
                ApiError::NotFound("config profile 'default'. Available: none defined".into())
            });
    }
    file.profiles
        .get_mut(name)
        .ok_or_else(|| ApiError::NotFound(format!("config profile '{name}'")))
}

fn summary(name: &str, active: &str, profile: &ProfileConfig) -> ProfileSummary {
    ProfileSummary {
        name: name.into(),
        active: name == active,
        instance: profile.instance.clone(),
        username: profile.username.clone(),
        auth_type: profile.auth_type.clone().unwrap_or_else(|| "basic".into()),
        read_only: profile.read_only.unwrap_or(false),
        credential_store: profile
            .credential_store
            .clone()
            .unwrap_or_else(|| "configuration/environment".into()),
    }
}

/// Describes a TOML parse error by its message and position only. The
/// error's `Display` quotes the offending source line, and its message
/// quotes a mistyped value in backticks or double quotes; in these files
/// either can be a secret, so quoted text is replaced with `...`.
pub(crate) fn parse_error(content: &str, error: &toml::de::Error) -> String {
    let message = redact_quoted(error.message().trim_end());
    let message = message.as_str();
    match error.span() {
        Some(span) => {
            let Some(before) = content.get(..span.start) else {
                return message.to_string();
            };
            let line = before.matches('\n').count() + 1;
            let column = before
                .rsplit('\n')
                .next()
                .map_or(0, |tail| tail.chars().count())
                + 1;
            format!("{message} at line {line}, column {column}")
        }
        None => message.to_string(),
    }
}

/// Replaces every backtick- or double-quote-delimited span with `...`.
/// Inside a double-quoted span, which the deserializer writes with Debug
/// escapes, a backslash escapes the next character, so `\"` does not close
/// it. An unclosed quote redacts the rest of the text.
fn redact_quoted(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut open: Option<char> = None;
    let mut escaped = false;
    for ch in message.chars() {
        match open {
            Some('"') if escaped => escaped = false,
            Some('"') if ch == '\\' => escaped = true,
            Some(quote) if ch == quote => {
                out.push_str("...");
                out.push(quote);
                open = None;
            }
            Some(_) => {}
            None if ch == '`' || ch == '"' => {
                out.push(ch);
                open = Some(ch);
            }
            None => out.push(ch),
        }
    }
    if open.is_some() {
        out.push_str("...");
    }
    out
}

pub(crate) fn load_file() -> Result<RawConfig, ApiError> {
    let path = config_path();
    match std::fs::read_to_string(&path) {
        Ok(content) => toml::from_str(&content).map_err(|error| {
            ApiError::InvalidInput(format!(
                "failed to parse {}: {}",
                path.display(),
                parse_error(&content, &error)
            ))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(RawConfig::default()),
        Err(error) => Err(ApiError::Other(format!(
            "failed to read {}: {error}",
            path.display()
        ))),
    }
}

/// Writes `config.toml` under the configuration lock.
pub(crate) fn save_file(file: &RawConfig, lock: &ConfigLock) -> Result<Commit, ApiError> {
    let content = toml::to_string_pretty(file)
        .map_err(|error| ApiError::Other(format!("failed to encode config: {error}")))?;
    persist(&config_path(), content.as_bytes(), lock)
}

pub(crate) fn unknown_marker(profile: &str, marker: &str) -> ApiError {
    ApiError::InvalidInput(format!(
        "unknown credential_store `{marker}` in profile {profile}; this servicenow-cli is older than the one that wrote it, or the config was edited"
    ))
}

/// Refuses a locally stored credential whose profile records other values than
/// the effective ones. A value the profile does not record is not compared.
fn check_local(
    profile: &str,
    section: &ProfileConfig,
    instance: &str,
    auth_type: AuthType,
    username: Option<&str>,
    client_id: Option<&str>,
) -> Result<(), ApiError> {
    let section = &section.trimmed();
    let mut differs = false;
    if let Some(saved) = section.instance.as_deref() {
        differs |= origin_of(saved)? != origin_of(instance)?;
    }
    if let Some(saved) = section.auth_type.as_deref() {
        differs |= saved
            .parse::<AuthType>()
            .map_or(true, |saved| saved.as_str() != auth_type.as_str());
    }
    if matches!(auth_type, AuthType::Basic | AuthType::Browser)
        && let Some(saved) = section.username.as_deref()
    {
        differs |= username != Some(saved);
    }
    if matches!(auth_type, AuthType::OAuth)
        && let Some(saved) = section.client_id.as_deref()
    {
        differs |= client_id != Some(saved);
    }
    if differs {
        Err(ApiError::InvalidInput(format!(
            "the saved sign-in for {profile} is for {}/{}/{}/{}; sign in again or use the environment variables",
            section.instance.as_deref().unwrap_or("-"),
            section.username.as_deref().unwrap_or("-"),
            section.auth_type.as_deref().unwrap_or("-"),
            section.client_id.as_deref().unwrap_or("-"),
        )))
    } else {
        Ok(())
    }
}

pub(crate) fn config_dir() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SERVICENOW_CONFIG_DIR").filter(|value| !value.is_empty())
    {
        return Some(PathBuf::from(path));
    }
    #[cfg(target_os = "windows")]
    {
        dirs::config_dir().map(|path| path.join("servicenow"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .or_else(|| dirs::home_dir().map(|home| home.join(".config")))
            .map(|path| path.join("servicenow"))
    }
}

/// The method the commands sign in with for a profile whose config section
/// is `section`: the one `SERVICENOW_AUTH_TYPE` names, or else the saved one,
/// or basic, which earlier versions read when they saved none.
pub(crate) fn effective_auth_type(section: &ProfileConfig) -> Result<AuthType, ApiError> {
    env("SERVICENOW_AUTH_TYPE")
        .or_else(|| normalize(section.auth_type.clone()))
        .map(|value| value.parse())
        .transpose()
        .map(Option::unwrap_or_default)
}

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .and_then(|value| normalize(Some(value)))
}

/// Whether a legacy secret field holds a secret, as the sign-in reads it:
/// set and not blank.
fn holds_secret(value: &Option<String>) -> bool {
    value
        .as_deref()
        .is_some_and(|value| !value.trim().is_empty())
}

fn normalize(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let trimmed = value.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    })
}

fn parse_bool(value: &str) -> Result<bool, ApiError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ApiError::InvalidInput(format!(
            "invalid boolean '{value}'; expected true/false, yes/no, on/off, or 1/0"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sign_in_resumes_a_section_with_a_blank_instance_and_keeps_its_settings() {
        let section = ProfileConfig {
            instance: Some("  ".into()),
            auth_type: Some("  ".into()),
            username: Some(" alice ".into()),
            read_only: Some(true),
            ..ProfileConfig::default()
        };
        let defaults = defaults_of(&section).expect("a section naming an instance resumes");
        assert_eq!(defaults.read_only, Some(true));
        assert_eq!(defaults.auth_type, None);
        assert_eq!(defaults.username.as_deref(), Some("alice"));
        assert!(defaults_of(&ProfileConfig::default()).is_none());
    }

    /// The README's configuration table names the same variables as
    /// `ENVIRONMENT`, in the same order.
    #[test]
    fn environment_matches_readme_table() {
        let from_readme: Vec<&str> = include_str!("../README.md")
            .lines()
            .filter_map(|line| line.strip_prefix("| `SERVICENOW_"))
            .map(|rest| rest.split('`').next().unwrap())
            .collect();
        let listed: Vec<&str> = ENVIRONMENT
            .iter()
            .map(|var| var.name.strip_prefix("SERVICENOW_").unwrap())
            .collect();
        assert!(listed.contains(&"BROWSER_PROFILE"));
        assert_eq!(listed, from_readme);
    }

    /// Every SERVICENOW_* variable the source reads is in `ENVIRONMENT`, apart
    /// from the test hook that freezes the TUI clock, and every listed one is read.
    #[test]
    fn environment_lists_every_variable_read() {
        use std::path::Path;
        fn collect(dir: &Path, read: &mut std::collections::BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    collect(&path, read);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let source = std::fs::read_to_string(&path).unwrap();
                    for opener in [
                        "env(\"",
                        "var(\"",
                        "var_os(\"",
                        "env = \"",
                        "_ENV: &str = \"",
                    ] {
                        for (at, _) in source.match_indices(opener) {
                            let rest = &source[at + opener.len()..];
                            let name = rest.split('"').next().unwrap();
                            if name.starts_with("SERVICENOW_") {
                                read.insert(name.to_string());
                            }
                        }
                    }
                }
            }
        }
        let mut read = std::collections::BTreeSet::new();
        collect(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut read,
        );
        assert!(read.remove("SERVICENOW_TUI_SNAPSHOT"), "test hook found");
        for hook in [
            "SERVICENOW_TEST_KEYRING_DIR",
            "SERVICENOW_TEST_WRITE_FAULT",
            "SERVICENOW_TEST_PAUSE",
        ] {
            assert!(read.remove(hook), "test hook {hook} found");
        }
        let listed: std::collections::BTreeSet<String> =
            ENVIRONMENT.iter().map(|var| var.name.to_string()).collect();
        assert_eq!(listed, read);
    }

    #[test]
    fn validates_profile_names() {
        assert!(validate_profile_name("production-eu").is_ok());
        assert!(validate_profile_name("team_alpha").is_ok());
        assert!(validate_profile_name("bad/profile").is_err());
    }

    #[test]
    fn browser_auth_has_friendly_explicit_aliases() {
        assert!(matches!("browser".parse(), Ok(AuthType::Browser)));
        assert!(matches!("session".parse(), Ok(AuthType::Browser)));
        assert!(matches!("sso".parse(), Ok(AuthType::Browser)));
        assert_eq!(AuthType::Browser.as_str(), "browser");
    }

    #[test]
    fn new_profile_serialization_contains_no_secret_fields() {
        let profile = ProfileConfig {
            instance: Some("dev12345".into()),
            username: Some("admin".into()),
            auth_type: Some("basic".into()),
            credential_store: Some("keyring".into()),
            ..ProfileConfig::default()
        };
        let encoded = toml::to_string(&profile).unwrap();
        assert!(!encoded.contains("password"));
        assert!(!encoded.contains("token"));
        assert!(encoded.contains("credential_store"));
    }

    /// A blank redirect URI reads as unset, as `Config::load` reads it, so a
    /// sign-in resuming the profile uses the default rather than a blank one
    /// it rejects. A blank scope, which `auth login --scope=''` saves to
    /// request no scope, is resumed as blank rather than as the default.
    #[test]
    fn a_resumed_sign_in_keeps_a_blank_scope_and_reads_a_blank_redirect_uri_as_unset() {
        let profile = ProfileConfig {
            instance: Some("https://x.example.com".into()),
            auth_type: Some("oauth".into()),
            client_id: Some("c".into()),
            oauth_scope: Some(" ".into()),
            redirect_uri: Some("  ".into()),
            ..ProfileConfig::default()
        };
        let defaults = defaults_of(&profile).unwrap();
        assert_eq!(defaults.oauth_scope.as_deref(), Some(""));
        assert_eq!(defaults.redirect_uri, None);
        let spaced = ProfileConfig {
            oauth_scope: Some(" useraccount ".into()),
            redirect_uri: Some(" http://127.0.0.1:9000/cb ".into()),
            ..profile
        };
        let defaults = defaults_of(&spaced).unwrap();
        assert_eq!(defaults.oauth_scope.as_deref(), Some("useraccount"));
        assert_eq!(
            defaults.redirect_uri.as_deref(),
            Some("http://127.0.0.1:9000/cb")
        );
    }

    #[test]
    fn oauth_drafts_contain_no_credential() {
        let profile = ProfileConfig {
            instance: Some("company".into()),
            auth_type: Some("oauth".into()),
            oauth_scope: Some("useraccount".into()),
            redirect_uri: Some("http://127.0.0.1:8484/callback".into()),
            ..ProfileConfig::default()
        };
        let encoded = toml::to_string(&profile).unwrap();
        assert!(!encoded.contains("credential"));
        assert!(!encoded.contains("password"));
        assert!(!encoded.contains("token"));
    }

    #[test]
    fn environment_browser_credentials_are_never_persisted() {
        let mut config = Config {
            instance: "https://company.service-now.com".into(),
            username: None,
            secret: "JSESSIONID=environment-session".into(),
            auth_type: AuthType::Browser,
            read_only: true,
            profile: "work".into(),
            client_id: None,
            oauth_scope: None,
            redirect_uri: None,
            oauth: None,
            browser_user_token: Some("environment-user-token".into()),
            credential_store: "environment".into(),
            source: Source::Environment,
            loaded: Loaded::default(),
            plaintext_notice: None,
            migration_advised: false,
        };

        assert!(
            !config
                .persist_browser_cookie("JSESSIONID=rotated-session")
                .unwrap()
        );
        assert_eq!(config.secret, "JSESSIONID=environment-session");
    }
}
