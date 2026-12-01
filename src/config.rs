use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::api::ApiError;
use crate::credentials::{self, StoredCredential};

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
];

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, clap::ValueEnum)]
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

    // Read legacy 0.1 files, but never write secrets back to disk.
    #[serde(default, skip_serializing)]
    password: Option<String>,
    #[serde(default, skip_serializing)]
    token: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct RawConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    active_profile: Option<String>,
    #[serde(default)]
    default: ProfileConfig,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    profiles: BTreeMap<String, ProfileConfig>,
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
}

impl Config {
    pub fn load(
        instance_arg: Option<String>,
        username_arg: Option<String>,
        profile_arg: Option<String>,
    ) -> Result<Self, ApiError> {
        let file = load_file()?;
        let requested_profile = normalize(profile_arg)
            .or_else(|| env("SERVICENOW_PROFILE"))
            .or_else(|| normalize(file.active_profile.clone()));
        let profile_name = requested_profile.unwrap_or_else(|| "default".into());
        validate_profile_name(&profile_name)?;
        let file_profile = profile_from(&file, &profile_name)?.clone();

        let instance = normalize(instance_arg)
            .or_else(|| env("SERVICENOW_INSTANCE"))
            .or_else(|| normalize(file_profile.instance.clone()))
            .ok_or_else(|| {
                ApiError::InvalidInput(
                    "No ServiceNow instance configured. Run `servicenow init`.".into(),
                )
            })?;
        let auth_type = env("SERVICENOW_AUTH_TYPE")
            .or_else(|| normalize(file_profile.auth_type.clone()))
            .map(|value| value.parse())
            .transpose()?
            .unwrap_or_default();
        let username = normalize(username_arg)
            .or_else(|| env("SERVICENOW_USERNAME"))
            .or_else(|| normalize(file_profile.username.clone()));

        let env_secret = match auth_type {
            AuthType::Basic => env("SERVICENOW_PASSWORD"),
            AuthType::Browser => env("SERVICENOW_COOKIE"),
            AuthType::Bearer | AuthType::OAuth => env("SERVICENOW_TOKEN"),
        };
        let uses_env_secret = env_secret.is_some();
        let legacy_secret = match auth_type {
            AuthType::Basic => normalize(file_profile.password.clone()),
            AuthType::Browser => None,
            AuthType::Bearer | AuthType::OAuth => normalize(file_profile.token.clone()),
        };
        let credential_store = if env_secret.is_some() {
            "environment"
        } else if legacy_secret.is_some() {
            "legacy-config"
        } else {
            match file_profile.credential_store.as_deref() {
                Some("keyring") => "os-keychain",
                Some("file") => "config-file",
                _ => "none",
            }
        };
        let stored_credential = if env_secret.is_none() && legacy_secret.is_none() {
            match file_profile.credential_store.as_deref() {
                Some("keyring") => Some(credentials::load(&profile_name)?),
                Some("file") => file_profile.credential.clone(),
                _ => None,
            }
        } else {
            None
        };
        let secret = env_secret
            .or(legacy_secret)
            .or_else(|| {
                stored_credential
                    .as_ref()
                    .map(|value| value.secret().into())
            })
            .ok_or_else(|| {
                ApiError::InvalidInput(match auth_type {
                    AuthType::Basic => "No password configured. Run `servicenow init`.".into(),
                    AuthType::Browser => {
                        "No browser session configured. Run `servicenow auth login`.".into()
                    }
                    AuthType::Bearer | AuthType::OAuth => {
                        "No access token configured. Run `servicenow init`.".into()
                    }
                })
            })?;
        if matches!(auth_type, AuthType::Basic) && username.is_none() {
            return Err(ApiError::InvalidInput(
                "No username configured. Run `servicenow init`.".into(),
            ));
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
            client_id: normalize(file_profile.client_id),
            oauth_scope: normalize(file_profile.oauth_scope),
            redirect_uri: normalize(file_profile.redirect_uri),
            oauth,
            browser_user_token,
            credential_store: credential_store.into(),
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
        }
    }

    pub fn uses_persistent_store(&self) -> bool {
        matches!(
            self.credential_store.as_str(),
            "os-keychain" | "config-file"
        )
    }

    pub fn credential_store(&self) -> &str {
        &self.credential_store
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
        update_stored_credential(
            &self.profile,
            StoredCredential::Browser {
                cookie: cookie.into(),
                user_token,
            },
        )?;
        self.secret = cookie.into();
        Ok(true)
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

pub fn save_profile(name: &str, profile: ProfileConfig, make_active: bool) -> Result<(), ApiError> {
    validate_profile_name(name)?;
    let mut file = load_file()?;
    if name == "default" {
        file.default = profile;
    } else {
        file.profiles.insert(name.into(), profile);
    }
    if make_active {
        file.active_profile = Some(name.into());
    }
    save_file(&file)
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
    Ok(profile.instance.as_ref().map(|instance| ProfileDefaults {
        instance: instance.clone(),
        username: profile.username.clone(),
        auth_type: profile.auth_type.clone(),
        read_only: profile.read_only,
        client_id: profile.client_id.clone(),
        oauth_scope: profile.oauth_scope.clone(),
        redirect_uri: profile.redirect_uri.clone(),
    }))
}

pub fn update_stored_credential(name: &str, credential: StoredCredential) -> Result<(), ApiError> {
    let mut file = load_file()?;
    let profile = profile_from_mut(&mut file, name)?;
    match profile.credential_store.as_deref() {
        Some("keyring") => credentials::store(name, &credential),
        Some("file") => {
            profile.credential = Some(credential);
            save_file(&file)
        }
        _ => Err(ApiError::InvalidInput(format!(
            "profile '{name}' has no persistent credential store"
        ))),
    }
}

pub fn delete_stored_credential(name: &str) -> Result<bool, ApiError> {
    let mut file = load_file()?;
    let profile = profile_from_mut(&mut file, name)?;
    match profile.credential_store.as_deref() {
        Some("keyring") => credentials::delete(name),
        Some("file") => {
            let removed = profile.credential.take().is_some();
            if removed {
                profile.credential_store = None;
                save_file(&file)?;
            }
            Ok(removed)
        }
        _ => Ok(false),
    }
}

pub fn profile_summaries() -> Result<Vec<ProfileSummary>, ApiError> {
    let file = load_file()?;
    let active = file.active_profile.as_deref().unwrap_or("default");
    let mut profiles = Vec::new();
    if file.default.instance.is_some() {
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
    let mut file = load_file()?;
    profile_from(&file, name)?;
    file.active_profile = Some(name.into());
    save_file(&file)
}

pub fn remove_profile(name: &str) -> Result<bool, ApiError> {
    validate_profile_name(name)?;
    let mut file = load_file()?;
    let removed = if name == "default" {
        let existed = file.default.instance.is_some();
        file.default = ProfileConfig::default();
        existed
    } else {
        file.profiles.remove(name).is_some()
    };
    if removed {
        if file.active_profile.as_deref() == Some(name) {
            file.active_profile = None;
        }
        save_file(&file)?;
    }
    Ok(removed)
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
            .chain(file.default.instance.is_some().then_some("default"))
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

fn profile_from_mut<'a>(
    file: &'a mut RawConfig,
    name: &str,
) -> Result<&'a mut ProfileConfig, ApiError> {
    if name == "default" {
        return file
            .default
            .instance
            .is_some()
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

fn load_file() -> Result<RawConfig, ApiError> {
    let path = config_path();
    match std::fs::read_to_string(&path) {
        Ok(content) => toml::from_str(&content).map_err(|error| {
            ApiError::InvalidInput(format!("failed to parse {}: {error}", path.display()))
        }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(RawConfig::default()),
        Err(error) => Err(ApiError::Other(format!(
            "failed to read {}: {error}",
            path.display()
        ))),
    }
}

fn save_file(file: &RawConfig) -> Result<(), ApiError> {
    let path = config_path();
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| {
        ApiError::Other(format!("failed to create {}: {error}", parent.display()))
    })?;
    let content = toml::to_string_pretty(file)
        .map_err(|error| ApiError::Other(format!("failed to encode config: {error}")))?;
    let mut temp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| ApiError::Other(format!("failed to create config file: {error}")))?;
    temp.write_all(content.as_bytes())
        .map_err(|error| ApiError::Other(format!("failed to write config file: {error}")))?;
    temp.as_file()
        .sync_all()
        .map_err(|error| ApiError::Other(format!("failed to sync config file: {error}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| ApiError::Other(format!("failed to protect config file: {error}")))?;
    }
    temp.persist(&path)
        .map_err(|error| ApiError::Other(format!("failed to replace config file: {error}")))?;
    Ok(())
}

fn config_dir() -> Option<PathBuf> {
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

fn env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .and_then(|value| normalize(Some(value)))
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
        };

        assert!(
            !config
                .persist_browser_cookie("JSESSIONID=rotated-session")
                .unwrap()
        );
        assert_eq!(config.secret, "JSESSIONID=environment-session");
    }
}
