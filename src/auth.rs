use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oauth2::basic::{BasicClient, BasicErrorResponse, BasicErrorResponseType};
use oauth2::{
    AuthUrl, AuthorizationCode, ClientId, ClientSecret, CsrfToken, PkceCodeChallenge, RedirectUrl,
    RefreshToken, RequestTokenError, Scope, TokenResponse, TokenUrl,
};
use reqwest::header::LOCATION;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::api::{ApiError, normalize_instance};
use crate::config::{AuthType, Config};
use crate::credentials::StoredCredential;

const CALLBACK_TIMEOUT: Duration = Duration::from_secs(300);
const LOGIN_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_LOGIN_REDIRECTS: usize = 6;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoginProvider {
    MicrosoftEntra,
    ExternalSso(Option<String>),
    Undetermined,
}

/// Inspect an authenticated UI route without following a request to an external identity provider.
pub async fn discover_login_provider(instance: &str) -> Result<LoginProvider, ApiError> {
    let site_url = normalize_instance(instance)?;
    let origin = reqwest::Url::parse(&site_url)
        .map_err(|error| ApiError::InvalidInput(format!("invalid instance URL: {error}")))?;
    let mut url = origin
        .join("/nav_to.do?uri=incident_list.do")
        .map_err(|error| ApiError::InvalidInput(format!("invalid login URL: {error}")))?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(LOGIN_DISCOVERY_TIMEOUT)
        .build()?;

    for _ in 0..MAX_LOGIN_REDIRECTS {
        let response = http
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "text/html,application/xhtml+xml")
            .send()
            .await?;
        if response.status().is_redirection() {
            let location = response
                .headers()
                .get(LOCATION)
                .ok_or_else(|| ApiError::Other("login redirect omitted its location".into()))?
                .to_str()
                .map_err(|_| ApiError::Other("login redirect was not valid text".into()))?;
            let location_lower = location.to_ascii_lowercase();
            if contains_microsoft_login(&location_lower) {
                return Ok(LoginProvider::MicrosoftEntra);
            }
            let next = url
                .join(location)
                .map_err(|error| ApiError::Other(format!("invalid login redirect: {error}")))?;
            if !same_origin(&origin, &next) {
                return Ok(external_provider(&next));
            }
            if is_sso_route(&next) {
                return Ok(LoginProvider::ExternalSso(None));
            }
            url = next;
            continue;
        }
        if !response.status().is_success() {
            return Err(ApiError::Other(format!(
                "login discovery returned HTTP {}",
                response.status()
            )));
        }
        let body = response.text().await?.to_ascii_lowercase();
        if contains_microsoft_login(&body) {
            return Ok(LoginProvider::MicrosoftEntra);
        }
        if [
            "login_with_sso.do",
            "glide_sso_id",
            "external_login_complete.do",
            "multi_sso",
        ]
        .iter()
        .any(|marker| body.contains(marker))
        {
            return Ok(LoginProvider::ExternalSso(None));
        }
        return Ok(LoginProvider::Undetermined);
    }

    Err(ApiError::Other(
        "login discovery exceeded the redirect limit".into(),
    ))
}

fn is_sso_route(url: &reqwest::Url) -> bool {
    matches!(
        url.path().to_ascii_lowercase().as_str(),
        "/auth_redirect.do" | "/login_with_sso.do" | "/external_login_complete.do"
    )
}

fn same_origin(left: &reqwest::Url, right: &reqwest::Url) -> bool {
    left.scheme() == right.scheme()
        && left.host_str() == right.host_str()
        && left.port_or_known_default() == right.port_or_known_default()
}

fn external_provider(url: &reqwest::Url) -> LoginProvider {
    let host = url.host_str().map(str::to_ascii_lowercase);
    if host.as_deref().is_some_and(is_microsoft_login_host) {
        LoginProvider::MicrosoftEntra
    } else {
        LoginProvider::ExternalSso(host)
    }
}

fn is_microsoft_login_host(host: &str) -> bool {
    matches!(host, "login.microsoft.com" | "login.windows.net")
        || host == "login.microsoftonline.com"
        || host.ends_with(".microsoftonline.com")
}

fn contains_microsoft_login(body: &str) -> bool {
    [
        "login.microsoftonline.com",
        "login.microsoft.com",
        "login.windows.net",
    ]
    .iter()
    .any(|host| body.contains(host))
}

/// `redirect_uri` parsed, with its port, when it is one the OAuth sign-in
/// listens on: `http` on the loopback host with an explicit port other
/// than 0, which would bind a different port from the one the instance
/// redirects the browser to.
pub(crate) fn loopback_redirect(redirect_uri: &str) -> Result<(reqwest::Url, u16), ApiError> {
    let redirect = reqwest::Url::parse(redirect_uri)
        .map_err(|error| ApiError::InvalidInput(format!("invalid OAuth redirect URI: {error}")))?;
    match redirect.port() {
        Some(port)
            if port != 0
                && redirect.scheme() == "http"
                && matches!(redirect.host_str(), Some("127.0.0.1" | "localhost")) =>
        {
            Ok((redirect, port))
        }
        _ => Err(ApiError::InvalidInput(
            "OAuth redirect URI must use http://127.0.0.1:<port>/path or localhost, with a port other than 0".into(),
        )),
    }
}

pub async fn oauth_login(
    instance: &str,
    client_id: &str,
    client_secret: Option<String>,
    scope: Option<&str>,
    redirect_uri: &str,
    open_browser: bool,
) -> Result<StoredCredential, ApiError> {
    let site_url = normalize_instance(instance)?;
    let (redirect, port) = loopback_redirect(redirect_uri)?;
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .map_err(|error| {
            ApiError::Other(format!(
                "failed to listen for OAuth callback on port {port}: {error}"
            ))
        })?;

    let client = oauth_client(&site_url, client_id, client_secret.as_deref(), redirect_uri)?;
    let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
    let mut authorization = client
        .authorize_url(CsrfToken::new_random)
        .set_pkce_challenge(challenge);
    if let Some(scope) = scope.filter(|value| !value.trim().is_empty()) {
        for value in scope.split_whitespace() {
            authorization = authorization.add_scope(Scope::new(value.into()));
        }
    }
    let (authorization_url, csrf) = authorization.url();

    eprintln!("Authorize this CLI in your browser:\n\n  {authorization_url}\n");
    if open_browser && let Err(error) = open::that(authorization_url.as_str()) {
        eprintln!("Could not open the browser automatically: {error}");
    }

    let (code, returned_state) = tokio::time::timeout(
        CALLBACK_TIMEOUT,
        receive_callback(listener, redirect.path()),
    )
    .await
    .map_err(|_| ApiError::Auth("OAuth authorization timed out after five minutes".into()))??;
    if returned_state != csrf.secret().as_str() {
        return Err(ApiError::Auth(
            "OAuth state mismatch; authorization was rejected for safety".into(),
        ));
    }

    let http = oauth2::reqwest::ClientBuilder::new()
        .redirect(oauth2::reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| ApiError::Other(format!("failed to build OAuth client: {error}")))?;
    let token = client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(verifier)
        .request_async(&http)
        .await
        .map_err(code_exchange_error)?;
    Ok(StoredCredential::OAuth {
        access_token: token.access_token().secret().into(),
        refresh_token: token.refresh_token().map(|value| value.secret().into()),
        expires_at: token.expires_in().map(expires_at),
        client_secret,
    })
}

/// Exchanges a refresh token for a new bundle. The old refresh token is kept
/// when the server sends none.
async fn exchange_refresh(
    site_url: &str,
    client_id: &str,
    redirect_uri: &str,
    session: &StoredCredential,
) -> Result<StoredCredential, ApiError> {
    let StoredCredential::OAuth {
        refresh_token,
        client_secret,
        ..
    } = session
    else {
        return Err(ApiError::Auth(
            "the stored sign-in is not an OAuth sign-in; sign in again".into(),
        ));
    };
    let Some(refresh_token) = refresh_token.clone() else {
        return Err(ApiError::Auth(
            "OAuth token expired and no refresh token is available; sign in again".into(),
        ));
    };
    let client = oauth_client(site_url, client_id, client_secret.as_deref(), redirect_uri)?;
    let http = oauth2::reqwest::ClientBuilder::new()
        .redirect(oauth2::reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| ApiError::Other(format!("failed to build OAuth client: {error}")))?;
    let token = client
        .exchange_refresh_token(&RefreshToken::new(refresh_token.clone()))
        .request_async(&http)
        .await
        .map_err(exchange_error)?;
    Ok(StoredCredential::OAuth {
        access_token: token.access_token().secret().to_string(),
        refresh_token: token
            .refresh_token()
            .map(|value| value.secret().to_string())
            .or(Some(refresh_token)),
        expires_at: token.expires_in().map(expires_at),
        client_secret: client_secret.clone(),
    })
}

/// Whether a failed token exchange is worth repeating. An OAuth error answer
/// is a refusal (a revoked grant, an unknown client) except
/// `temporarily_unavailable` and a `server_error` without `access_denied`;
/// ServiceNow answers an expired or revoked refresh token with `server_error`
/// and the description `access_denied`. A failed request and an unreadable
/// answer are worth a retry.
fn exchange_retryable<RE: std::error::Error + 'static>(
    error: &RequestTokenError<RE, BasicErrorResponse>,
) -> bool {
    match error {
        RequestTokenError::ServerResponse(response) => match response.error() {
            BasicErrorResponseType::Extension(code) if code == "temporarily_unavailable" => true,
            BasicErrorResponseType::Extension(code) if code == "server_error" => {
                response.error_description().map(String::as_str) != Some("access_denied")
            }
            _ => false,
        },
        RequestTokenError::Request(_)
        | RequestTokenError::Parse(..)
        | RequestTokenError::Other(_) => true,
    }
}

fn exchange_text<RE: std::error::Error + 'static>(
    error: &RequestTokenError<RE, BasicErrorResponse>,
) -> String {
    match std::error::Error::source(error) {
        Some(source) => format!("{error}: {source}"),
        None => error.to_string(),
    }
}

/// Maps a failed refresh exchange.
fn exchange_error<RE: std::error::Error + 'static>(
    error: RequestTokenError<RE, BasicErrorResponse>,
) -> ApiError {
    let text = exchange_text(&error);
    if exchange_retryable(&error) {
        ApiError::Other(format!("OAuth refresh failed: {text}; retry"))
    } else {
        ApiError::Auth(format!(
            "the server rejected the saved sign-in ({text}); sign in again"
        ))
    }
}

/// Maps a failed authorization-code exchange during `auth login`.
fn code_exchange_error<RE: std::error::Error + 'static>(
    error: RequestTokenError<RE, BasicErrorResponse>,
) -> ApiError {
    let text = exchange_text(&error);
    if exchange_retryable(&error) {
        ApiError::Other(format!(
            "OAuth token exchange failed: {text}; retry the sign-in"
        ))
    } else {
        ApiError::Auth(format!("the server refused the OAuth sign-in ({text})"))
    }
}

fn fresh(bytes: &[u8]) -> bool {
    matches!(
        serde_json::from_slice::<StoredCredential>(bytes),
        Ok(StoredCredential::OAuth { expires_at, .. })
            if expires_at.is_none_or(|expiry| expiry > epoch_seconds().saturating_add(60))
    )
}

fn adopt(config: &mut Config, credential: StoredCredential) -> Result<(), ApiError> {
    let StoredCredential::OAuth {
        access_token,
        refresh_token,
        expires_at,
        client_secret,
    } = credential
    else {
        return Err(ApiError::Other(
            "the refreshed sign-in is not an OAuth sign-in".into(),
        ));
    };
    config.secret = access_token;
    config.oauth = Some(crate::config::OAuthSession {
        refresh_token,
        expires_at,
        client_secret,
    });
    Ok(())
}

/// Maps a failed store refresh of `profile`'s sign-in to the CLI's error.
fn refresh_error(profile: &str, error: dpapi_store::RefreshError<ApiError>) -> ApiError {
    match error {
        dpapi_store::RefreshError::NotSignedIn => crate::dpapi::not_signed_in(profile),
        dpapi_store::RefreshError::Store(error) => crate::dpapi::store_error(&error),
        dpapi_store::RefreshError::Exchange(error) => error,
        other => ApiError::Other(other.to_string()),
    }
}

/// Refreshes an enrolled OAuth sign-in through the DPAPI store, which takes
/// the entry lock, re-reads, and runs the token request at most once across
/// processes.
async fn refresh_dpapi(
    config: &mut Config,
    binding: dpapi_store::Binding,
) -> Result<bool, ApiError> {
    let oauth =
        binding.fields().oauth.clone().ok_or_else(|| {
            ApiError::Other("the enrolled sign-in is not an OAuth sign-in".into())
        })?;
    let redirect_uri = config
        .redirect_uri
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:8484/callback".into());
    let profile = config.profile.clone();
    let handle = tokio::runtime::Handle::current();
    let outcome = tokio::task::spawn_blocking(move || {
        let store = crate::dpapi::open_store()?;
        store
            .refresh(
                &binding,
                &dpapi_store::RefreshPolicy::default(),
                fresh,
                |bytes| {
                    let current: StoredCredential =
                        serde_json::from_slice(bytes).map_err(|_| {
                            ApiError::Auth(
                                "the stored sign-in cannot be read; sign in again".into(),
                            )
                        })?;
                    let next = handle.block_on(exchange_refresh(
                        &oauth.authority,
                        &oauth.client_id,
                        &redirect_uri,
                        &current,
                    ))?;
                    let bytes = serde_json::to_vec(&next).map_err(|error| {
                        ApiError::Other(format!("failed to encode credential: {error}"))
                    })?;
                    crate::dpapi::check_size("oauth", &bytes)?;
                    Ok(bytes)
                },
            )
            .map_err(|error| refresh_error(&profile, error))
    })
    .await
    .map_err(|error| ApiError::Other(format!("the refresh task failed: {error}")))??;
    let refreshed = outcome.refreshed;
    let credential: StoredCredential = serde_json::from_slice(&outcome.secret)
        .map_err(|_| ApiError::Other("the refreshed sign-in cannot be read".into()))?;
    adopt(config, credential)?;
    Ok(refreshed)
}

pub async fn refresh_if_needed(config: &mut Config) -> Result<bool, ApiError> {
    if !matches!(config.auth_type, AuthType::OAuth) || !config.uses_persistent_store() {
        return Ok(false);
    }
    let Some(session) = config.oauth.clone() else {
        return Ok(false);
    };
    if !access_token_expiring(session.expires_at) {
        return Ok(false);
    }
    if let Some((binding, _)) = config.dpapi_entry() {
        let binding = binding.clone();
        return refresh_dpapi(config, binding).await;
    }
    let client_id = config.client_id.clone().ok_or_else(|| {
        ApiError::InvalidInput("OAuth profile is missing client_id; log in again".into())
    })?;
    let redirect_uri = config
        .redirect_uri
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:8484/callback".into());
    let site_url = normalize_instance(&config.instance)?;
    let current = StoredCredential::OAuth {
        access_token: config.secret.clone(),
        refresh_token: session.refresh_token,
        expires_at: session.expires_at,
        client_secret: session.client_secret,
    };
    let next = exchange_refresh(&site_url, &client_id, &redirect_uri, &current).await?;
    config.write_back_local(&next)?;
    adopt(config, next)?;
    Ok(true)
}

fn oauth_client(
    site_url: &str,
    client_id: &str,
    client_secret: Option<&str>,
    redirect_uri: &str,
) -> Result<
    BasicClient<
        oauth2::EndpointSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointNotSet,
        oauth2::EndpointSet,
    >,
    ApiError,
> {
    let mut client = BasicClient::new(ClientId::new(client_id.into()))
        .set_auth_uri(
            AuthUrl::new(format!("{site_url}/oauth_auth.do"))
                .map_err(|error| ApiError::InvalidInput(format!("invalid OAuth URL: {error}")))?,
        )
        .set_token_uri(
            TokenUrl::new(format!("{site_url}/oauth_token.do"))
                .map_err(|error| ApiError::InvalidInput(format!("invalid token URL: {error}")))?,
        )
        .set_redirect_uri(RedirectUrl::new(redirect_uri.into()).map_err(|error| {
            ApiError::InvalidInput(format!("invalid OAuth redirect URI: {error}"))
        })?);
    if let Some(secret) = client_secret.filter(|value| !value.is_empty()) {
        client = client.set_client_secret(ClientSecret::new(secret.into()));
    }
    Ok(client)
}

async fn receive_callback(
    listener: TcpListener,
    expected_path: &str,
) -> Result<(String, String), ApiError> {
    let (mut stream, _) = listener
        .accept()
        .await
        .map_err(|error| ApiError::Other(format!("OAuth callback failed: {error}")))?;
    let mut buffer = vec![0_u8; 16 * 1024];
    let count = stream
        .read(&mut buffer)
        .await
        .map_err(|error| ApiError::Other(format!("failed to read OAuth callback: {error}")))?;
    let request = String::from_utf8_lossy(&buffer[..count]);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .ok_or_else(|| ApiError::Auth("invalid OAuth callback request".into()))?;
    let callback = reqwest::Url::parse(&format!("http://127.0.0.1{target}"))
        .map_err(|error| ApiError::Auth(format!("invalid OAuth callback: {error}")))?;
    if callback.path() != expected_path {
        return Err(ApiError::Auth("OAuth callback path did not match".into()));
    }
    let params: std::collections::HashMap<_, _> = callback.query_pairs().into_owned().collect();
    let result = if let Some(error) = params.get("error") {
        Err(ApiError::Auth(format!(
            "OAuth authorization was denied: {}",
            params.get("error_description").unwrap_or(error)
        )))
    } else {
        let code = params
            .get("code")
            .cloned()
            .ok_or_else(|| ApiError::Auth("OAuth callback omitted code".into()))?;
        let state = params
            .get("state")
            .cloned()
            .ok_or_else(|| ApiError::Auth("OAuth callback omitted state".into()))?;
        Ok((code, state))
    };
    let (status, message) = if result.is_ok() {
        ("200 OK", "Authorization complete. You can close this tab.")
    } else {
        (
            "400 Bad Request",
            "Authorization failed. Return to your terminal.",
        )
    };
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>ServiceNow CLI</title><style>body{{font:18px system-ui;max-width:42rem;margin:15vh auto;padding:2rem;color:#172b4d}}strong{{color:#2e844a}}</style><strong>{message}</strong>"
    );
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    result
}

fn expires_at(duration: Duration) -> u64 {
    epoch_seconds().saturating_add(duration.as_secs())
}

/// Whether an OAuth access token expiring at `expires_at` is due for a
/// refresh: it expires within the next minute. No expiry means no refresh.
pub fn access_token_expiring(expires_at: Option<u64>) -> bool {
    expires_at.is_some_and(|expiry| expiry <= epoch_seconds().saturating_add(60))
}

fn epoch_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_answer(
        code: &str,
        description: Option<&str>,
    ) -> RequestTokenError<std::io::Error, BasicErrorResponse> {
        let code = serde_json::from_value::<BasicErrorResponseType>(serde_json::json!(code))
            .expect("an OAuth error code");
        RequestTokenError::ServerResponse(BasicErrorResponse::new(
            code,
            description.map(str::to_string),
            None,
        ))
    }

    #[test]
    fn an_oauth_refusal_is_auth_and_an_outage_or_failed_request_is_retryable() {
        let cases = [
            (server_answer("invalid_grant", None), false),
            (server_answer("invalid_client", None), false),
            (server_answer("unauthorized_client", None), false),
            (server_answer("server_error", Some("access_denied")), false),
            (server_answer("server_error", None), true),
            (server_answer("server_error", Some("database down")), true),
            (server_answer("temporarily_unavailable", None), true),
            (
                RequestTokenError::Request(std::io::Error::other("connection reset")),
                true,
            ),
        ];
        for (error, retryable) in cases {
            let shown = error.to_string();
            assert_eq!(exchange_retryable(&error), retryable, "{shown}");
            let login = code_exchange_error(error);
            assert_eq!(
                matches!(login, ApiError::Auth(_)),
                !retryable,
                "{shown}: {login}"
            );
            assert_eq!(login.to_string().contains("retry"), retryable, "{login}");
        }
    }
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn a_refresh_of_an_absent_entry_names_the_profile_and_the_login_command() {
        let error = refresh_error("work", dpapi_store::RefreshError::NotSignedIn);
        assert!(matches!(error, ApiError::InvalidInput(_)), "{error:?}");
        assert_eq!(
            error.to_string(),
            crate::dpapi::not_signed_in("work").to_string()
        );
    }

    #[tokio::test]
    async fn detects_microsoft_entra_redirect_without_following_it() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/nav_to.do"))
            .and(query_param("uri", "incident_list.do"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                "https://login.microsoftonline.com/example/oauth2/v2.0/authorize",
            ))
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            discover_login_provider(&server.uri()).await.unwrap(),
            LoginProvider::MicrosoftEntra
        );
    }

    #[tokio::test]
    async fn follows_only_same_origin_login_redirects() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/nav_to.do"))
            .and(query_param("uri", "incident_list.do"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/sso/start"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/sso/start"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", "https://id.example.com/sign-in"),
            )
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            discover_login_provider(&server.uri()).await.unwrap(),
            LoginProvider::ExternalSso(Some("id.example.com".into()))
        );
    }

    #[tokio::test]
    async fn detects_sso_markers_in_the_login_page() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/nav_to.do"))
            .and(query_param("uri", "incident_list.do"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"<a href="login_with_sso.do">Use SSO</a>"#),
            )
            .mount(&server)
            .await;

        assert_eq!(
            discover_login_provider(&server.uri()).await.unwrap(),
            LoginProvider::ExternalSso(None)
        );
    }

    #[tokio::test]
    async fn detects_microsoft_entra_inside_a_same_origin_auth_redirect() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/nav_to.do"))
            .and(query_param("uri", "incident_list.do"))
            .respond_with(ResponseTemplate::new(302).insert_header(
                "location",
                "/auth_redirect.do?sysparm_stack=no&sysparm_url=https%3A%2F%2Flogin.microsoftonline.com%2Ftenant-guid%2Fsaml2%3FSAMLRequest%3Dexample",
            ))
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            discover_login_provider(&server.uri()).await.unwrap(),
            LoginProvider::MicrosoftEntra
        );
    }

    #[tokio::test]
    async fn local_login_form_does_not_prove_basic_authentication() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/nav_to.do"))
            .and(query_param("uri", "incident_list.do"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/login.do"))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/login.do"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<form>Password</form>"))
            .expect(1)
            .mount(&server)
            .await;

        assert_eq!(
            discover_login_provider(&server.uri()).await.unwrap(),
            LoginProvider::Undetermined
        );
    }

    #[tokio::test]
    async fn rejects_non_loopback_oauth_redirects() {
        let error = oauth_login(
            "dev12345",
            "client",
            None,
            None,
            "https://example.com/callback",
            false,
        )
        .await
        .unwrap_err();
        assert!(matches!(error, ApiError::InvalidInput(_)));
    }

    /// Port 0 binds some free port, never the one the instance redirects
    /// the browser to, so the sign-in is refused up front instead of waiting
    /// for a callback that cannot arrive.
    #[tokio::test]
    async fn rejects_an_oauth_redirect_on_port_zero() {
        let login = oauth_login(
            "dev12345",
            "client",
            None,
            None,
            "http://127.0.0.1:0/callback",
            false,
        );
        let error = tokio::time::timeout(std::time::Duration::from_secs(5), login)
            .await
            .expect("the sign-in waits for a callback instead of refusing")
            .unwrap_err();
        assert!(matches!(error, ApiError::InvalidInput(_)), "{error}");
        assert!(loopback_redirect("http://localhost:0/").is_err());
        assert!(loopback_redirect("http://localhost:1/").is_ok());
    }
}
