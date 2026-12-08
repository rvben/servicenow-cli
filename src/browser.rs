use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use reqwest::header::HeaderValue;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async};

use crate::api::{ApiError, normalize_instance};
use crate::cookies::BrowserCookies;
use crate::credentials::StoredCredential;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(300);
const BROWSER_START_TIMEOUT: Duration = Duration::from_secs(20);
const SESSION_CHECK_INTERVAL: Duration = Duration::from_millis(750);
const USER_TOKEN_EXPRESSION: &str = r#"(() => {
    const seen = new Set();
    const readToken = (view) => {
        if (!view || seen.has(view)) return '';
        seen.add(view);
        try {
            if (typeof view.g_ck === 'string' && view.g_ck) return view.g_ck;
            const document = view.document;
            const field = document && (document.getElementById('sysparm_ck') || document.querySelector('input[name="sysparm_ck"]'));
            if (field && typeof field.value === 'string' && field.value) return field.value;
        } catch (_) {}
        try {
            for (let index = 0; index < view.frames.length; index++) {
                const token = readToken(view.frames[index]);
                if (token) return token;
            }
        } catch (_) {}
        return '';
    };
    return readToken(window);
})()"#;

/// A secret-free milestone reached during browser-session sign-in.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BrowserProgress {
    StartingPrivateBrowser,
    PrivateBrowserOpened,
    StartingBrowserProfile,
    BrowserProfileOpened,
    StartingKeptProfile,
    KeptProfileOpened,
    WaitingForBrowserChannel,
    BrowserChannelReady,
    WaitingForServiceNowPage,
    ServiceNowPageDetected,
    ReadingSessionCookies,
    SessionCookiesDetected,
    ReadingUserToken,
    UserTokenDetected,
    ValidatingSession,
    ValidationResponse(u16),
    SessionValidated,
}

impl BrowserProgress {
    /// Human-readable text that never contains browser or ServiceNow secrets.
    pub fn message(self) -> String {
        match self {
            Self::StartingPrivateBrowser => "starting a private browser".into(),
            Self::PrivateBrowserOpened => "private browser opened".into(),
            Self::StartingBrowserProfile => "starting a throwaway browser profile".into(),
            Self::BrowserProfileOpened => "browser profile opened".into(),
            Self::StartingKeptProfile => "starting a browser with the kept profile".into(),
            Self::KeptProfileOpened => "browser with the kept profile opened".into(),
            Self::WaitingForBrowserChannel => "waiting for the browser sign-in channel".into(),
            Self::BrowserChannelReady => "browser sign-in channel is ready".into(),
            Self::WaitingForServiceNowPage => "waiting for an authenticated ServiceNow page".into(),
            Self::ServiceNowPageDetected => "authenticated ServiceNow page detected".into(),
            Self::ReadingSessionCookies => "checking ServiceNow-scoped session cookies".into(),
            Self::SessionCookiesDetected => "ServiceNow session cookies detected".into(),
            Self::ReadingUserToken => "looking for the ServiceNow user token".into(),
            Self::UserTokenDetected => "ServiceNow user token detected".into(),
            Self::ValidatingSession => "validating the session with the Table API".into(),
            Self::ValidationResponse(status) => {
                format!("Table API validation returned HTTP {status}; continuing to wait")
            }
            Self::SessionValidated => "ServiceNow browser session validated".into(),
        }
    }

    /// What to tell the person signing in as the browser window opens, for
    /// the milestone that starts it; `None` for every other milestone. It is
    /// reported only once the sign-in is about to launch the browser, so a
    /// sign-in that fails beforehand never claims to open a window.
    pub fn notice(self) -> Option<&'static str> {
        match self {
            Self::StartingPrivateBrowser => {
                Some("Opening a private browser window for ServiceNow…")
            }
            Self::StartingBrowserProfile => {
                Some("Opening a browser window with a throwaway profile for ServiceNow…")
            }
            Self::StartingKeptProfile => {
                Some("Opening a browser window with your kept profile for ServiceNow…")
            }
            _ => None,
        }
    }
}

struct ProgressReporter<'a> {
    callback: &'a mut dyn FnMut(BrowserProgress),
    reported: HashSet<BrowserProgress>,
}

impl ProgressReporter<'_> {
    fn report(&mut self, progress: BrowserProgress) {
        if self.reported.insert(progress) {
            (self.callback)(progress);
        }
    }
}

/// Sign in through a browser profile, retain only cookies scoped to the
/// requested ServiceNow instance, and report allowlisted, secret-free progress.
pub async fn browser_login_with_progress(
    instance: &str,
    open_browser: bool,
    mut callback: impl FnMut(BrowserProgress),
) -> Result<StoredCredential, ApiError> {
    if !open_browser {
        return Err(ApiError::InvalidInput(
            "browser-session sign-in must open a browser; remove --no-browser or choose another --method"
                .into(),
        ));
    }
    let site_url = normalize_instance(instance)?;
    let mut progress = ProgressReporter {
        callback: &mut callback,
        reported: HashSet::new(),
    };

    let profile = browser_profile_setting();
    let session = match select_browser_backend()? {
        BrowserBackend::Native(browser) => {
            native_browser_cookie_with_progress(&site_url, browser, profile, &mut progress).await?
        }
        BrowserBackend::WindowsBridge(browser) => {
            if profile.is_some() {
                return Err(ApiError::InvalidInput(format!(
                    "{BROWSER_PROFILE_ENV} is not supported on Windows or with a Windows browser started from WSL; unset it, or on WSL install Chrome, Edge, or Chromium inside the Linux distribution"
                )));
            }
            windows_browser_cookie(&site_url, browser.as_deref(), &mut progress).await?
        }
    };
    HeaderValue::from_str(&session.cookie)
        .map_err(|_| ApiError::Other("the browser returned an invalid session cookie".into()))?;
    HeaderValue::from_str(&session.user_token)
        .map_err(|_| ApiError::Other("the browser returned an invalid user token".into()))?;
    Ok(StoredCredential::Browser {
        cookie: session.cookie,
        user_token: session.user_token,
    })
}

#[derive(serde::Deserialize)]
struct BrowserSession {
    cookie: String,
    user_token: String,
}

async fn native_browser_cookie_with_progress(
    site_url: &str,
    browser: PathBuf,
    profile: Option<PathBuf>,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    if is_firefox(&browser) {
        if profile.is_some() {
            return Err(ApiError::InvalidInput(format!(
                "{BROWSER_PROFILE_ENV} works only with Chrome, Edge, or Chromium; unset it or set SERVICENOW_BROWSER to one of them"
            )));
        }
        firefox_browser_cookie(site_url, &browser, progress).await
    } else {
        let profile =
            match profile {
                Some(directory) => ProfileDir::persistent(&directory)?,
                None => ProfileDir::Throwaway(throwaway_profile_builder().tempdir().map_err(
                    |error| ApiError::Other(format!("failed to create browser profile: {error}")),
                )?),
            };
        chromium_browser_cookie(site_url, browser.as_path(), profile, progress).await
    }
}

async fn chromium_browser_cookie(
    site_url: &str,
    browser: &Path,
    profile: ProfileDir,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    let kept = matches!(profile, ProfileDir::Persistent(_));
    progress.report(if kept {
        BrowserProgress::StartingKeptProfile
    } else {
        BrowserProgress::StartingPrivateBrowser
    });
    let opened = if kept {
        BrowserProgress::KeptProfileOpened
    } else {
        BrowserProgress::PrivateBrowserOpened
    };

    #[cfg(unix)]
    let session = {
        // The pipe transport never opens a TCP port, so no other local
        // process can reach this sign-in channel regardless of file or
        // profile permissions.
        let (child, pipe) = spawn_browser_with_cdp_pipe(
            browser,
            chromium_arguments(
                browser,
                &profile,
                ["--remote-debugging-pipe".into()],
                site_url,
            ),
        )?;
        progress.report(opened);
        let mut process = NativeBrowser { child, profile };
        progress.report(BrowserProgress::WaitingForBrowserChannel);
        progress.report(BrowserProgress::BrowserChannelReady);
        match wait_for_cdp_pipe_session(pipe, site_url, Some(&mut process), progress).await {
            Ok(session) => Ok(session),
            Err(error) => Err(process.explain_failure(error).await),
        }
    };
    #[cfg(not(unix))]
    let session = {
        let previous_port = std::fs::read_to_string(profile.path().join(DEVTOOLS_ACTIVE_PORT)).ok();
        let child = spawn_browser(
            browser,
            chromium_arguments(
                browser,
                &profile,
                [
                    "--remote-debugging-port=0".into(),
                    "--remote-debugging-address=127.0.0.1".into(),
                ],
                site_url,
            ),
        )?;
        progress.report(opened);
        let mut process = NativeBrowser { child, profile };
        progress.report(BrowserProgress::WaitingForBrowserChannel);
        let session = match wait_for_debugger(&mut process, previous_port.as_deref()).await {
            Ok(websocket_url) => {
                progress.report(BrowserProgress::BrowserChannelReady);
                wait_for_cdp_session(&websocket_url, site_url, Some(&mut process), progress).await
            }
            Err(error) => Err(error),
        };
        match session {
            Ok(session) => Ok(session),
            Err(error) => Err(process.explain_failure(error).await),
        }
    };
    session
}

/// Chromium's command line for a sign-in window. A throwaway profile opens a
/// private window so nothing outlives the sign-in; a persistent profile opens
/// a normal one, because a private window never writes its cookies to the
/// profile and single sign-on would not carry over to the next run.
fn chromium_arguments(
    browser: &Path,
    profile: &ProfileDir,
    transport: impl IntoIterator<Item = String>,
    site_url: &str,
) -> Vec<String> {
    let mut arguments: Vec<String> = transport.into_iter().collect();
    arguments.extend([
        format!("--user-data-dir={}", profile.path().display()),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--disable-sync".into(),
    ]);
    if matches!(profile, ProfileDir::Throwaway(_)) {
        arguments.push(private_browsing_argument(browser).into());
    }
    arguments.extend(["--new-window".into(), login_url(site_url)]);
    arguments
}

/// Names a Chromium profile directory to keep between sign-ins, so the
/// identity provider's single sign-on session carries over to the next one.
pub const BROWSER_PROFILE_ENV: &str = "SERVICENOW_BROWSER_PROFILE";

fn browser_profile_setting() -> Option<PathBuf> {
    std::env::var_os(BROWSER_PROFILE_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// Chromium writes the debugging endpoint of a running browser here. A kept
/// profile can hold one left by an earlier run, or the live one of another
/// tool's browser, so only a file written after this launch is trusted and no
/// file is ever removed.
#[cfg(not(unix))]
const DEVTOOLS_ACTIVE_PORT: &str = "DevToolsActivePort";

/// Where a sign-in browser keeps its profile.
enum ProfileDir {
    /// Created for one sign-in and deleted with everything in it afterwards.
    Throwaway(tempfile::TempDir),
    /// Named by `SERVICENOW_BROWSER_PROFILE` and kept, cookies included.
    Persistent(PathBuf),
}

impl ProfileDir {
    /// Opens `directory` as a kept profile, creating it private to the current
    /// user when it is missing. A directory another local account owns or can
    /// reach is refused, also right after creating it (some file systems
    /// ignore the requested mode): it holds the identity provider's sign-in
    /// cookies.
    fn persistent(directory: &Path) -> Result<Self, ApiError> {
        if directory.to_str().is_none() {
            return Err(ApiError::InvalidInput(format!(
                "{BROWSER_PROFILE_ENV} {} is not valid UTF-8, which the browser command line needs; choose another directory",
                directory.display()
            )));
        }
        let read_error = |error: std::io::Error| {
            ApiError::Other(format!(
                "failed to read browser profile {}: {error}",
                directory.display()
            ))
        };
        match std::fs::metadata(directory) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = std::fs::DirBuilder::new();
                builder.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                builder.create(directory).map_err(|error| {
                    ApiError::Other(format!(
                        "failed to create browser profile {}: {error}",
                        directory.display()
                    ))
                })?;
            }
            Err(error) => return Err(read_error(error)),
        }
        let metadata = std::fs::metadata(directory).map_err(read_error)?;
        if !metadata.is_dir() {
            return Err(ApiError::InvalidInput(format!(
                "{BROWSER_PROFILE_ENV} {} is not a directory",
                directory.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            // SAFETY: geteuid has no preconditions and cannot fail.
            if metadata.uid() != unsafe { libc::geteuid() } {
                return Err(ApiError::InvalidInput(format!(
                    "{BROWSER_PROFILE_ENV} {} is owned by another user and would expose sign-in cookies; choose a directory of your own",
                    directory.display()
                )));
            }
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(ApiError::InvalidInput(format!(
                    "{BROWSER_PROFILE_ENV} {} is accessible to other users (mode {mode:o}) and would expose sign-in cookies; run `chmod 700 {}`",
                    directory.display(),
                    directory.display()
                )));
            }
        }
        // A browser started on a profile another browser holds hands the
        // sign-in page to that browser's window and exits; refuse before
        // starting one.
        if profile_lock_held(directory) {
            return Err(profile_in_use(directory));
        }
        Ok(Self::Persistent(directory.to_path_buf()))
    }

    fn path(&self) -> &Path {
        match self {
            Self::Throwaway(directory) => directory.path(),
            Self::Persistent(directory) => directory,
        }
    }

    /// Whether a running browser holds this kept profile.
    fn held(&self) -> bool {
        match self {
            Self::Throwaway(_) => false,
            Self::Persistent(directory) => profile_lock_held(directory),
        }
    }
}

/// Chromium marks a profile in use with a `SingletonLock` symbolic link and
/// listens on `SingletonSocket` (a symbolic link to a socket in a temporary
/// directory) while it runs; a second browser started on the profile connects
/// there and hands its window over. A lock whose socket does not answer is
/// left by a browser that crashed, and Chromium clears it on start. The
/// process id and host the lock names are not consulted: the process id may
/// have been reused, and a renamed host would strand the profile.
#[cfg(unix)]
fn profile_lock_held(directory: &Path) -> bool {
    if std::fs::symlink_metadata(directory.join("SingletonLock")).is_err() {
        return false;
    }
    let socket = directory.join("SingletonSocket");
    // The link's target is short; the path through the profile directory may
    // exceed the length a socket address allows.
    let socket = std::fs::read_link(&socket).unwrap_or(socket);
    socket_answers(&socket)
}

/// Whether something listens on the Unix socket at `path`. The connection is
/// made without blocking: a browser that stops accepting connections lets the
/// socket's backlog fill up, and Linux then makes a blocking connect wait for
/// a free slot forever, while a non-blocking one reports the full backlog,
/// which also means a browser holds the socket.
#[cfg(unix)]
fn socket_answers(path: &Path) -> bool {
    use socket2::{Domain, SockAddr, Socket, Type};

    let Ok(address) = SockAddr::unix(path) else {
        return false;
    };
    let Ok(socket) = Socket::new(Domain::UNIX, Type::STREAM, None) else {
        return false;
    };
    if socket.set_nonblocking(true).is_err() {
        return false;
    }
    match socket.connect(&address) {
        Ok(()) => true,
        Err(error) => error.kind() == std::io::ErrorKind::WouldBlock,
    }
}

/// Chromium on Windows holds `lockfile` open with delete-on-close, so it
/// exists only while a browser runs on the profile.
#[cfg(not(unix))]
fn profile_lock_held(directory: &Path) -> bool {
    directory.join("lockfile").exists()
}

fn profile_in_use(directory: &Path) -> ApiError {
    ApiError::Auth(format!(
        "browser profile {} is in use by another browser window; close it and sign in again",
        directory.display()
    ))
}

/// Firefox exposes WebDriver BiDi instead of CDP. Its BiDi server cannot read
/// cookies from private windows, so the sign-in runs in a normal window of a
/// throwaway profile that is deleted afterwards.
async fn firefox_browser_cookie(
    site_url: &str,
    browser: &Path,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    let profile = firefox_profile()
        .map_err(|error| ApiError::Other(format!("failed to create browser profile: {error}")))?;
    std::fs::write(profile.path().join("user.js"), FIREFOX_PREFERENCES)
        .map_err(|error| ApiError::Other(format!("failed to create browser profile: {error}")))?;
    progress.report(BrowserProgress::StartingBrowserProfile);
    let child = spawn_browser(
        browser,
        [
            "--remote-debugging-port=0".into(),
            "--profile".into(),
            profile.path().display().to_string(),
            "--no-remote".into(),
            login_url(site_url),
        ],
    )?;
    progress.report(BrowserProgress::BrowserProfileOpened);
    let mut process = NativeBrowser {
        child,
        profile: ProfileDir::Throwaway(profile),
    };
    progress.report(BrowserProgress::WaitingForBrowserChannel);
    let socket = wait_for_bidi_socket(&mut process).await?;
    let mut probe = BidiProbe::start(socket).await?;
    progress.report(BrowserProgress::BrowserChannelReady);
    let session =
        wait_for_browser_session(&mut probe, site_url, Some(&mut process), progress).await;
    probe.close().await;
    session
}

const FIREFOX_PREFERENCES: &str = r#"user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("startup.homepage_welcome_url", "");
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.reportingpolicy.firstRun", false);
user_pref("signon.rememberSignons", false);
"#;

/// Snap-packaged Firefox has a private `/tmp`, so its profile must live in the
/// snap's own home directory to be visible to both processes.
fn firefox_profile() -> std::io::Result<tempfile::TempDir> {
    let mut builder = throwaway_profile_builder();
    builder.prefix("servicenow-cli-browser-");
    match dirs::home_dir()
        .map(|home| home.join("snap/firefox/common"))
        .filter(|directory| directory.is_dir())
    {
        Some(directory) => builder.tempdir_in(directory),
        None => builder.tempdir(),
    }
}

/// A `tempfile::Builder` for throwaway browser sign-in profiles. On Unix,
/// `/tmp` is normally shared and world-readable (mode 1777), so the profile
/// directory is created accessible only to the current user; otherwise any
/// other local account could read `DevToolsActivePort`,
/// `WebDriverBiDiServer.json`, or the profile's cookie database while
/// sign-in is in progress.
fn throwaway_profile_builder() -> tempfile::Builder<'static, 'static> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut builder = tempfile::Builder::new();
        builder.permissions(std::fs::Permissions::from_mode(0o700));
        builder
    }
    #[cfg(not(unix))]
    tempfile::Builder::new()
}

fn login_url(site_url: &str) -> String {
    format!("{site_url}/nav_to.do?uri=incident_list.do")
}

fn spawn_browser(
    browser: &Path,
    arguments: impl IntoIterator<Item = String>,
) -> Result<Child, ApiError> {
    std::process::Command::new(browser)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| {
            ApiError::Other(format!(
                "failed to start browser {}: {error}",
                browser.display()
            ))
        })
}

/// Chromium's `--remote-debugging-pipe` CDP transport: a stream of
/// NUL-terminated JSON messages carried over inherited file descriptors
/// (3 for the browser to read, 4 for the browser to write) instead of a
/// WebSocket. Modeled on the framing puppeteer's `PipeTransport` uses.
#[cfg(unix)]
struct CdpPipe {
    sender: tokio::net::unix::pipe::Sender,
    receiver: tokio::net::unix::pipe::Receiver,
    buffer: Vec<u8>,
}

#[cfg(unix)]
impl CdpPipe {
    fn new(writer: std::io::PipeWriter, reader: std::io::PipeReader) -> Result<Self, ApiError> {
        let open_error = |error: std::io::Error| {
            ApiError::Other(format!("failed to open the browser sign-in pipe: {error}"))
        };
        let writer: std::os::fd::OwnedFd = writer.into();
        let sender =
            tokio::net::unix::pipe::Sender::from_file(writer.into()).map_err(open_error)?;
        let reader: std::os::fd::OwnedFd = reader.into();
        let receiver =
            tokio::net::unix::pipe::Receiver::from_file(reader.into()).map_err(open_error)?;
        Ok(Self {
            sender,
            receiver,
            buffer: Vec::new(),
        })
    }
}

#[cfg(unix)]
impl ProtocolChannel for CdpPipe {
    async fn send_text(&mut self, text: String) -> Result<(), ApiError> {
        let mut framed = text.into_bytes();
        framed.push(0);
        self.sender
            .write_all(&framed)
            .await
            .map_err(|error| ApiError::Other(format!("failed to query browser session: {error}")))
    }

    async fn recv_text(&mut self) -> Result<Option<String>, ApiError> {
        loop {
            if let Some(end) = self.buffer.iter().position(|byte| *byte == 0) {
                let message: Vec<u8> = self.buffer.drain(..=end).collect();
                let text =
                    String::from_utf8(message[..message.len() - 1].to_vec()).map_err(|error| {
                        ApiError::Other(format!("browser returned invalid session data: {error}"))
                    })?;
                return Ok(Some(text));
            }
            let mut chunk = [0_u8; 4096];
            let read = self.receiver.read(&mut chunk).await.map_err(|error| {
                ApiError::Other(format!("browser session channel failed: {error}"))
            })?;
            if read == 0 {
                return Ok(None);
            }
            self.buffer.extend_from_slice(&chunk[..read]);
        }
    }
}

/// Launches `browser` with fds 3 and 4 wired to a fresh pair of OS pipes so
/// it can speak `--remote-debugging-pipe` CDP, and returns the parent's ends
/// as a `CdpPipe`. Unlike `--remote-debugging-port`, this never opens a
/// socket, so no other local process can reach the sign-in session.
#[cfg(unix)]
fn spawn_browser_with_cdp_pipe(
    browser: &Path,
    arguments: impl IntoIterator<Item = String>,
) -> Result<(Child, CdpPipe), ApiError> {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

    let pipe_error = |error: std::io::Error| {
        ApiError::Other(format!(
            "failed to create the browser sign-in pipe: {error}"
        ))
    };
    // The browser reads commands on its fd 3; the parent keeps the write end.
    let (command_read, command_write) = std::io::pipe().map_err(pipe_error)?;
    // The browser writes responses and events on its fd 4; the parent keeps
    // the read end.
    let (event_read, event_write) = std::io::pipe().map_err(pipe_error)?;

    let command_read_fd = command_read.as_raw_fd();
    let event_write_fd = event_write.as_raw_fd();

    let mut command = std::process::Command::new(browser);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: this closure runs in the forked child between fork and exec,
    // and calls only fcntl, dup2 and close on file descriptors this process
    // owns, all async-signal-safe.
    unsafe {
        command.pre_exec(move || {
            // Both ends are first copied above fd 4, so neither dup2 below can
            // overwrite the other's source, and every copy lacks the
            // close-on-exec flag the pipe ends were created with. dup2 onto a
            // descriptor it already occupies would keep that flag and close
            // the channel at exec.
            let command_read = libc::fcntl(command_read_fd, libc::F_DUPFD, 5);
            let event_write = libc::fcntl(event_write_fd, libc::F_DUPFD, 5);
            if command_read < 0
                || event_write < 0
                || libc::dup2(command_read, 3) < 0
                || libc::dup2(event_write, 4) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(command_read);
            libc::close(event_write);
            Ok(())
        });
    }
    let child = command.spawn().map_err(|error| {
        ApiError::Other(format!(
            "failed to start browser {}: {error}",
            browser.display()
        ))
    })?;

    // The child now holds its own copies of the read and write ends at fds 3
    // and 4; the parent only needs the other two ends to talk to it.
    drop(command_read);
    drop(event_write);
    let pipe = CdpPipe::new(command_write, event_read)?;
    Ok((child, pipe))
}

/// Chromium's CDP over `spawn_browser_with_cdp_pipe`'s pipe transport.
#[cfg(unix)]
async fn wait_for_cdp_pipe_session(
    pipe: CdpPipe,
    site_url: &str,
    process: Option<&mut NativeBrowser>,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    let mut process = process;
    let mut probe = CdpProbe {
        channel: pipe,
        id: 0,
    };
    let session =
        wait_for_browser_session(&mut probe, site_url, process.as_deref_mut(), progress).await;
    probe.close(process).await;
    session
}

#[cfg(test)]
async fn native_browser_cookie(site_url: &str) -> Result<BrowserSession, ApiError> {
    let mut callback = |_| {};
    let mut progress = ProgressReporter {
        callback: &mut callback,
        reported: HashSet::new(),
    };
    let browser = find_native_browser(std::env::var_os("SERVICENOW_BROWSER").as_deref())?;
    native_browser_cookie_with_progress(site_url, browser, browser_profile_setting(), &mut progress)
        .await
}

fn executable_name(browser: &Path) -> String {
    browser
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

fn is_firefox(browser: &Path) -> bool {
    executable_name(browser).contains("firefox")
}

fn private_browsing_argument(browser: &Path) -> &'static str {
    let executable = executable_name(browser);
    if executable.contains("msedge") || executable.contains("microsoft-edge") {
        "--inprivate"
    } else {
        "--incognito"
    }
}

struct NativeBrowser {
    child: Child,
    profile: ProfileDir,
}

impl NativeBrowser {
    fn ensure_running(&mut self) -> Result<(), ApiError> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(ApiError::Other(format!(
                "browser closed before ServiceNow sign-in completed ({status})"
            ))),
            Err(error) => Err(ApiError::Other(format!(
                "failed to inspect browser process: {error}"
            ))),
        }
    }

    /// Waits up to `limit` for the browser to exit; true once it has.
    async fn wait_for_exit(&mut self, limit: Duration) -> bool {
        let started = Instant::now();
        loop {
            if !matches!(self.child.try_wait(), Ok(None)) {
                return true;
            }
            if started.elapsed() >= limit {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Replaces a failed sign-in's error with the reason when the browser
    /// exited because another browser already holds the kept profile.
    async fn explain_failure(&mut self, error: ApiError) -> ApiError {
        if !matches!(self.profile, ProfileDir::Persistent(_)) {
            return error;
        }
        if self.wait_for_exit(BROWSER_EXIT_TIMEOUT).await && self.profile.held() {
            return profile_in_use(self.profile.path());
        }
        error
    }
}

/// How long a browser gets to exit after it is asked to close, before it is
/// killed.
const BROWSER_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

/// The same for a browser closing a kept profile, which it saves first: that
/// can take several seconds, and killing it part-way loses the cookies the
/// profile is kept for.
const KEPT_PROFILE_EXIT_TIMEOUT: Duration = Duration::from_secs(30);

impl Drop for NativeBrowser {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Discovers Chromium's loopback CDP WebSocket endpoint from the
/// `DevToolsActivePort` file `--remote-debugging-port=0` writes into the
/// profile directory. Only used on non-Unix platforms; Unix uses
/// `spawn_browser_with_cdp_pipe` instead, which never opens a TCP port.
///
/// `previous` is what the file held before the launch: a file left by an
/// earlier run, or by another browser still running on a kept profile, names
/// that browser's endpoint. Every browser start writes a new endpoint path, so
/// the file is ours once its contents differ. File times would not do: they
/// come from a clock that can trail the one the launch is timed with. The
/// browser is checked to be running first, so a file another browser writes
/// after ours has exited is never taken.
#[cfg(not(unix))]
async fn wait_for_debugger(
    process: &mut NativeBrowser,
    previous: Option<&str>,
) -> Result<String, ApiError> {
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let started = Instant::now();
    loop {
        process.ensure_running()?;
        let active_port = process.profile.path().join(DEVTOOLS_ACTIVE_PORT);
        if let Ok(active_port) = std::fs::read_to_string(&active_port)
            && previous != Some(active_port.as_str())
            && let Some(port) = active_port.lines().next()
            && port.parse::<u16>().is_ok()
        {
            let endpoint = format!("http://127.0.0.1:{port}/json/version");
            if let Ok(response) = http.get(&endpoint).send().await
                && let Ok(document) = response.json::<Value>().await
                && let Some(url) = document.get("webSocketDebuggerUrl").and_then(Value::as_str)
            {
                return Ok(url.into());
            }
        }
        if started.elapsed() >= BROWSER_START_TIMEOUT {
            return Err(ApiError::Other(
                "browser started but its private sign-in channel did not become available; set SERVICENOW_BROWSER to Chrome, Edge, Chromium, or Firefox"
                    .into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn wait_for_bidi_socket(process: &mut NativeBrowser) -> Result<BrowserSocket, ApiError> {
    let started = Instant::now();
    loop {
        process.ensure_running()?;
        if let Ok(server) =
            std::fs::read_to_string(process.profile.path().join("WebDriverBiDiServer.json"))
            && let Ok(server) = serde_json::from_str::<Value>(&server)
            && let Some(port) = server
                .get("ws_port")
                .and_then(Value::as_u64)
                .and_then(|port| u16::try_from(port).ok())
            && let Ok((socket, _)) = connect_async(format!("ws://127.0.0.1:{port}/session")).await
        {
            return Ok(socket);
        }
        if started.elapsed() >= BROWSER_START_TIMEOUT {
            return Err(ApiError::Other(
                "Firefox started but its WebDriver BiDi sign-in channel did not become available; update Firefox or set SERVICENOW_BROWSER to Chrome, Edge, or Chromium"
                    .into(),
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

type BrowserSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

/// A duplex channel exchanging whole JSON-RPC-shaped protocol messages,
/// independent of the transport underneath: a loopback WebSocket for
/// WebDriver BiDi and, on non-Unix platforms, CDP; or Chromium's
/// NUL-terminated pipe transport for CDP on Unix.
trait ProtocolChannel {
    async fn send_text(&mut self, text: String) -> Result<(), ApiError>;

    /// The next inbound protocol message, or `None` once the browser closed
    /// its half of the channel.
    async fn recv_text(&mut self) -> Result<Option<String>, ApiError>;
}

impl ProtocolChannel for BrowserSocket {
    async fn send_text(&mut self, text: String) -> Result<(), ApiError> {
        self.send(Message::Text(text.into()))
            .await
            .map_err(|error| ApiError::Other(format!("failed to query browser session: {error}")))
    }

    async fn recv_text(&mut self) -> Result<Option<String>, ApiError> {
        while let Some(message) = self.next().await {
            let message = message.map_err(|error| {
                ApiError::Other(format!("browser session channel failed: {error}"))
            })?;
            match message {
                Message::Text(text) => return Ok(Some(text.to_string())),
                Message::Ping(data) => {
                    self.send(Message::Pong(data)).await.map_err(|error| {
                        ApiError::Other(format!("browser session channel failed: {error}"))
                    })?;
                }
                Message::Close(_) => return Ok(None),
                _ => {}
            }
        }
        Ok(None)
    }
}

/// Browser-protocol operations the sign-in loop needs from an open browser.
trait SessionProbe {
    type Page;

    /// Find a top-level page on the instance host and open it for inspection.
    async fn find_page(&mut self, host: &str) -> Result<Option<Self::Page>, ApiError>;

    /// Cookies in the CDP `Network.getCookies` result shape.
    async fn cookies(&mut self, page: &Self::Page, site_url: &str) -> Result<Value, ApiError>;

    async fn user_token(&mut self, page: &Self::Page) -> Result<Option<String>, ApiError>;

    async fn release(&mut self, page: Self::Page);
}

/// Chromium's CDP over a loopback WebSocket. Used directly on non-Unix
/// platforms, where the pipe transport is unavailable (see
/// `spawn_browser_with_cdp_pipe`), and exercised in tests on every platform
/// since the protocol logic in `CdpProbe` and `browser_command` is shared
/// with the pipe transport.
#[cfg(any(test, not(unix)))]
async fn wait_for_cdp_session(
    websocket_url: &str,
    site_url: &str,
    process: Option<&mut NativeBrowser>,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    let (socket, _) = connect_async(websocket_url)
        .await
        .map_err(|error| ApiError::Other(format!("failed to connect to browser: {error}")))?;
    let mut process = process;
    let mut probe = CdpProbe {
        channel: socket,
        id: 0,
    };
    let session =
        wait_for_browser_session(&mut probe, site_url, process.as_deref_mut(), progress).await;
    probe.close(process).await;
    session
}

async fn wait_for_browser_session<P: SessionProbe>(
    probe: &mut P,
    site_url: &str,
    mut process: Option<&mut NativeBrowser>,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    let origin = reqwest::Url::parse(site_url)
        .map_err(|error| ApiError::InvalidInput(format!("invalid instance URL: {error}")))?;
    let host = origin
        .host_str()
        .ok_or_else(|| ApiError::InvalidInput("instance URL has no hostname".into()))?;
    let is_https = origin.scheme() == "https";
    let started = Instant::now();
    let mut last_stage = "the authenticated ServiceNow page";
    progress.report(BrowserProgress::WaitingForServiceNowPage);

    loop {
        if let Some(process) = process.as_deref_mut() {
            process.ensure_running()?;
        }
        let Some(page) = probe.find_page(host).await? else {
            if started.elapsed() >= LOGIN_TIMEOUT {
                return Err(ApiError::Auth(browser_timeout_message(last_stage)));
            }
            tokio::time::sleep(SESSION_CHECK_INTERVAL).await;
            continue;
        };
        progress.report(BrowserProgress::ServiceNowPageDetected);
        last_stage = "ServiceNow session cookies";
        progress.report(BrowserProgress::ReadingSessionCookies);
        let completed_session: Result<Option<BrowserSession>, ApiError> = async {
            let cookies = probe.cookies(&page, site_url).await?;
            if let Some(cookie) = service_now_cookie_header(&cookies, host, is_https) {
                progress.report(BrowserProgress::SessionCookiesDetected);
                last_stage = "the ServiceNow user token (`g_ck` or `sysparm_ck`)";
                progress.report(BrowserProgress::ReadingUserToken);
                if let Some(user_token) = probe.user_token(&page).await? {
                    progress.report(BrowserProgress::UserTokenDetected);
                    last_stage = "ServiceNow REST session validation";
                    progress.report(BrowserProgress::ValidatingSession);
                    match validate_session(site_url, &cookie, &user_token).await? {
                        SessionValidation::Authenticated(cookie) => {
                            progress.report(BrowserProgress::SessionValidated);
                            return Ok(Some(BrowserSession { cookie, user_token }));
                        }
                        SessionValidation::Waiting(status) => {
                            progress.report(BrowserProgress::ValidationResponse(status));
                        }
                    }
                }
            }
            Ok(None)
        }
        .await;
        probe.release(page).await;
        if let Some(session) = completed_session? {
            return Ok(session);
        }
        if started.elapsed() >= LOGIN_TIMEOUT {
            return Err(ApiError::Auth(browser_timeout_message(last_stage)));
        }
        tokio::time::sleep(SESSION_CHECK_INTERVAL).await;
    }
}

fn browser_timeout_message(stage: &str) -> String {
    format!(
        "browser sign-in timed out after five minutes while waiting for {stage}; no credential was stored"
    )
}

struct CdpProbe<C> {
    channel: C,
    id: u64,
}

impl<C: ProtocolChannel> CdpProbe<C> {
    /// Asks the browser to close and waits for it to exit. A killed browser
    /// may not have written this sign-in's cookies to its profile yet, which
    /// loses the single sign-on session a kept profile exists to carry over.
    async fn close(mut self, process: Option<&mut NativeBrowser>) {
        let _ = tokio::time::timeout(
            BROWSER_EXIT_TIMEOUT,
            self.command("Browser.close", json!({}), None),
        )
        .await;
        drop(self);
        if let Some(process) = process {
            let limit = match process.profile {
                ProfileDir::Persistent(_) => KEPT_PROFILE_EXIT_TIMEOUT,
                ProfileDir::Throwaway(_) => BROWSER_EXIT_TIMEOUT,
            };
            process.wait_for_exit(limit).await;
        }
    }

    async fn command(
        &mut self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, ApiError> {
        self.id += 1;
        let mut request = json!({"id": self.id, "method": method, "params": params});
        if let Some(session_id) = session_id {
            request["sessionId"] = Value::String(session_id.into());
        }
        browser_command(&mut self.channel, self.id, request).await
    }
}

impl<C: ProtocolChannel> SessionProbe for CdpProbe<C> {
    /// The flattened CDP session attached to the ServiceNow page.
    type Page = String;

    async fn find_page(&mut self, host: &str) -> Result<Option<String>, ApiError> {
        let targets = self.command("Target.getTargets", json!({}), None).await?;
        let Some(target_id) = service_now_page_target(&targets, host) else {
            return Ok(None);
        };
        let attached = self
            .command(
                "Target.attachToTarget",
                json!({"targetId": target_id, "flatten": true}),
                None,
            )
            .await?;
        attached
            .pointer("/result/sessionId")
            .and_then(Value::as_str)
            .map(|session_id| Some(session_id.to_string()))
            .ok_or_else(|| {
                ApiError::Other("browser did not open the private ServiceNow page session".into())
            })
    }

    async fn cookies(&mut self, page: &String, site_url: &str) -> Result<Value, ApiError> {
        self.command(
            "Network.getCookies",
            json!({"urls": [format!("{site_url}/api/now/")]}),
            Some(page),
        )
        .await
    }

    async fn user_token(&mut self, page: &String) -> Result<Option<String>, ApiError> {
        let evaluated = self
            .command(
                "Runtime.evaluate",
                json!({
                    "expression": USER_TOKEN_EXPRESSION,
                    "returnByValue": true
                }),
                Some(page),
            )
            .await?;
        Ok(evaluated_user_token(&evaluated))
    }

    async fn release(&mut self, page: String) {
        let _ = self
            .command("Target.detachFromTarget", json!({"sessionId": page}), None)
            .await;
    }
}

struct BidiProbe {
    socket: BrowserSocket,
    id: u64,
}

impl BidiProbe {
    async fn start(socket: BrowserSocket) -> Result<Self, ApiError> {
        let mut probe = Self { socket, id: 0 };
        probe
            .command("session.new", json!({"capabilities": {}}))
            .await?;
        Ok(probe)
    }

    async fn command(&mut self, method: &str, params: Value) -> Result<Value, ApiError> {
        self.id += 1;
        let request = json!({"id": self.id, "method": method, "params": params});
        browser_command(&mut self.socket, self.id, request).await
    }

    async fn close(mut self) {
        let _ = self.command("browser.close", json!({})).await;
    }
}

impl SessionProbe for BidiProbe {
    /// The top-level browsing context showing the ServiceNow page.
    type Page = String;

    async fn find_page(&mut self, host: &str) -> Result<Option<String>, ApiError> {
        let tree = self.command("browsingContext.getTree", json!({})).await?;
        Ok(service_now_browsing_context(&tree, host))
    }

    async fn cookies(&mut self, page: &String, _site_url: &str) -> Result<Value, ApiError> {
        let response = self
            .command(
                "storage.getCookies",
                json!({"partition": {"type": "context", "context": page}}),
            )
            .await?;
        Ok(bidi_cookie_document(&response))
    }

    async fn user_token(&mut self, page: &String) -> Result<Option<String>, ApiError> {
        let evaluated = self
            .command(
                "script.evaluate",
                json!({
                    "expression": USER_TOKEN_EXPRESSION,
                    "target": {"context": page},
                    "awaitPromise": false,
                    "resultOwnership": "none"
                }),
            )
            .await?;
        Ok(evaluated_user_token(&evaluated))
    }

    async fn release(&mut self, _page: String) {}
}

fn service_now_page_target(document: &Value, host: &str) -> Option<String> {
    document
        .pointer("/result/targetInfos")?
        .as_array()?
        .iter()
        .find_map(|target| {
            let is_page = target.get("type").and_then(Value::as_str) == Some("page");
            let target_id = target.get("targetId").and_then(Value::as_str)?;
            let url = target.get("url").and_then(Value::as_str)?;
            (is_page && !target_id.is_empty() && url_has_host(url, host))
                .then(|| target_id.to_string())
        })
}

fn service_now_browsing_context(document: &Value, host: &str) -> Option<String> {
    document
        .pointer("/result/contexts")?
        .as_array()?
        .iter()
        .find_map(|context| {
            let id = context.get("context").and_then(Value::as_str)?;
            let url = context.get("url").and_then(Value::as_str)?;
            (!id.is_empty() && url_has_host(url, host)).then(|| id.to_string())
        })
}

fn url_has_host(url: &str, host: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(|value| value.eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

/// Map a WebDriver BiDi `storage.getCookies` reply onto the CDP cookie shape.
fn bidi_cookie_document(response: &Value) -> Value {
    let cookies = response
        .pointer("/result/cookies")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|cookie| {
            let value = cookie.get("value")?;
            if value.get("type").and_then(Value::as_str) != Some("string") {
                return None;
            }
            Some(json!({
                "name": cookie.get("name")?,
                "value": value.get("value")?,
                "domain": cookie.get("domain")?,
                "path": cookie.get("path").cloned().unwrap_or_else(|| json!("/")),
                "secure": cookie.get("secure").cloned().unwrap_or(Value::Bool(false)),
                "expires": cookie.get("expiry").cloned().unwrap_or_else(|| json!(-1)),
            }))
        })
        .collect::<Vec<_>>();
    json!({"result": {"cookies": cookies}})
}

/// CDP `Runtime.evaluate` and BiDi `script.evaluate` both place the returned
/// primitive at `result.result.value`.
fn evaluated_user_token(evaluated: &Value) -> Option<String> {
    evaluated
        .pointer("/result/result/value")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty() && HeaderValue::from_str(token).is_ok())
        .map(str::to_string)
}

/// How long the browser gets to answer one protocol command. A browser that
/// keeps running without serving its automation channel (Chrome refuses one on
/// its own default profile directory) would otherwise stall sign-in forever.
const BROWSER_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

async fn browser_command<C: ProtocolChannel>(
    channel: &mut C,
    id: u64,
    request: Value,
) -> Result<Value, ApiError> {
    let method = request["method"]
        .as_str()
        .unwrap_or("a command")
        .to_string();
    tokio::time::timeout(
        BROWSER_COMMAND_TIMEOUT,
        answer_browser_command(channel, id, request),
    )
    .await
    .unwrap_or_else(|_| {
        Err(ApiError::Other(format!(
            "the browser did not answer `{method}` within {} seconds; close it and sign in again, and if {BROWSER_PROFILE_ENV} is set, make sure it names a directory of its own rather than a browser's everyday profile",
            BROWSER_COMMAND_TIMEOUT.as_secs()
        )))
    })
}

async fn answer_browser_command<C: ProtocolChannel>(
    channel: &mut C,
    id: u64,
    request: Value,
) -> Result<Value, ApiError> {
    channel.send_text(request.to_string()).await?;
    while let Some(text) = channel.recv_text().await? {
        let value: Value = serde_json::from_str(&text).map_err(|error| {
            ApiError::Other(format!("browser returned invalid session data: {error}"))
        })?;
        if value.get("id").and_then(Value::as_u64) == Some(id) {
            if value.get("error").and_then(Value::as_str) == Some("unknown command") {
                return Err(ApiError::Other(format!(
                    "this browser version does not support `{}`, which browser sign-in needs; update the browser or set SERVICENOW_BROWSER to another installed browser",
                    request["method"].as_str().unwrap_or("a required command")
                )));
            }
            if let Some(error) = value.get("error") {
                let detail = match value.get("message").and_then(Value::as_str) {
                    Some(message) => format!("{error}: {message}"),
                    None => error.to_string(),
                };
                return Err(ApiError::Other(format!(
                    "browser rejected the session query: {detail}"
                )));
            }
            return Ok(value);
        }
    }
    Err(ApiError::Other("browser closed its sign-in channel".into()))
}

fn service_now_cookie_header(document: &Value, host: &str, is_https: bool) -> Option<String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let mut cookies = document
        .pointer("/result/cookies")?
        .as_array()?
        .iter()
        .filter_map(|cookie| {
            let name = cookie.get("name")?.as_str()?;
            let value = cookie.get("value")?.as_str()?;
            let domain = cookie.get("domain")?.as_str()?.trim_start_matches('.');
            let path = cookie.get("path").and_then(Value::as_str).unwrap_or("/");
            let secure = cookie
                .get("secure")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let expires = cookie
                .get("expires")
                .and_then(Value::as_f64)
                .unwrap_or(-1.0);
            let domain_matches = host.eq_ignore_ascii_case(domain)
                || host
                    .to_ascii_lowercase()
                    .ends_with(&format!(".{}", domain.to_ascii_lowercase()));
            let usable = !name.is_empty()
                && !name
                    .bytes()
                    .any(|byte| matches!(byte, b';' | b'=' | b'\r' | b'\n'))
                && !value
                    .bytes()
                    .any(|byte| matches!(byte, b';' | b'\r' | b'\n'))
                && domain_matches
                && "/api/now/".starts_with(path)
                && (!secure || is_https)
                && (expires <= 0.0 || expires > now);
            usable.then_some((path.len(), name, value))
        })
        .collect::<Vec<_>>();
    cookies.sort_by(|left, right| right.0.cmp(&left.0).then_with(|| left.1.cmp(right.1)));
    (!cookies.is_empty()).then(|| {
        cookies
            .into_iter()
            .map(|(_, name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    })
}

enum SessionValidation {
    Authenticated(String),
    Waiting(u16),
}

async fn validate_session(
    site_url: &str,
    cookie: &str,
    user_token: &str,
) -> Result<SessionValidation, ApiError> {
    let cookies = BrowserCookies::new(site_url, cookie)?;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .cookie_provider(cookies.provider())
        .build()?;
    for attempt in 0..2 {
        let response = http
            .get(format!("{site_url}/api/now/table/sys_user"))
            .query(&[
                ("sysparm_query", "sys_id=javascript:gs.getUserID()"),
                ("sysparm_fields", "sys_id,user_name,name"),
                ("sysparm_limit", "1"),
            ])
            .header("X-UserToken", user_token)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await?;
        if response.status().is_success() {
            let cookie = cookies.current_header().ok_or_else(|| {
                ApiError::Auth("browser-session validation removed every session cookie".into())
            })?;
            return Ok(SessionValidation::Authenticated(cookie));
        }
        let logged_in = response
            .headers()
            .get("x-is-logged-in")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("true"));
        let status = response.status().as_u16();
        let waiting = status == 401 || status == 403 && !logged_in || (300..=399).contains(&status);
        if attempt == 0 && waiting && cookies.refreshed_header().is_some() {
            continue;
        }
        return match status {
            status if waiting => Ok(SessionValidation::Waiting(status)),
            403 => Err(ApiError::Permission(
                "browser sign-in succeeded, but this account is not allowed to use the ServiceNow Table API"
                    .into(),
            )),
            status => Err(ApiError::Other(format!(
                "browser-session validation returned HTTP {status}"
            ))),
        };
    }
    unreachable!("browser session validation makes at most two attempts")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BrowserAlias {
    Auto,
    Chrome,
    Edge,
    Chromium,
    Firefox,
    WindowsChrome,
    WindowsEdge,
    WindowsChromium,
}

impl BrowserAlias {
    fn parse(value: &OsStr) -> Option<Self> {
        match value.to_str()?.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "chrome" => Some(Self::Chrome),
            "edge" => Some(Self::Edge),
            "chromium" => Some(Self::Chromium),
            "firefox" => Some(Self::Firefox),
            "windows-chrome" => Some(Self::WindowsChrome),
            "windows-edge" => Some(Self::WindowsEdge),
            "windows-chromium" => Some(Self::WindowsChromium),
            _ => None,
        }
    }

    fn native_variant(self) -> Option<Self> {
        match self {
            Self::Auto | Self::Chrome | Self::Edge | Self::Chromium | Self::Firefox => Some(self),
            Self::WindowsChrome | Self::WindowsEdge | Self::WindowsChromium => None,
        }
    }
}

enum BrowserBackend {
    Native(PathBuf),
    WindowsBridge(Option<OsString>),
}

fn select_browser_backend() -> Result<BrowserBackend, ApiError> {
    let preference = std::env::var_os("SERVICENOW_BROWSER");
    if cfg!(target_os = "windows") {
        return Ok(BrowserBackend::WindowsBridge(preference));
    }
    if !is_wsl() {
        return find_native_browser(preference.as_deref()).map(BrowserBackend::Native);
    }
    select_wsl_browser_backend(preference)
}

fn select_wsl_browser_backend(preference: Option<OsString>) -> Result<BrowserBackend, ApiError> {
    select_wsl_browser_backend_with(preference, find_native_browser)
}

fn select_wsl_browser_backend_with(
    preference: Option<OsString>,
    find_native: impl FnOnce(Option<&OsStr>) -> Result<PathBuf, ApiError>,
) -> Result<BrowserBackend, ApiError> {
    if preference
        .as_deref()
        .is_some_and(looks_like_windows_browser_preference)
    {
        return Ok(BrowserBackend::WindowsBridge(preference));
    }
    match find_native(preference.as_deref()) {
        Ok(browser) => Ok(BrowserBackend::Native(browser)),
        Err(_error)
            if preference.is_none()
                || preference
                    .as_deref()
                    .and_then(BrowserAlias::parse)
                    .is_some_and(|alias| alias != BrowserAlias::Firefox) =>
        {
            Ok(BrowserBackend::WindowsBridge(preference))
        }
        Err(error) => Err(error),
    }
}

fn find_native_browser(preference: Option<&OsStr>) -> Result<PathBuf, ApiError> {
    if let Some(preference) = preference {
        if let Some(alias) = BrowserAlias::parse(preference) {
            let Some(alias) = alias.native_variant() else {
                return Err(ApiError::InvalidInput(format!(
                    "SERVICENOW_BROWSER={} selects a Windows browser and can only be used on Windows or WSL",
                    preference.to_string_lossy()
                )));
            };
            return find_native_browser_alias(alias).ok_or_else(|| {
                ApiError::InvalidInput(format!(
                    "SERVICENOW_BROWSER={} was requested, but no matching browser is installed; use chrome, edge, chromium, firefox, windows-chrome, windows-edge, or an executable path",
                    preference.to_string_lossy()
                ))
            });
        }
        return resolve_program(Path::new(preference)).ok_or_else(|| {
            ApiError::InvalidInput(format!(
                "SERVICENOW_BROWSER does not identify an executable or friendly browser name: {}",
                Path::new(preference).display()
            ))
        });
    }

    default_browser_alias()
        .and_then(find_native_browser_alias)
        .or_else(|| find_native_browser_alias(BrowserAlias::Auto))
        .ok_or_else(|| {
            ApiError::InvalidInput(
                "browser sign-in needs Chrome, Edge, Chromium, or Firefox; install one or set SERVICENOW_BROWSER to chrome, edge, chromium, firefox, or an executable path"
                    .into(),
            )
        })
}

#[cfg(target_os = "linux")]
fn default_browser_alias() -> Option<BrowserAlias> {
    command_output("xdg-settings", &["get", "default-web-browser"])
        .and_then(|desktop_id| default_browser_from_desktop_id(&desktop_id))
}

#[cfg(target_os = "macos")]
fn default_browser_alias() -> Option<BrowserAlias> {
    command_output(
        "defaults",
        &[
            "read",
            "com.apple.LaunchServices/com.apple.launchservices.secure",
            "LSHandlers",
        ],
    )
    .and_then(|handlers| default_browser_from_launch_services(&handlers))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn default_browser_alias() -> Option<BrowserAlias> {
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn command_output(program: &str, arguments: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Map an XDG desktop entry such as `firefox_firefox.desktop` to a browser.
#[cfg(any(target_os = "linux", test))]
fn default_browser_from_desktop_id(desktop_id: &str) -> Option<BrowserAlias> {
    let desktop_id = desktop_id.trim().to_ascii_lowercase();
    if desktop_id.contains("firefox") {
        Some(BrowserAlias::Firefox)
    } else if desktop_id.contains("microsoft-edge") || desktop_id.contains("msedge") {
        Some(BrowserAlias::Edge)
    } else if desktop_id.contains("chromium") {
        Some(BrowserAlias::Chromium)
    } else if desktop_id.contains("google-chrome") {
        Some(BrowserAlias::Chrome)
    } else {
        None
    }
}

/// Find the `https` handler in the LaunchServices `LSHandlers` plist dump.
#[cfg(any(target_os = "macos", test))]
fn default_browser_from_launch_services(handlers: &str) -> Option<BrowserAlias> {
    let mut depth = 0_usize;
    let mut handles_https = false;
    let mut bundle_id = None;
    for line in handlers.lines().map(str::trim) {
        if depth == 2
            && let Some((key, value)) = line.strip_suffix(';').and_then(|line| line.split_once('='))
        {
            let value = value.trim().trim_matches('"');
            match key.trim() {
                "LSHandlerURLScheme" => handles_https = value.eq_ignore_ascii_case("https"),
                "LSHandlerRoleAll" => bundle_id = Some(value.to_ascii_lowercase()),
                _ => {}
            }
        }
        let closes = line.matches(['}', ')']).count();
        depth = (depth + line.matches(['{', '(']).count()).saturating_sub(closes);
        if depth == 1 && closes > 0 {
            if handles_https {
                return match bundle_id.as_deref()? {
                    "com.google.chrome" => Some(BrowserAlias::Chrome),
                    "com.microsoft.edgemac" => Some(BrowserAlias::Edge),
                    "org.chromium.chromium" => Some(BrowserAlias::Chromium),
                    "org.mozilla.firefox" => Some(BrowserAlias::Firefox),
                    _ => None,
                };
            }
            handles_https = false;
            bundle_id = None;
        }
    }
    None
}

fn find_native_browser_alias(alias: BrowserAlias) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    let absolute = [
        (
            BrowserAlias::Chrome,
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ),
        (
            BrowserAlias::Edge,
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
        ),
        (
            BrowserAlias::Chromium,
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ),
        (
            BrowserAlias::Firefox,
            "/Applications/Firefox.app/Contents/MacOS/firefox",
        ),
    ];
    #[cfg(not(target_os = "macos"))]
    let absolute: [(BrowserAlias, &str); 0] = [];
    for (kind, candidate) in absolute {
        if (matches!(alias, BrowserAlias::Auto) || alias == kind)
            && let Some(path) = resolve_program(Path::new(candidate))
        {
            return Some(path);
        }
    }

    let candidates: &[&str] = match alias {
        BrowserAlias::Auto => &[
            "google-chrome",
            "google-chrome-stable",
            "microsoft-edge",
            "microsoft-edge-stable",
            "chromium",
            "chromium-browser",
            "firefox",
            "firefox-esr",
        ],
        BrowserAlias::Chrome => &["google-chrome", "google-chrome-stable", "chrome"],
        BrowserAlias::Edge => &["microsoft-edge", "microsoft-edge-stable", "msedge"],
        BrowserAlias::Chromium => &["chromium", "chromium-browser"],
        BrowserAlias::Firefox => &["firefox", "firefox-esr"],
        BrowserAlias::WindowsChrome | BrowserAlias::WindowsEdge | BrowserAlias::WindowsChromium => {
            return None;
        }
    };
    candidates.iter().find_map(find_in_path)
}

fn resolve_program(candidate: &Path) -> Option<PathBuf> {
    if candidate.components().count() > 1 {
        candidate.is_file().then(|| candidate.to_path_buf())
    } else {
        find_in_path(candidate.as_os_str())
    }
}

fn find_in_path(candidate: impl AsRef<OsStr>) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|path| path.join(candidate.as_ref()))
            .find(|path| path.is_file())
    })
}

pub fn is_wsl() -> bool {
    cfg!(target_os = "linux")
        && (std::env::var_os("WSL_INTEROP").is_some()
            || std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .is_ok_and(|value| value.to_ascii_lowercase().contains("microsoft")))
}

fn looks_like_windows_browser_preference(preference: &OsStr) -> bool {
    if matches!(
        BrowserAlias::parse(preference),
        Some(
            BrowserAlias::WindowsChrome | BrowserAlias::WindowsEdge | BrowserAlias::WindowsChromium
        )
    ) {
        return true;
    }
    let value = preference.to_string_lossy();
    let bytes = value.as_bytes();
    value.to_ascii_lowercase().ends_with(".exe")
        || value.starts_with(r"\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'\\' | b'/'))
}

async fn windows_browser_cookie(
    site_url: &str,
    browser_override: Option<&OsStr>,
    progress: &mut ProgressReporter<'_>,
) -> Result<BrowserSession, ApiError> {
    let powershell = ["powershell.exe", "pwsh.exe"]
        .into_iter()
        .find_map(find_in_path)
        .ok_or_else(|| {
            ApiError::InvalidInput(
                "WSL browser sign-in needs Windows PowerShell interop; ensure powershell.exe is available on PATH"
                    .into(),
            )
        })?;
    let bridge = render_windows_bridge(site_url, browser_override);
    let mut child = tokio::process::Command::new(powershell)
        .args(POWERSHELL_ARGS)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| ApiError::Other(format!("failed to start PowerShell: {error}")))?;
    let mut stdin = child
        .stdin
        .take()
        .expect("PowerShell stdin was configured as piped");
    stdin.write_all(bridge.as_bytes()).await.map_err(|error| {
        ApiError::Other(format!(
            "failed to send browser bridge to PowerShell: {error}"
        ))
    })?;
    drop(stdin);
    let stdout = child
        .stdout
        .take()
        .expect("PowerShell stdout was configured as piped");
    let mut stderr = child
        .stderr
        .take()
        .expect("PowerShell stderr was configured as piped");
    let stderr_task = tokio::spawn(async move {
        let mut bytes = Vec::new();
        stderr.read_to_end(&mut bytes).await.map(|_| bytes)
    });
    let mut stdout = stdout;
    let mut stdout_bytes = Vec::new();
    loop {
        let mut chunk = [0_u8; 4096];
        let read = stdout
            .read(&mut chunk)
            .await
            .map_err(|error| ApiError::Other(format!("browser bridge failed: {error}")))?;
        if read == 0 {
            break;
        }
        stdout_bytes.extend_from_slice(&chunk[..read]);
        let decoded = decode_powershell_output(&stdout_bytes);
        for output_line in decoded.lines() {
            if let Some(stage) = powershell_progress(output_line) {
                progress.report(stage);
            }
        }
    }
    child
        .wait()
        .await
        .map_err(|error| ApiError::Other(format!("browser bridge failed: {error}")))?;
    let stderr = stderr_task
        .await
        .map_err(|error| ApiError::Other(format!("browser bridge failed: {error}")))?
        .map_err(|error| ApiError::Other(format!("browser bridge failed: {error}")))?;

    let stdout = decode_powershell_output(&stdout_bytes);
    if let Some(encoded) = stdout
        .lines()
        .find_map(|line| line.strip_prefix("SERVICENOW_RESULT:"))
    {
        return serde_json::from_str(encoded).map_err(|error| {
            ApiError::Other(format!("browser returned invalid session data: {error}"))
        });
    }
    if stdout.lines().any(|line| line == "SERVICENOW_FORBIDDEN") {
        return Err(ApiError::Permission(
            "browser sign-in succeeded, but this account is not allowed to use the ServiceNow Table API"
                .into(),
        ));
    }
    if let Some(detail) = powershell_bridge_error(&stdout) {
        return Err(ApiError::Other(format!("browser sign-in failed: {detail}")));
    }
    let detail = powershell_error_detail(&stderr);
    Err(ApiError::Other(if !detail.is_empty() {
        format!("browser sign-in failed: {detail}")
    } else if stdout.lines().any(|line| line == "SERVICENOW_BRIDGE_READY") {
        "browser sign-in ended before a ServiceNow session was returned; try again or set SERVICENOW_BROWSER to Windows Edge or Chrome"
            .into()
    } else {
        "Windows PowerShell exited before starting the browser sign-in bridge; ensure WSL Windows interop is enabled and try again"
            .into()
    }))
}

fn powershell_progress(line: &str) -> Option<BrowserProgress> {
    let stage = line.trim().strip_prefix("SERVICENOW_STAGE:")?;
    match stage {
        "starting-private-browser" => Some(BrowserProgress::StartingPrivateBrowser),
        "private-browser-opened" => Some(BrowserProgress::PrivateBrowserOpened),
        "waiting-browser-channel" => Some(BrowserProgress::WaitingForBrowserChannel),
        "browser-channel-ready" => Some(BrowserProgress::BrowserChannelReady),
        "waiting-servicenow-page" => Some(BrowserProgress::WaitingForServiceNowPage),
        "servicenow-page-detected" => Some(BrowserProgress::ServiceNowPageDetected),
        "reading-session-cookies" => Some(BrowserProgress::ReadingSessionCookies),
        "session-cookies-detected" => Some(BrowserProgress::SessionCookiesDetected),
        "reading-user-token" => Some(BrowserProgress::ReadingUserToken),
        "user-token-detected" => Some(BrowserProgress::UserTokenDetected),
        "validating-session" => Some(BrowserProgress::ValidatingSession),
        "session-validated" => Some(BrowserProgress::SessionValidated),
        value => value
            .strip_prefix("validation-http-")
            .and_then(|status| status.parse::<u16>().ok())
            .filter(|status| (100..=599).contains(status))
            .map(BrowserProgress::ValidationResponse),
    }
}

const POWERSHELL_STDIN_BOOTSTRAP: &str =
    "$script = [Console]::In.ReadToEnd(); & ([ScriptBlock]::Create($script))";
const POWERSHELL_ARGS: [&str; 7] = [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
    POWERSHELL_STDIN_BOOTSTRAP,
];

fn decode_powershell_output(bytes: &[u8]) -> String {
    let has_utf16_le_bom = bytes.starts_with(&[0xff, 0xfe]);
    let looks_like_utf16_le = bytes.len() >= 4
        && bytes
            .iter()
            .skip(1)
            .step_by(2)
            .filter(|byte| **byte == 0)
            .count()
            * 4
            >= bytes.len();
    if has_utf16_le_bom || looks_like_utf16_le {
        let start = usize::from(has_utf16_le_bom) * 2;
        let (pairs, _) = bytes[start..].as_chunks::<2>();
        let units = pairs
            .iter()
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<_>>();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

fn bounded_error_detail(detail: &str) -> String {
    detail.trim().chars().take(500).collect()
}

fn powershell_bridge_error(stdout: &str) -> Option<String> {
    stdout
        .lines()
        .find_map(|line| line.strip_prefix("SERVICENOW_ERROR:"))
        .map(|encoded| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .map(|detail| bounded_error_detail(&detail))
                .filter(|detail| !detail.is_empty())
                .unwrap_or_else(|| "the Windows browser bridge returned an unreadable error".into())
        })
}

fn powershell_error_detail(bytes: &[u8]) -> String {
    let output = decode_powershell_output(bytes);
    if !output.trim_start().starts_with("#< CLIXML") {
        return bounded_error_detail(&output);
    }

    let mut errors = Vec::new();
    let mut remaining = output.as_str();
    const ERROR_NODE: &str = "<S S=\"Error\"";
    while let Some(start) = remaining.find(ERROR_NODE) {
        remaining = &remaining[start + ERROR_NODE.len()..];
        let Some(content_start) = remaining.find('>') else {
            break;
        };
        remaining = &remaining[content_start + 1..];
        let Some(content_end) = remaining.find("</S>") else {
            break;
        };
        let error = decode_clixml_text(&remaining[..content_end]);
        if !error.trim().is_empty() {
            errors.push(error);
        }
        remaining = &remaining[content_end + 4..];
    }
    bounded_error_detail(&errors.join("\n"))
}

fn decode_clixml_text(value: &str) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    let mut decoded = String::with_capacity(value.len());
    let mut index = 0;
    while index < characters.len() {
        if index + 6 < characters.len()
            && characters[index] == '_'
            && characters[index + 1] == 'x'
            && characters[index + 6] == '_'
        {
            let hex = characters[index + 2..index + 6].iter().collect::<String>();
            if let Ok(codepoint) = u32::from_str_radix(&hex, 16)
                && let Some(character) = char::from_u32(codepoint)
            {
                decoded.push(character);
                index += 7;
                continue;
            }
        }
        decoded.push(characters[index]);
        index += 1;
    }
    decoded
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn powershell_hex(value: &[u8]) -> String {
    use std::fmt::Write as _;

    value.iter().fold(
        String::with_capacity(value.len() * 2),
        |mut encoded, byte| {
            write!(encoded, "{byte:02x}").expect("writing to a string cannot fail");
            encoded
        },
    )
}

fn render_windows_bridge(site_url: &str, browser: Option<&std::ffi::OsStr>) -> String {
    WINDOWS_BROWSER_BRIDGE
        .replacen("__INSTANCE_HEX__", &powershell_hex(site_url.as_bytes()), 1)
        .replacen(
            "__BROWSER_HEX__",
            &browser
                .map(|value| powershell_hex(value.to_string_lossy().as_bytes()))
                .unwrap_or_default(),
            1,
        )
        .replacen(
            "__USER_TOKEN_EXPRESSION_HEX__",
            &powershell_hex(USER_TOKEN_EXPRESSION.as_bytes()),
            1,
        )
}

const WINDOWS_BROWSER_BRIDGE: &str = r#"
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
Write-Output 'SERVICENOW_BRIDGE_READY'
$script:reportedStages = @{}
function Write-Stage {
    param([string]$Stage)
    if (-not $script:reportedStages.ContainsKey($Stage)) {
        $script:reportedStages[$Stage] = $true
        Write-Output ('SERVICENOW_STAGE:' + $Stage)
    }
}
function ConvertFrom-HexUtf8 {
    param([string]$Hex)
    if (-not $Hex) { return '' }
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($index = 0; $index -lt $bytes.Length; $index++) {
        $bytes[$index] = [Convert]::ToByte($Hex.Substring($index * 2, 2), 16)
    }
    return [Text.Encoding]::UTF8.GetString($bytes)
}
$instance = [Uri](ConvertFrom-HexUtf8 '__INSTANCE_HEX__')
$origin = $instance.GetLeftPart([UriPartial]::Authority)
$loginUrl = "$origin/nav_to.do?uri=incident_list.do"
$apiUrl = "$origin/api/now/table/sys_user?sysparm_query=sys_id%3Djavascript%3Ags.getUserID()&sysparm_fields=sys_id%2Cuser_name%2Cname&sysparm_limit=1"
$userTokenExpression = ConvertFrom-HexUtf8 '__USER_TOKEN_EXPRESSION_HEX__'
$browserPreference = ConvertFrom-HexUtf8 '__BROWSER_HEX__'
if (-not $browserPreference) { $browserPreference = $env:SERVICENOW_BROWSER }
function Test-RemoteDebuggingBlocked {
    param([string]$Kind)
    $policySubkey = if ($Kind -eq 'edge') {
        'SOFTWARE\Policies\Microsoft\Edge'
    } elseif ($Kind -eq 'chromium') {
        'SOFTWARE\Policies\Chromium'
    } else {
        'SOFTWARE\Policies\Google\Chrome'
    }
    foreach ($registryRoot in @('HKLM:', 'HKCU:')) {
        $policy = Get-ItemProperty -LiteralPath ($registryRoot + '\' + $policySubkey) -Name 'RemoteDebuggingAllowed' -ErrorAction SilentlyContinue
        if ($policy -and $policy.PSObject.Properties['RemoteDebuggingAllowed'] -and [int]$policy.RemoteDebuggingAllowed -eq 0) {
            return $true
        }
    }
    return $false
}
function Get-DefaultBrowserKind {
    $choice = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice' -Name 'ProgId' -ErrorAction SilentlyContinue
    if (-not $choice) { return $null }
    $progId = [string]$choice.ProgId
    if ($progId -match '^MSEdgeHTM') { return 'edge' }
    if ($progId -match '^ChromeHTML') { return 'chrome' }
    if ($progId -match '^Chromium') { return 'chromium' }
    return $null
}
$browser = $null
$browserKind = $null
$browserName = $null
$remoteDebuggingBlocked = $false
if ($browserPreference -and (Test-Path -LiteralPath $browserPreference)) {
    $browser = $browserPreference
    if ($browser -match '(?i)firefox') {
        throw 'Firefox browser sign-in uses WebDriver BiDi and is only supported for Firefox installed on Linux, macOS, or inside WSL. Set SERVICENOW_BROWSER to edge or chrome.'
    } elseif ($browser -match '(?i)edge') {
        $browserKind = 'edge'
        $browserName = 'Microsoft Edge'
    } elseif ($browser -match '(?i)chromium') {
        $browserKind = 'chromium'
        $browserName = 'Chromium'
    } else {
        $browserKind = 'chrome'
        $browserName = 'Google Chrome'
    }
    $remoteDebuggingBlocked = Test-RemoteDebuggingBlocked $browserKind
}
if (-not $browser) {
    $requestedBrowser = if ($browserPreference) { $browserPreference.Trim().ToLowerInvariant() } else { 'auto' }
    switch -Regex ($requestedBrowser) {
        '^(auto)?$' { $candidateKinds = @('edge', 'chrome', 'chromium'); break }
        '^(edge|msedge|microsoft-edge|windows-edge)$' { $candidateKinds = @('edge'); break }
        '^(chrome|google-chrome|windows-chrome)$' { $candidateKinds = @('chrome'); break }
        '^(chromium|windows-chromium)$' { $candidateKinds = @('chromium'); break }
        '^firefox$' { throw 'Firefox browser sign-in uses WebDriver BiDi and is only supported for Firefox installed on Linux, macOS, or inside WSL. Set SERVICENOW_BROWSER to edge or chrome.' }
        default { throw "SERVICENOW_BROWSER '$browserPreference' is not a Windows browser path or friendly name. Use chrome, edge, chromium, windows-chrome, or windows-edge." }
    }
    if ($candidateKinds.Count -gt 1) {
        $defaultKind = Get-DefaultBrowserKind
        if ($defaultKind) {
            $candidateKinds = @($defaultKind) + @($candidateKinds | Where-Object { $_ -ne $defaultKind })
        }
    }
    $candidates = foreach ($kind in $candidateKinds) {
        if ($kind -eq 'edge') {
            [PSCustomObject]@{ Path = "$env:PROGRAMFILES\Microsoft\Edge\Application\msedge.exe"; Kind = 'edge'; Name = 'Microsoft Edge' }
            [PSCustomObject]@{ Path = "${env:PROGRAMFILES(X86)}\Microsoft\Edge\Application\msedge.exe"; Kind = 'edge'; Name = 'Microsoft Edge' }
            [PSCustomObject]@{ Path = "$env:LOCALAPPDATA\Microsoft\Edge\Application\msedge.exe"; Kind = 'edge'; Name = 'Microsoft Edge' }
        } elseif ($kind -eq 'chrome') {
            [PSCustomObject]@{ Path = "$env:PROGRAMFILES\Google\Chrome\Application\chrome.exe"; Kind = 'chrome'; Name = 'Google Chrome' }
            [PSCustomObject]@{ Path = "${env:PROGRAMFILES(X86)}\Google\Chrome\Application\chrome.exe"; Kind = 'chrome'; Name = 'Google Chrome' }
            [PSCustomObject]@{ Path = "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"; Kind = 'chrome'; Name = 'Google Chrome' }
        } else {
            [PSCustomObject]@{ Path = "$env:PROGRAMFILES\Chromium\Application\chrome.exe"; Kind = 'chromium'; Name = 'Chromium' }
            [PSCustomObject]@{ Path = "${env:PROGRAMFILES(X86)}\Chromium\Application\chrome.exe"; Kind = 'chromium'; Name = 'Chromium' }
            [PSCustomObject]@{ Path = "$env:LOCALAPPDATA\Chromium\Application\chrome.exe"; Kind = 'chromium'; Name = 'Chromium' }
        }
    }
    # Auto mode moves past browsers whose remote debugging is disabled by policy.
    foreach ($candidate in @($candidates | Where-Object { $_.Path -and (Test-Path -LiteralPath $_.Path) })) {
        if (Test-RemoteDebuggingBlocked $candidate.Kind) {
            if (-not $remoteDebuggingBlocked) { $browserName = $candidate.Name }
            $remoteDebuggingBlocked = $true
            continue
        }
        $browser = $candidate.Path
        $browserKind = $candidate.Kind
        $browserName = $candidate.Name
        $remoteDebuggingBlocked = $false
        break
    }
}
if ($remoteDebuggingBlocked) {
    throw "$browserName browser sign-in is blocked by the managed RemoteDebuggingAllowed policy. Install Chrome, Edge, Chromium, or Firefox inside WSL, or set SERVICENOW_BROWSER to another installed browser."
}
if (-not $browser) { throw 'Chrome, Edge, or Chromium was not found on Windows. Set SERVICENOW_BROWSER to chrome, edge, chromium, or a Windows executable path.' }

$profile = Join-Path $env:TEMP ("servicenow-cli-browser-" + [Guid]::NewGuid().ToString('N'))
$process = $null
$socket = $null
$bridgeExitCode = 0
$requestId = 0
function Invoke-CdpCommand {
    param($Socket, [ref]$RequestId, [string]$Method, $Params, [string]$SessionId)
    $RequestId.Value++
    $requestObject = @{ id = $RequestId.Value; method = $Method; params = $Params }
    if ($SessionId) { $requestObject.sessionId = $SessionId }
    $request = $requestObject | ConvertTo-Json -Compress -Depth 6
    $requestBytes = [Text.Encoding]::UTF8.GetBytes($request)
    $Socket.SendAsync([ArraySegment[byte]]::new($requestBytes), [Net.WebSockets.WebSocketMessageType]::Text, $true, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
    while ($true) {
        $stream = [IO.MemoryStream]::new()
        do {
            $buffer = New-Object byte[] 65536
            $result = $Socket.ReceiveAsync([ArraySegment[byte]]::new($buffer), [Threading.CancellationToken]::None).GetAwaiter().GetResult()
            if ($result.MessageType -eq [Net.WebSockets.WebSocketMessageType]::Close) { throw 'The private browser sign-in channel closed.' }
            $stream.Write($buffer, 0, $result.Count)
        } while (-not $result.EndOfMessage)
        $candidate = [Text.Encoding]::UTF8.GetString($stream.ToArray()) | ConvertFrom-Json
        if ($candidate.id -eq $RequestId.Value) {
            if ($candidate.error) { throw "Browser rejected ${Method}: $($candidate.error.message)" }
            return $candidate
        }
    }
}
try {
    $portProbe = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    try {
        $portProbe.Start()
        $debugPort = ([Net.IPEndPoint]$portProbe.LocalEndpoint).Port
    } finally {
        $portProbe.Stop()
    }
    $quotedProfile = '"' + $profile + '"'
    $quotedUrl = '"' + $loginUrl + '"'
    $privateMode = if ($browserKind -eq 'edge') { '--inprivate' } else { '--incognito' }
    $arguments = "--remote-debugging-port=$debugPort --remote-debugging-address=127.0.0.1 --user-data-dir=$quotedProfile --no-first-run --no-default-browser-check --disable-sync $privateMode --new-window $quotedUrl"
    Write-Stage 'starting-private-browser'
    $process = Start-Process -FilePath $browser -ArgumentList $arguments -PassThru
    Write-Stage 'private-browser-opened'
    Write-Stage 'waiting-browser-channel'
    $channelDeadline = [DateTime]::UtcNow.AddSeconds(20)
    $version = $null
    while (-not $version -and [DateTime]::UtcNow -lt $channelDeadline) {
        if ($process.HasExited) { throw "Browser closed before sign-in completed ($($process.ExitCode))." }
        try {
            # The DevTools endpoint is on loopback and must never go through a
            # configured proxy: PowerShell 7 sends even 127.0.0.1 to HTTP_PROXY.
            $request = [Net.WebRequest]::Create("http://127.0.0.1:$debugPort/json/version")
            $request.Proxy = $null
            $request.Timeout = 2000
            $response = $request.GetResponse()
            try {
                $reader = [IO.StreamReader]::new($response.GetResponseStream())
                $version = $reader.ReadToEnd() | ConvertFrom-Json
            } finally { $response.Dispose() }
        } catch {}
        if (-not $version) { Start-Sleep -Milliseconds 200 }
    }
    if (-not $version.webSocketDebuggerUrl) {
        throw 'The private browser opened, but its localhost sign-in channel did not become available within 20 seconds. Edge or Chrome may have ignored its isolated debugging options, or an enterprise browser policy may block browser automation. Set SERVICENOW_BROWSER to the other Windows browser and retry with --verbose.'
    }

    Write-Stage 'browser-channel-ready'
    $socket = [Net.WebSockets.ClientWebSocket]::new()
    $socket.Options.Proxy = $null
    $socket.ConnectAsync([Uri]$version.webSocketDebuggerUrl, [Threading.CancellationToken]::None).GetAwaiter().GetResult()
    $deadline = [DateTime]::UtcNow.AddMinutes(5)
    $lastStage = 'the authenticated ServiceNow page'
    Write-Stage 'waiting-servicenow-page'
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($process.HasExited) { throw "Browser closed before sign-in completed ($($process.ExitCode))." }
        $targets = Invoke-CdpCommand $socket ([ref]$requestId) 'Target.getTargets' @{} $null
        $target = $targets.result.targetInfos | Where-Object {
            $_.type -eq 'page' -and ($_.url -eq $origin -or $_.url.StartsWith($origin + '/'))
        } | Select-Object -First 1
        if (-not $target) {
            Start-Sleep -Milliseconds 750
            continue
        }
        Write-Stage 'servicenow-page-detected'
        $lastStage = 'ServiceNow session cookies'
        Write-Stage 'reading-session-cookies'
        $attached = Invoke-CdpCommand $socket ([ref]$requestId) 'Target.attachToTarget' @{ targetId = $target.targetId; flatten = $true } $null
        $sessionId = $attached.result.sessionId
        try {
            $document = Invoke-CdpCommand $socket ([ref]$requestId) 'Network.getCookies' @{ urls = @("$origin/api/now/") } $sessionId
            $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            $cookies = @($document.result.cookies | Where-Object {
                $nameIsSafe = $_.name -and $_.name -notmatch '[;=\r\n]'
                $valueIsSafe = $_.value -notmatch '[;\r\n]'
                $domain = $_.domain.TrimStart('.').ToLowerInvariant()
                $hostMatches = $instance.Host.ToLowerInvariant() -eq $domain -or $instance.Host.ToLowerInvariant().EndsWith('.' + $domain)
                $cookiePath = if ($_.path) { $_.path } else { '/' }
                $pathMatches = '/api/now/'.StartsWith($cookiePath)
                $notExpired = $_.expires -le 0 -or $_.expires -gt $now
                $nameIsSafe -and $valueIsSafe -and $hostMatches -and $pathMatches -and $notExpired -and (-not $_.secure -or $instance.Scheme -eq 'https')
            } | Sort-Object { $_.path.Length } -Descending)
            if ($cookies.Count -gt 0) {
                Write-Stage 'session-cookies-detected'
                $cookieHeader = ($cookies | ForEach-Object { "$($_.name)=$($_.value)" }) -join '; '
                $webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
                foreach ($sourceCookie in $cookies) {
                    $cookiePath = if ($sourceCookie.path) { $sourceCookie.path } else { '/' }
                    $sessionCookie = [Net.Cookie]::new($sourceCookie.name, $sourceCookie.value, $cookiePath, $instance.Host)
                    $webSession.Cookies.Add($instance, $sessionCookie)
                }
                $lastStage = 'the ServiceNow user token (g_ck or sysparm_ck)'
                Write-Stage 'reading-user-token'
                $evaluated = Invoke-CdpCommand $socket ([ref]$requestId) 'Runtime.evaluate' @{ expression = $userTokenExpression; returnByValue = $true } $sessionId
                $userToken = $evaluated.result.result.value
                if ($userToken -and $userToken -notmatch '[\r\n]') {
                    Write-Stage 'user-token-detected'
                    $lastStage = 'ServiceNow REST session validation'
                    Write-Stage 'validating-session'
                    try {
                        $response = Invoke-WebRequest -UseBasicParsing -Uri $apiUrl -WebSession $webSession -Headers @{ 'X-UserToken' = $userToken; Accept = 'application/json' } -MaximumRedirection 0 -TimeoutSec 10
                        if ($response.StatusCode -ge 200 -and $response.StatusCode -lt 300) {
                            $cookieHeader = $webSession.Cookies.GetCookieHeader([Uri]$apiUrl)
                            if (-not $cookieHeader) { throw 'ServiceNow validation removed every session cookie.' }
                            Write-Stage 'session-validated'
                            $session = @{ cookie = $cookieHeader; user_token = $userToken }
                            Write-Output ('SERVICENOW_RESULT:' + ($session | ConvertTo-Json -Compress))
                            exit 0
                        }
                    } catch {
                        $status = 0
                        $loggedIn = $false
                        if ($_.Exception.Response) {
                            $status = [int]$_.Exception.Response.StatusCode
                            $loggedIn = $_.Exception.Response.Headers['X-Is-Logged-In'] -eq 'true'
                            $lastStage = "ServiceNow REST session validation (HTTP $status)"
                            Write-Stage ("validation-http-" + $status)
                        }
                        if ($status -eq 403 -and $loggedIn) {
                            Write-Output 'SERVICENOW_FORBIDDEN'
                            exit 3
                        }
                        if ($status -ne 401 -and $status -ne 403 -and ($status -lt 300 -or $status -ge 400)) { throw }
                    }
                }
            }
        } finally {
            if ($sessionId) { try { Invoke-CdpCommand $socket ([ref]$requestId) 'Target.detachFromTarget' @{ sessionId = $sessionId } $null | Out-Null } catch {} }
        }
        Start-Sleep -Milliseconds 750
    }
    throw "Browser sign-in timed out after five minutes while waiting for $lastStage; no credential was stored."
} catch {
    $message = $_.Exception.Message
    if (-not $message) { $message = [string]$_ }
    $errorBytes = [Text.Encoding]::UTF8.GetBytes($message)
    Write-Output ('SERVICENOW_ERROR:' + [Convert]::ToBase64String($errorBytes))
    $bridgeExitCode = 1
} finally {
    if ($socket) {
        try { Invoke-CdpCommand $socket ([ref]$requestId) 'Browser.close' @{} $null | Out-Null } catch {}
        try { $socket.Dispose() } catch {}
    }
    if ($process -and -not $process.HasExited) { try { Stop-Process -Id $process.Id -Force } catch {} }
    if (Test-Path -LiteralPath $profile) { try { Remove-Item -LiteralPath $profile -Recurse -Force } catch {} }
}
if ($bridgeExitCode -ne 0) { exit $bridgeExitCode }
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::accept_async;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[tokio::test]
    async fn signed_in_session_refused_by_the_table_api_is_a_permission_error() {
        let instance = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .respond_with(ResponseTemplate::new(403).insert_header("X-Is-Logged-In", "true"))
            .mount(&instance)
            .await;

        let Err(error) = validate_session(&instance.uri(), "glide_user_route=abc", "token").await
        else {
            panic!("a 403 from a signed-in session must not validate");
        };
        assert!(
            matches!(error, ApiError::Permission(ref message) if message.contains("not allowed to use the ServiceNow Table API")),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn throwaway_profile_directories_are_private_to_the_current_user() {
        use std::os::unix::fs::PermissionsExt;

        let profile = throwaway_profile_builder().tempdir().unwrap();
        let mode = std::fs::metadata(profile.path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o700,
            "a browser sign-in profile must not be readable by other local accounts"
        );
    }

    /// A directory only the current user can reach, as a kept profile must be.
    fn private_directory(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        #[cfg(not(unix))]
        std::fs::create_dir(path).unwrap();
    }

    #[test]
    fn kept_profiles_open_a_normal_window_and_throwaway_profiles_a_private_one() {
        let chrome = Path::new("/opt/google/chrome/chrome");
        let parent = tempfile::tempdir().unwrap();
        let kept = parent.path().join("kept");
        private_directory(&kept);
        let kept = ProfileDir::persistent(&kept).unwrap();
        let throwaway = ProfileDir::Throwaway(throwaway_profile_builder().tempdir().unwrap());

        let kept_arguments = chromium_arguments(
            chrome,
            &kept,
            ["--remote-debugging-pipe".into()],
            "https://x.test",
        );
        assert!(kept_arguments.contains(&format!("--user-data-dir={}", kept.path().display())));
        assert!(
            !kept_arguments
                .iter()
                .any(|argument| argument == "--incognito"),
            "a private window never writes its cookies to the kept profile: {kept_arguments:?}"
        );
        let throwaway_arguments = chromium_arguments(
            chrome,
            &throwaway,
            ["--remote-debugging-pipe".into()],
            "https://x.test",
        );
        assert!(
            throwaway_arguments
                .iter()
                .any(|argument| argument == "--incognito")
        );
        assert_eq!(kept_arguments.last(), throwaway_arguments.last());
    }

    #[cfg(unix)]
    #[test]
    fn missing_kept_profile_is_created_private_to_the_current_user() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("nested/sso-browser");
        let profile = ProfileDir::persistent(&directory).unwrap();
        assert_eq!(profile.path(), directory);
        let mode = std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn kept_profile_other_users_can_reach_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("shared");
        std::fs::create_dir(&directory).unwrap();
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o750)).unwrap();
        let Err(error) = ProfileDir::persistent(&directory) else {
            panic!("a profile other users can read must be refused");
        };
        assert!(
            matches!(error, ApiError::InvalidInput(ref message) if message.contains("accessible to other users (mode 750)") && message.contains("chmod 700")),
            "{error:?}"
        );
    }

    #[test]
    fn kept_profile_that_is_a_file_is_refused() {
        let parent = tempfile::tempdir().unwrap();
        let file = parent.path().join("profile");
        std::fs::write(&file, "").unwrap();
        let Err(error) = ProfileDir::persistent(&file) else {
            panic!("a file cannot be a browser profile");
        };
        assert!(
            matches!(error, ApiError::InvalidInput(ref message) if message.contains("is not a directory")),
            "{error:?}"
        );
    }

    #[test]
    fn kept_profile_leaves_another_browsers_debugging_endpoint_alone() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("kept");
        private_directory(&directory);
        let endpoint = directory.join("DevToolsActivePort");
        std::fs::write(&endpoint, "9222\n/devtools/browser/live\n").unwrap();

        ProfileDir::persistent(&directory).unwrap();

        assert_eq!(
            std::fs::read_to_string(&endpoint).unwrap(),
            "9222\n/devtools/browser/live\n",
            "another tool's browser may be using the profile and its endpoint"
        );
    }

    #[cfg(unix)]
    #[test]
    fn kept_profile_owned_by_another_user_is_refused() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let Err(error) = ProfileDir::persistent(Path::new("/")) else {
            panic!("a directory another user owns must be refused");
        };
        assert!(
            matches!(error, ApiError::InvalidInput(ref message) if message.contains("is owned by another user")),
            "{error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn kept_profile_path_that_is_not_utf8_is_refused() {
        use std::os::unix::ffi::OsStrExt;

        let parent = tempfile::tempdir().unwrap();
        let directory = parent
            .path()
            .join(std::ffi::OsStr::from_bytes(b"kept-\xff"));
        let Err(error) = ProfileDir::persistent(&directory) else {
            panic!("a path the browser command line cannot carry must be refused");
        };
        assert!(
            matches!(error, ApiError::InvalidInput(ref message) if message.contains("not valid UTF-8")),
            "{error:?}"
        );
        assert!(!directory.exists());
    }

    #[tokio::test(start_paused = true)]
    async fn a_browser_that_stops_answering_fails_instead_of_hanging() {
        struct Silent;
        impl ProtocolChannel for Silent {
            async fn send_text(&mut self, _text: String) -> Result<(), ApiError> {
                Ok(())
            }
            async fn recv_text(&mut self) -> Result<Option<String>, ApiError> {
                std::future::pending().await
            }
        }
        let mut probe = CdpProbe {
            channel: Silent,
            id: 0,
        };
        let Err(error) = probe.command("Target.getTargets", json!({}), None).await else {
            panic!("a silent browser cannot answer");
        };
        assert!(
            error
                .to_string()
                .contains("did not answer `Target.getTargets`"),
            "{error:?}"
        );
    }

    #[tokio::test]
    async fn firefox_refuses_a_kept_profile() {
        let parent = tempfile::tempdir().unwrap();
        let mut callback = |_| {};
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let Err(error) = native_browser_cookie_with_progress(
            "https://x.test",
            PathBuf::from("/usr/bin/firefox"),
            Some(parent.path().join("kept")),
            &mut progress,
        )
        .await
        else {
            panic!("Firefox cannot use a Chromium profile");
        };
        assert!(
            matches!(error, ApiError::InvalidInput(ref message) if message.contains("only with Chrome, Edge, or Chromium")),
            "{error:?}"
        );
        assert!(!parent.path().join("kept").exists());
    }

    /// Signs in on the kept profile `profile` with a stand-in browser that
    /// runs `script` and exits, as Chromium does when another browser already
    /// holds its profile. Returns the error and whether the browser was
    /// started.
    #[cfg(unix)]
    async fn sign_in_with_a_browser_that_exits(profile: &Path, script: &str) -> (ApiError, bool) {
        use std::os::unix::fs::PermissionsExt;

        let bin = tempfile::tempdir().unwrap();
        let browser = bin.path().join("chrome");
        let started = bin.path().join("started");
        std::fs::write(
            &browser,
            format!(
                "#!/bin/sh\ntouch '{}'\n\
                 for a; do case $a in --user-data-dir=*) d=${{a#--user-data-dir=}};; esac; done\n\
                 {script}\nexit 0\n",
                started.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut callback = |_| {};
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let Err(error) = native_browser_cookie_with_progress(
            "https://x.test",
            browser,
            Some(profile.to_path_buf()),
            &mut progress,
        )
        .await
        else {
            panic!("a browser that exits cannot complete a sign-in");
        };
        assert!(
            profile.is_dir(),
            "a kept profile must survive a failed sign-in"
        );
        (error, started.exists())
    }

    /// A socket that answers, as a running browser's `SingletonSocket` does,
    /// in a directory of its own under the temporary directory, where
    /// Chromium also puts it.
    #[cfg(unix)]
    struct AnsweringSocket {
        path: PathBuf,
        _listener: std::os::unix::net::UnixListener,
        _directory: tempfile::TempDir,
    }

    #[cfg(unix)]
    fn answering_socket() -> AnsweringSocket {
        let directory = tempfile::Builder::new().prefix("sock").tempdir().unwrap();
        let path = directory.path().join("SingletonSocket");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        AnsweringSocket {
            path,
            _listener: listener,
            _directory: directory,
        }
    }

    /// A kept profile a running browser holds: a `SingletonLock`, and a
    /// `SingletonSocket` link to a socket that answers for as long as the
    /// returned socket lives.
    #[cfg(unix)]
    fn kept_profile_held(parent: &Path) -> (PathBuf, AnsweringSocket) {
        let directory = parent.join("kept");
        private_directory(&directory);
        let socket = answering_socket();
        std::os::unix::fs::symlink(&socket.path, directory.join("SingletonSocket")).unwrap();
        std::os::unix::fs::symlink("this-host-4242", directory.join("SingletonLock")).unwrap();
        (directory, socket)
    }

    #[cfg(unix)]
    fn local_hostname() -> String {
        let mut buffer = [0u8; 256];
        // SAFETY: the buffer is valid for its whole length.
        assert_eq!(
            unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) },
            0
        );
        let end = buffer.iter().position(|&byte| byte == 0).unwrap();
        String::from_utf8(buffer[..end].to_vec()).unwrap()
    }

    /// A kept profile with a lock left by a browser that crashed: `lock` names
    /// whatever process and host, and the socket does not answer.
    #[cfg(unix)]
    fn kept_profile_with_stale_lock(parent: &Path, lock: &str) -> PathBuf {
        let directory = parent.join("kept");
        private_directory(&directory);
        std::os::unix::fs::symlink(lock, directory.join("SingletonLock")).unwrap();
        std::os::unix::fs::symlink(
            parent.join("gone/SingletonSocket"),
            directory.join("SingletonSocket"),
        )
        .unwrap();
        directory
    }

    #[cfg(unix)]
    fn is_profile_in_use(error: &ApiError) -> bool {
        matches!(error, ApiError::Auth(message) if message.contains("is in use by another browser window"))
    }

    /// A browser started on a profile another browser holds hands the sign-in
    /// page to that browser's window and exits, so the sign-in refuses such a
    /// profile before starting one.
    #[cfg(unix)]
    #[tokio::test]
    async fn kept_profile_held_by_a_running_browser_is_refused_before_launch() {
        let parent = tempfile::tempdir().unwrap();
        let (directory, _socket) = kept_profile_held(parent.path());

        let (error, started) = sign_in_with_a_browser_that_exits(&directory, "").await;

        assert!(is_profile_in_use(&error), "{error:?}");
        assert!(!started, "no browser is started on a profile in use");
    }

    /// A lock whose socket does not answer is left by a browser that crashed,
    /// whatever process and host it names: the process id may since belong to
    /// another program, and the host may have been renamed. Chromium clears
    /// such a lock on start, so the sign-in goes ahead, and a browser that then
    /// exits is not reported as a profile in use.
    #[cfg(unix)]
    #[tokio::test]
    async fn stale_lock_on_a_kept_profile_is_ignored() {
        // A live process on this host: the test itself.
        let this_process = format!("{}-{}", local_hostname(), std::process::id());
        for lock in [this_process.as_str(), "renamed-host-4242"] {
            let parent = tempfile::tempdir().unwrap();
            let directory = kept_profile_with_stale_lock(parent.path(), lock);

            let (error, started) = sign_in_with_a_browser_that_exits(&directory, "").await;

            assert!(started, "a stale lock naming {lock} stopped the sign-in");
            assert!(!is_profile_in_use(&error), "{lock}: {error:?}");
        }
    }

    /// A browser that stops accepting connections on its socket lets the
    /// socket's backlog fill up, and on Linux a blocking connect then waits for
    /// a free slot forever. The check returns at once, and on Linux, which
    /// reports the full backlog, counts the profile held.
    #[cfg(unix)]
    #[test]
    fn kept_profile_whose_socket_backlog_is_full_is_checked_without_waiting() {
        use socket2::{Domain, SockAddr, Socket, Type};

        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("kept");
        private_directory(&directory);
        let sockets = tempfile::Builder::new().prefix("sock").tempdir().unwrap();
        let path = sockets.path().join("SingletonSocket");
        let address = SockAddr::unix(&path).unwrap();
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&address).unwrap();
        listener.listen(1).unwrap();
        let mut queued = Vec::new();
        loop {
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            socket.set_nonblocking(true).unwrap();
            if socket.connect(&address).is_err() {
                break;
            }
            queued.push(socket);
            assert!(queued.len() < 100, "the backlog never filled");
        }
        std::os::unix::fs::symlink(&path, directory.join("SingletonSocket")).unwrap();
        std::os::unix::fs::symlink("this-host-4242", directory.join("SingletonLock")).unwrap();

        let (sender, receiver) = std::sync::mpsc::channel();
        let checked = directory.clone();
        std::thread::spawn(move || sender.send(profile_lock_held(&checked)));
        let held = receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("the check waited for a slot in a full socket backlog");

        if cfg!(target_os = "linux") {
            assert!(held, "a full backlog is a browser holding the profile");
        }
        drop(listener);
    }

    /// Another browser can take the profile while ours starts: ours then hands
    /// its window over and exits, and the sign-in says why.
    #[cfg(unix)]
    #[tokio::test]
    async fn kept_profile_taken_while_the_browser_starts_is_reported_in_use() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("kept");
        private_directory(&directory);

        let socket = answering_socket();

        let (error, started) = sign_in_with_a_browser_that_exits(
            &directory,
            &format!(
                "ln -s '{}' \"$d/SingletonSocket\"; ln -s this-host-4242 \"$d/SingletonLock\"",
                socket.path.display()
            ),
        )
        .await;

        assert!(started);
        assert!(is_profile_in_use(&error), "{error:?}");
    }

    /// A browser asked to close a kept profile is given time to finish saving
    /// it: Chrome can take several seconds, and killing it part-way loses the
    /// cookies the profile is kept for.
    #[cfg(unix)]
    #[tokio::test]
    async fn closing_a_kept_profile_lets_the_browser_finish_saving_it() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let cdp = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            let request = socket.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
            assert_eq!(request["method"], "Browser.close");
            socket
                .send(Message::Text(
                    json!({"id": request["id"], "result": {}})
                        .to_string()
                        .into(),
                ))
                .await
                .unwrap();
        });
        let (socket, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("kept");
        private_directory(&directory);
        // Stands in for a browser that takes longer than a throwaway profile's
        // grace period to write its profile and exit.
        let child = std::process::Command::new("sh")
            .args(["-c", "sleep 6; : > \"$0/closed-cleanly\""])
            .arg(&directory)
            .spawn()
            .unwrap();
        let mut process = NativeBrowser {
            child,
            profile: ProfileDir::persistent(&directory).unwrap(),
        };

        CdpProbe {
            channel: socket,
            id: 0,
        }
        .close(Some(&mut process))
        .await;

        assert!(
            directory.join("closed-cleanly").exists(),
            "the browser was killed before it finished closing"
        );
        cdp.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_exiting_on_an_unlocked_kept_profile_is_not_blamed_on_another_window() {
        let parent = tempfile::tempdir().unwrap();
        let directory = parent.path().join("kept");
        private_directory(&directory);

        let (error, started) = sign_in_with_a_browser_that_exits(&directory, "").await;

        assert!(started);
        assert!(!error.to_string().contains("in use"), "{error:?}");
    }

    #[test]
    fn cookie_header_is_scoped_to_the_instance_and_api_path() {
        let document = json!({
            "result": {"cookies": [
                {"name": "JSESSIONID", "value": "instance-session", "domain": ".service-now.com", "path": "/", "secure": true, "expires": -1},
                {"name": "route", "value": "api-route", "domain": "company.service-now.com", "path": "/api", "secure": true, "expires": -1},
                {"name": "entra", "value": "must-not-leak", "domain": ".microsoftonline.com", "path": "/", "secure": true, "expires": -1},
                {"name": "ui-only", "value": "skip", "domain": "company.service-now.com", "path": "/now", "secure": true, "expires": -1},
                {"name": "single-endpoint", "value": "skip", "domain": "company.service-now.com", "path": "/api/now/table/sys_user", "secure": true, "expires": -1}
            ]}
        });
        assert_eq!(
            service_now_cookie_header(&document, "company.service-now.com", true).as_deref(),
            Some("route=api-route; JSESSIONID=instance-session")
        );
    }

    #[test]
    fn invalid_cookie_characters_are_never_forwarded() {
        let document = json!({
            "result": {"cookies": [
                {"name": "safe", "value": "value", "domain": "company.service-now.com", "path": "/", "secure": true, "expires": -1},
                {"name": "unsafe", "value": "value\r\nX-Evil: yes", "domain": "company.service-now.com", "path": "/", "secure": true, "expires": -1}
            ]}
        });
        assert_eq!(
            service_now_cookie_header(&document, "company.service-now.com", true).as_deref(),
            Some("safe=value")
        );
    }

    #[test]
    fn powershell_bridge_uses_an_isolated_profile_and_service_now_scope() {
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--user-data-dir="));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--remote-debugging-port=$debugPort"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("[Net.IPAddress]::Loopback, 0"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("AddSeconds(20)"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("AddMinutes(5)"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("DevToolsActivePort"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--inprivate"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("--incognito"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("$ProgressPreference = 'SilentlyContinue'"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SERVICENOW_STAGE:"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SERVICENOW_ERROR:"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("Network.getCookies"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'Browser.close'"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'X-UserToken' = $userToken"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("-WebSession $webSession"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("GetCookieHeader([Uri]$apiUrl)"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("@{ Cookie = $cookieHeader"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("$instance.Host"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("__INSTANCE_HEX__"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("__USER_TOKEN_EXPRESSION_HEX__"));
        assert!(!WINDOWS_BROWSER_BRIDGE.contains("login.microsoftonline.com"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SOFTWARE\\Policies\\Microsoft\\Edge"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("SOFTWARE\\Policies\\Google\\Chrome"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("RemoteDebuggingAllowed"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("managed RemoteDebuggingAllowed policy"));
        let policy_check = WINDOWS_BROWSER_BRIDGE
            .find("$remoteDebuggingBlocked")
            .unwrap();
        let browser_start = WINDOWS_BROWSER_BRIDGE.find("Start-Process").unwrap();
        assert!(policy_check < browser_start);
        assert_eq!(
            powershell_hex(b"https://company.service-now.com"),
            "68747470733a2f2f636f6d70616e792e736572766963652d6e6f772e636f6d"
        );
        let rendered = render_windows_bridge("https://company.service-now.com", None);
        assert!(!rendered.contains("__INSTANCE_HEX__"));
        assert!(!rendered.contains("__BROWSER_HEX__"));
        assert!(!rendered.contains("__USER_TOKEN_EXPRESSION_HEX__"));
    }

    #[test]
    fn private_browsing_flag_matches_the_browser() {
        assert_eq!(
            private_browsing_argument(Path::new("/usr/bin/google-chrome")),
            "--incognito"
        );
        assert_eq!(
            private_browsing_argument(Path::new("/usr/bin/chromium")),
            "--incognito"
        );
        assert_eq!(
            private_browsing_argument(Path::new(
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"
            )),
            "--inprivate"
        );
    }

    #[test]
    fn friendly_browser_names_are_case_insensitive_and_platform_aware() {
        assert_eq!(
            BrowserAlias::parse(OsStr::new("chrome")),
            Some(BrowserAlias::Chrome)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new("EDGE")),
            Some(BrowserAlias::Edge)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new(" Chromium ")),
            Some(BrowserAlias::Chromium)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new("windows-edge")),
            Some(BrowserAlias::WindowsEdge)
        );
        assert_eq!(
            BrowserAlias::parse(OsStr::new("Firefox")),
            Some(BrowserAlias::Firefox)
        );
        assert_eq!(BrowserAlias::parse(OsStr::new("safari")), None);
        assert!(is_firefox(Path::new("/usr/bin/firefox")));
        assert!(is_firefox(Path::new(
            "/Applications/Firefox.app/Contents/MacOS/firefox"
        )));
        assert!(!is_firefox(Path::new("/usr/bin/google-chrome")));
        assert!(looks_like_windows_browser_preference(OsStr::new(
            "windows-chrome"
        )));
        assert!(looks_like_windows_browser_preference(OsStr::new(
            r"C:\Program Files\Google\Chrome\Application\chrome.exe"
        )));
        assert!(!looks_like_windows_browser_preference(OsStr::new(
            "/usr/bin/google-chrome"
        )));
    }

    #[test]
    fn wsl_prefers_a_native_linux_browser_and_falls_back_to_windows() {
        let native =
            select_wsl_browser_backend_with(None, |_| Ok(PathBuf::from("/usr/bin/chromium")))
                .unwrap();
        assert!(
            matches!(native, BrowserBackend::Native(path) if path == Path::new("/usr/bin/chromium"))
        );

        let fallback = select_wsl_browser_backend_with(Some(OsString::from("chrome")), |_| {
            Err(ApiError::InvalidInput("not installed in WSL".into()))
        })
        .unwrap();
        assert!(matches!(
            fallback,
            BrowserBackend::WindowsBridge(Some(value)) if value == OsStr::new("chrome")
        ));

        let forced_windows =
            select_wsl_browser_backend_with(Some(OsString::from("windows-edge")), |_| {
                panic!("a forced Windows alias must not probe Linux browsers")
            })
            .unwrap();
        assert!(matches!(
            forced_windows,
            BrowserBackend::WindowsBridge(Some(value)) if value == OsStr::new("windows-edge")
        ));
    }

    #[test]
    fn wsl_never_hands_a_firefox_request_to_the_windows_bridge() {
        let result = select_wsl_browser_backend_with(Some(OsString::from("firefox")), |_| {
            Err(ApiError::InvalidInput("firefox is not installed".into()))
        });
        assert!(
            matches!(result, Err(ApiError::InvalidInput(message)) if message == "firefox is not installed")
        );
    }

    #[test]
    fn default_browser_is_read_from_xdg_desktop_ids() {
        for (desktop_id, expected) in [
            ("firefox.desktop\n", Some(BrowserAlias::Firefox)),
            ("firefox_firefox.desktop", Some(BrowserAlias::Firefox)),
            ("google-chrome.desktop", Some(BrowserAlias::Chrome)),
            ("microsoft-edge.desktop", Some(BrowserAlias::Edge)),
            ("chromium_chromium.desktop", Some(BrowserAlias::Chromium)),
            ("chromium-browser.desktop", Some(BrowserAlias::Chromium)),
            ("wslview.desktop", None),
            ("", None),
        ] {
            assert_eq!(
                default_browser_from_desktop_id(desktop_id),
                expected,
                "{desktop_id}"
            );
        }
    }

    #[test]
    fn default_browser_is_read_from_the_launch_services_https_handler() {
        let handlers = r#"(
        {
        LSHandlerContentType = "public.html";
        LSHandlerRoleAll = "com.apple.safari";
    },
        {
        LSHandlerPreferredVersions =         {
            LSHandlerRoleAll = "-";
        };
        LSHandlerRoleAll = "org.mozilla.firefox";
        LSHandlerURLScheme = https;
    },
        {
        LSHandlerRoleAll = "com.google.chrome";
        LSHandlerURLScheme = http;
    }
)"#;
        assert_eq!(
            default_browser_from_launch_services(handlers),
            Some(BrowserAlias::Firefox)
        );
        assert_eq!(
            default_browser_from_launch_services(
                &handlers.replace("org.mozilla.firefox", "com.microsoft.edgemac")
            ),
            Some(BrowserAlias::Edge)
        );
        assert_eq!(
            default_browser_from_launch_services(
                &handlers.replace("org.mozilla.firefox", "com.apple.safari")
            ),
            None
        );
        assert_eq!(default_browser_from_launch_services(""), None);
    }

    #[test]
    fn powershell_bridge_prefers_the_default_browser_and_skips_blocked_ones() {
        assert!(WINDOWS_BROWSER_BRIDGE.contains("UrlAssociations\\https\\UserChoice"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'^MSEdgeHTM'"));
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'^ChromeHTML'"));
        let skip = WINDOWS_BROWSER_BRIDGE
            .find("if (Test-RemoteDebuggingBlocked $candidate.Kind)")
            .unwrap();
        let next = WINDOWS_BROWSER_BRIDGE[skip..].find("continue").unwrap();
        assert!(next < WINDOWS_BROWSER_BRIDGE[skip..].find("break").unwrap());
        assert!(WINDOWS_BROWSER_BRIDGE.contains("'^firefox$'"));
    }

    #[test]
    fn bidi_cookies_are_mapped_to_the_cdp_cookie_shape() {
        let response = json!({"type": "success", "id": 3, "result": {"cookies": [
            {"name": "JSESSIONID", "value": {"type": "string", "value": "bidi-session"}, "domain": "company.service-now.com", "path": "/", "secure": true, "httpOnly": true, "size": 20},
            {"name": "expired", "value": {"type": "string", "value": "old"}, "domain": "company.service-now.com", "path": "/", "secure": true, "expiry": 1},
            {"name": "binary", "value": {"type": "base64", "value": "AAE="}, "domain": "company.service-now.com", "path": "/", "secure": true},
            {"name": "idp", "value": {"type": "string", "value": "must-not-leak"}, "domain": "login.microsoftonline.com", "path": "/", "secure": true}
        ]}});
        let document = bidi_cookie_document(&response);
        assert_eq!(
            document.pointer("/result/cookies/0/expires"),
            Some(&json!(-1))
        );
        assert_eq!(
            service_now_cookie_header(&document, "company.service-now.com", true).as_deref(),
            Some("JSESSIONID=bidi-session")
        );
        assert_eq!(
            service_now_browsing_context(
                &json!({"result": {"contexts": [
                    {"context": "blank", "url": "about:blank", "children": []},
                    {"context": "sn", "url": "https://Company.service-now.com/now/nav/ui", "children": []}
                ]}}),
                "company.service-now.com"
            )
            .as_deref(),
            Some("sn")
        );
    }

    #[test]
    fn powershell_bridge_is_sent_over_stdin_instead_of_the_command_line() {
        assert_eq!(
            POWERSHELL_STDIN_BOOTSTRAP,
            "$script = [Console]::In.ReadToEnd(); & ([ScriptBlock]::Create($script))"
        );
        assert!(!POWERSHELL_STDIN_BOOTSTRAP.contains("WINDOWS_BROWSER_BRIDGE"));
        assert!(!POWERSHELL_STDIN_BOOTSTRAP.contains("EncodedCommand"));
        assert!(POWERSHELL_ARGS.iter().all(|argument| argument.len() < 256));
        let bridge = render_windows_bridge("https://company.service-now.com", None);
        assert!(
            POWERSHELL_ARGS
                .iter()
                .all(|argument| !argument.contains(&bridge))
        );
    }

    #[test]
    fn powershell_output_accepts_utf8_and_utf16_le() {
        let output = "SERVICENOW_RESULT:{\"cookie\":\"safe\"}\r\n";
        let utf16 = output
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        assert_eq!(decode_powershell_output(output.as_bytes()), output);
        assert_eq!(decode_powershell_output(&utf16), output);
    }

    #[test]
    fn powershell_progress_accepts_only_allowlisted_secret_free_stages() {
        assert_eq!(
            powershell_progress("SERVICENOW_STAGE:waiting-servicenow-page"),
            Some(BrowserProgress::WaitingForServiceNowPage)
        );
        assert_eq!(
            powershell_progress("SERVICENOW_STAGE:validation-http-401"),
            Some(BrowserProgress::ValidationResponse(401))
        );
        assert_eq!(
            powershell_progress("SERVICENOW_STAGE:validation-http-999"),
            None
        );
        assert_eq!(
            powershell_progress("SERVICENOW_STAGE:user-token-secret-value"),
            None
        );
        assert_eq!(
            powershell_progress(
                "SERVICENOW_RESULT:{\"cookie\":\"JSESSIONID=secret\",\"user_token\":\"secret\"}"
            ),
            None
        );
    }

    #[test]
    fn progress_reporter_emits_each_milestone_once() {
        let mut events = Vec::new();
        let mut callback = |progress| events.push(progress);
        let mut reporter = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        reporter.report(BrowserProgress::ReadingUserToken);
        reporter.report(BrowserProgress::ReadingUserToken);
        reporter.report(BrowserProgress::ValidationResponse(401));
        reporter.report(BrowserProgress::ValidationResponse(401));
        drop(reporter);
        assert_eq!(
            events,
            vec![
                BrowserProgress::ReadingUserToken,
                BrowserProgress::ValidationResponse(401)
            ]
        );
    }

    #[test]
    fn powershell_progress_clixml_is_not_presented_as_an_error() {
        let progress = br#"#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj S="progress"><MS><PR N="Record"><AV>Preparing modules for first use.</AV></PR></MS></Obj></Objs>"#;
        assert_eq!(powershell_error_detail(progress), "");
    }

    #[test]
    fn powershell_bridge_error_protocol_preserves_plain_text() {
        use base64::engine::general_purpose::STANDARD;

        let encoded =
            STANDARD.encode("Browser sign-in timed out while waiting for the user token.");
        assert_eq!(
            powershell_bridge_error(&format!(
                "SERVICENOW_BRIDGE_READY\r\nSERVICENOW_ERROR:{encoded}\r\n"
            ))
            .as_deref(),
            Some("Browser sign-in timed out while waiting for the user token.")
        );
    }

    #[test]
    fn powershell_clixml_errors_are_rendered_as_plain_text() {
        let error = br#"#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><S S="Error">Browser rejected &quot;Target.getTargets&quot;._x000D__x000A_</S></Objs>"#;
        assert_eq!(
            powershell_error_detail(error),
            "Browser rejected \"Target.getTargets\"."
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn stdin_powershell_command_executes_and_returns_output() {
        use std::io::Write as _;

        let powershell = find_in_path("powershell.exe").expect("powershell.exe on Windows");
        let mut child = std::process::Command::new(powershell)
            .args(POWERSHELL_ARGS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b"Write-Output 'SERVICENOW_BRIDGE_READY'")
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            decode_powershell_output(&output.stderr)
        );
        assert_eq!(
            decode_powershell_output(&output.stdout).trim(),
            "SERVICENOW_BRIDGE_READY"
        );
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn powershell_bridge_has_valid_windows_powershell_syntax() {
        use std::io::Write as _;

        let powershell = find_in_path("powershell.exe").expect("powershell.exe on Windows");
        let parser = r#"$tokens=$null; $errors=$null; [void][System.Management.Automation.Language.Parser]::ParseInput([Console]::In.ReadToEnd(), [ref]$tokens, [ref]$errors); if ($errors.Count) { $errors | ForEach-Object { [Console]::Error.WriteLine($_.Message) }; exit 1 }"#;
        let mut child = std::process::Command::new(powershell)
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                parser,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(render_windows_bridge("https://company.service-now.com", None).as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[tokio::test]
    async fn cdp_session_is_validated_and_rotation_is_captured_before_returning() {
        let instance = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .and(header("cookie", "JSESSIONID=validated-session"))
            .and(header("x-usertoken", "synthetic-user-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "set-cookie",
                        "JSESSIONID=rotated-validation-session; Path=/; HttpOnly",
                    )
                    .set_body_json(json!({
                        "result": [{"sys_id": "0123456789abcdef0123456789abcdef"}]
                    })),
            )
            .expect(1)
            .mount(&instance)
            .await;

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let instance_port = instance.address().port();
        let cdp = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            while let Some(request) = socket.next().await {
                let request = request.unwrap();
                let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "Network.getCookies" => {
                        assert_eq!(request["sessionId"], "attached-page");
                        assert_eq!(
                            request["params"]["urls"][0],
                            format!("http://127.0.0.1:{instance_port}/api/now/")
                        );
                        json!({"cookies": [{
                            "name": "JSESSIONID",
                            "value": "validated-session",
                            "domain": "127.0.0.1",
                            "path": "/",
                            "secure": false,
                            "expires": -1
                        }]})
                    }
                    "Target.getTargets" => json!({"targetInfos": [{
                        "type": "page",
                        "url": format!("http://127.0.0.1:{instance_port}/now/nav/ui"),
                        "targetId": "service-now-page"
                    }]}),
                    "Target.attachToTarget" => json!({"sessionId": "attached-page"}),
                    "Runtime.evaluate" => {
                        assert_eq!(request["params"]["expression"], USER_TOKEN_EXPRESSION);
                        json!({"result": {
                            "type": "string",
                            "value": "synthetic-user-token"
                        }})
                    }
                    "Target.detachFromTarget" => json!({}),
                    "Browser.close" => json!({}),
                    method => panic!("unexpected CDP method: {method}"),
                };
                socket
                    .send(Message::Text(
                        json!({"id": request["id"], "result": result})
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                // The sign-in closes the browser instead of leaving it to be
                // killed, so its cookies reach the profile on disk.
                if request["method"] == "Browser.close" {
                    break;
                }
            }
        });

        let mut events = Vec::new();
        let mut callback = |progress| events.push(progress);
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let session = wait_for_cdp_session(
            &format!("ws://{address}"),
            &instance.uri(),
            None,
            &mut progress,
        )
        .await
        .unwrap();
        drop(progress);
        assert_eq!(session.cookie, "JSESSIONID=rotated-validation-session");
        assert_eq!(session.user_token, "synthetic-user-token");
        assert_eq!(
            events,
            vec![
                BrowserProgress::WaitingForServiceNowPage,
                BrowserProgress::ServiceNowPageDetected,
                BrowserProgress::ReadingSessionCookies,
                BrowserProgress::SessionCookiesDetected,
                BrowserProgress::ReadingUserToken,
                BrowserProgress::UserTokenDetected,
                BrowserProgress::ValidatingSession,
                BrowserProgress::SessionValidated,
            ]
        );
        cdp.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cdp_pipe_session_is_validated_and_rotation_is_captured_before_returning() {
        let instance = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .and(header("cookie", "JSESSIONID=validated-session"))
            .and(header("x-usertoken", "synthetic-user-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "set-cookie",
                        "JSESSIONID=rotated-validation-session; Path=/; HttpOnly",
                    )
                    .set_body_json(json!({
                        "result": [{"sys_id": "0123456789abcdef0123456789abcdef"}]
                    })),
            )
            .expect(1)
            .mount(&instance)
            .await;

        let (command_read, command_write) = std::io::pipe().unwrap();
        let (event_read, event_write) = std::io::pipe().unwrap();
        let pipe = CdpPipe::new(command_write, event_read).unwrap();

        let instance_port = instance.address().port();
        let browser = tokio::spawn(async move {
            let command_read: std::os::fd::OwnedFd = command_read.into();
            let mut command_reader =
                tokio::net::unix::pipe::Receiver::from_file(command_read.into()).unwrap();
            let event_write: std::os::fd::OwnedFd = event_write.into();
            let mut event_writer =
                tokio::net::unix::pipe::Sender::from_file(event_write.into()).unwrap();
            let mut pending = Vec::new();
            loop {
                let request = loop {
                    if let Some(end) = pending.iter().position(|byte| *byte == 0) {
                        let message: Vec<u8> = pending.drain(..=end).collect();
                        break String::from_utf8(message[..message.len() - 1].to_vec()).unwrap();
                    }
                    let mut chunk = [0_u8; 4096];
                    let read = command_reader.read(&mut chunk).await.unwrap();
                    assert!(read > 0, "the sign-in loop closed the command pipe early");
                    pending.extend_from_slice(&chunk[..read]);
                };
                let request: Value = serde_json::from_str(&request).unwrap();
                let result = match request["method"].as_str().unwrap() {
                    "Network.getCookies" => {
                        assert_eq!(request["sessionId"], "attached-page");
                        assert_eq!(
                            request["params"]["urls"][0],
                            format!("http://127.0.0.1:{instance_port}/api/now/")
                        );
                        json!({"cookies": [{
                            "name": "JSESSIONID",
                            "value": "validated-session",
                            "domain": "127.0.0.1",
                            "path": "/",
                            "secure": false,
                            "expires": -1
                        }]})
                    }
                    "Target.getTargets" => json!({"targetInfos": [{
                        "type": "page",
                        "url": format!("http://127.0.0.1:{instance_port}/now/nav/ui"),
                        "targetId": "service-now-page"
                    }]}),
                    "Target.attachToTarget" => json!({"sessionId": "attached-page"}),
                    "Runtime.evaluate" => {
                        assert_eq!(request["params"]["expression"], USER_TOKEN_EXPRESSION);
                        json!({"result": {
                            "type": "string",
                            "value": "synthetic-user-token"
                        }})
                    }
                    "Target.detachFromTarget" => json!({}),
                    "Browser.close" => json!({}),
                    method => panic!("unexpected CDP method: {method}"),
                };
                let mut reply = json!({"id": request["id"], "result": result})
                    .to_string()
                    .into_bytes();
                reply.push(0);
                event_writer.write_all(&reply).await.unwrap();
                // The sign-in closes the browser instead of leaving it to be
                // killed, so its cookies reach the profile on disk.
                if request["method"] == "Browser.close" {
                    break;
                }
            }
        });

        let mut events = Vec::new();
        let mut callback = |progress| events.push(progress);
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let session = wait_for_cdp_pipe_session(pipe, &instance.uri(), None, &mut progress)
            .await
            .unwrap();
        drop(progress);
        assert_eq!(session.cookie, "JSESSIONID=rotated-validation-session");
        assert_eq!(session.user_token, "synthetic-user-token");
        assert_eq!(
            events,
            vec![
                BrowserProgress::WaitingForServiceNowPage,
                BrowserProgress::ServiceNowPageDetected,
                BrowserProgress::ReadingSessionCookies,
                BrowserProgress::SessionCookiesDetected,
                BrowserProgress::ReadingUserToken,
                BrowserProgress::UserTokenDetected,
                BrowserProgress::ValidatingSession,
                BrowserProgress::SessionValidated,
            ]
        );
        browser.await.unwrap();
    }

    #[tokio::test]
    async fn bidi_session_is_validated_and_the_browser_is_closed() {
        let instance = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .and(header("cookie", "JSESSIONID=bidi-session"))
            .and(header("x-usertoken", "bidi-user-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": [{"sys_id": "0123456789abcdef0123456789abcdef"}]
            })))
            .expect(1)
            .mount(&instance)
            .await;

        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let instance_port = instance.address().port();
        let bidi = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            let mut methods = Vec::new();
            while let Some(request) = socket.next().await {
                let request = request.unwrap();
                let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
                let method = request["method"].as_str().unwrap().to_string();
                let result = match method.as_str() {
                    "session.new" => json!({"sessionId": "bidi", "capabilities": {}}),
                    "browsingContext.getTree" => json!({"contexts": [{
                        "context": "service-now-context",
                        "url": format!("http://127.0.0.1:{instance_port}/now/nav/ui"),
                        "children": []
                    }]}),
                    "storage.getCookies" => {
                        assert_eq!(
                            request["params"]["partition"],
                            json!({"type": "context", "context": "service-now-context"})
                        );
                        json!({"cookies": [{
                            "name": "JSESSIONID",
                            "value": {"type": "string", "value": "bidi-session"},
                            "domain": "127.0.0.1",
                            "path": "/",
                            "secure": false
                        }], "partitionKey": {}})
                    }
                    "script.evaluate" => {
                        assert_eq!(request["params"]["expression"], USER_TOKEN_EXPRESSION);
                        assert_eq!(
                            request["params"]["target"]["context"],
                            "service-now-context"
                        );
                        json!({"type": "success", "realm": "page", "result": {
                            "type": "string",
                            "value": "bidi-user-token"
                        }})
                    }
                    "browser.close" => json!({}),
                    method => panic!("unexpected BiDi method: {method}"),
                };
                socket
                    .send(Message::Text(
                        json!({"type": "success", "id": request["id"], "result": result})
                            .to_string()
                            .into(),
                    ))
                    .await
                    .unwrap();
                methods.push(method);
                if methods.last().map(String::as_str) == Some("browser.close") {
                    break;
                }
            }
            methods
        });

        let (socket, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let mut probe = BidiProbe::start(socket).await.unwrap();
        let mut callback = |_| {};
        let mut progress = ProgressReporter {
            callback: &mut callback,
            reported: HashSet::new(),
        };
        let session = wait_for_browser_session(&mut probe, &instance.uri(), None, &mut progress)
            .await
            .unwrap();
        probe.close().await;
        assert_eq!(session.cookie, "JSESSIONID=bidi-session");
        assert_eq!(session.user_token, "bidi-user-token");
        assert_eq!(
            bidi.await.unwrap(),
            [
                "session.new",
                "browsingContext.getTree",
                "storage.getCookies",
                "script.evaluate",
                "browser.close"
            ]
        );
    }

    #[tokio::test]
    async fn outdated_bidi_browsers_get_an_actionable_error() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = accept_async(stream).await.unwrap();
            let request = socket.next().await.unwrap().unwrap();
            let request: Value = serde_json::from_str(request.to_text().unwrap()).unwrap();
            let reply = json!({
                "type": "error",
                "id": request["id"],
                "error": "unknown command",
                "message": "session.new"
            });
            socket
                .send(Message::Text(reply.to_string().into()))
                .await
                .unwrap();
        });

        let (socket, _) = connect_async(format!("ws://{address}")).await.unwrap();
        let Err(ApiError::Other(message)) = BidiProbe::start(socket).await else {
            panic!("an unknown command must be rejected");
        };
        assert!(
            message.contains("does not support `session.new`"),
            "{message}"
        );
        assert!(message.contains("update the browser"), "{message}");
    }

    #[tokio::test]
    #[ignore = "opens an installed browser"]
    async fn installed_browser_completes_a_local_session_handoff() {
        if let Err(error) = find_native_browser(std::env::var_os("SERVICENOW_BROWSER").as_deref()) {
            panic!(
                "no native browser available for this live test; install Chrome, Edge, Chromium, or Firefox, or set SERVICENOW_BROWSER to one before running --ignored tests: {error}"
            );
        }
        let instance = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/nav_to.do"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(
                        "<iframe src='/classic.do'></iframe>Signed in",
                        "text/html; charset=utf-8",
                    )
                    .insert_header("set-cookie", "JSESSIONID=browser-smoke; Path=/; HttpOnly"),
            )
            .expect(1)
            .mount(&instance)
            .await;
        Mock::given(method("GET"))
            .and(path("/classic.do"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                "<input type='hidden' id='sysparm_ck' value='browser-smoke-user-token'>",
                "text/html; charset=utf-8",
            ))
            .expect(1)
            .mount(&instance)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/now/table/sys_user"))
            .and(header("cookie", "JSESSIONID=browser-smoke"))
            .and(header("x-usertoken", "browser-smoke-user-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": [{"sys_id": "0123456789abcdef0123456789abcdef"}]
            })))
            .expect(1..)
            .mount(&instance)
            .await;

        let session = native_browser_cookie(&instance.uri()).await.unwrap();
        assert_eq!(session.cookie, "JSESSIONID=browser-smoke");
        assert_eq!(session.user_token, "browser-smoke-user-token");
    }
}
