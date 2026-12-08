use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::Stdio;

use base64::Engine as _;
use reqwest::header::HeaderValue;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::api::{ApiError, normalize_instance};
use crate::credentials::StoredCredential;

#[cfg(unix)]
mod native;

#[cfg(unix)]
use native::{
    find_native_browser, native_browser_cookie_with_progress, select_wsl_browser_backend,
};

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
        #[cfg(unix)]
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

/// Names a Chromium profile directory to keep between sign-ins, so the
/// identity provider's single sign-on session carries over to the next one.
pub const BROWSER_PROFILE_ENV: &str = "SERVICENOW_BROWSER_PROFILE";

fn browser_profile_setting() -> Option<PathBuf> {
    std::env::var_os(BROWSER_PROFILE_ENV)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

enum BrowserBackend {
    /// A browser installed on this Unix system, driven over a DevTools pipe
    /// or WebDriver BiDi.
    #[cfg(unix)]
    Native(PathBuf),
    /// A Windows browser driven through PowerShell, from Windows or from WSL.
    WindowsBridge(Option<OsString>),
}

#[cfg(not(unix))]
fn select_browser_backend() -> Result<BrowserBackend, ApiError> {
    Ok(BrowserBackend::WindowsBridge(std::env::var_os(
        "SERVICENOW_BROWSER",
    )))
}

#[cfg(unix)]
fn select_browser_backend() -> Result<BrowserBackend, ApiError> {
    let preference = std::env::var_os("SERVICENOW_BROWSER");
    if !is_wsl() {
        return find_native_browser(preference.as_deref()).map(BrowserBackend::Native);
    }
    select_wsl_browser_backend(preference)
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
}
