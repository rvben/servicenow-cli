# Authentication and profiles

The recommended setup is an OS-keychain-backed named profile:

```sh
servicenow init --profile work --instance company
servicenow auth status
servicenow profile list
```

When `--method` is omitted, setup requests an authenticated UI route without
credentials. It recognizes Microsoft Entra and other external SSO redirects and
chooses zero-admin browser-session authentication. A classic `/login.do` form
is not treated as proof that your account has a usable ServiceNow password: that
side door can exist on fully federated instances. In an ambiguous case,
interactive setup asks you to choose browser sign-in, managed OAuth, a
local/service-account password, or an access token. The probe never sends
credentials and never follows a redirect to the external identity provider.

The credential is stored in Keychain Access on macOS, Credential Manager on
Windows, or the platform credential service on Linux. The profile's instance,
username, authentication type, and safety mode are stored in the configuration
file. Pass `--method browser`, `basic`, `oauth`, or `bearer` to select a method
explicitly.

## Sign in from the TUI

`servicenow tui` is also a valid starting point before authentication is ready.
When the active profile is new, missing a credential, expired, or rejected by
the instance, the TUI shows a dedicated connection state. Press `enter` or `a`
to start the same guided secure sign-in used by `servicenow auth login`.

Authentication runs in the normal terminal so password and browser prompts are
never drawn into the ledger. After a successful sign-in, the CLI reopens the
TUI automatically and loads the requested table and query. Press `q`, `esc`, or
Ctrl-C from the connection state to leave without changing the profile.

## Browser sign-in for SSO

Browser sign-in is the recommended employee experience for SAML/Entra-federated
instances when no OAuth application is available:

```sh
servicenow init --profile work --instance company --method browser
```

The CLI launches your default browser when it is supported, otherwise the first
installed Chrome, Edge, Chromium, or Firefox. Edge opens InPrivate and
Chrome/Chromium open Incognito, each with a new temporary profile readable only
by the current user. On Linux and macOS, Chrome, Edge, and Chromium are driven
over Chromium's pipe-based CDP transport (`--remote-debugging-pipe`): the
debugging channel is a pair of file descriptors inherited by the browser
process rather than a network port, so no other local process can connect to
it. Firefox opens a normal window in a new throwaway profile, because Firefox
hides private-window cookies from its
[WebDriver BiDi](https://w3c.github.io/webdriver-bidi/) automation channel; the
profile is deleted when sign-in finishes. Firefox is supported on Linux, macOS,
and inside WSL, but not through the Windows bridge. Firefox has no pipe
transport, so its BiDi channel stays a loopback-only WebSocket port for the
duration of sign-in; another local account on the same machine could in
principle connect to it during that window. The Windows bridge used from WSL2
and for the Windows Edge/Chrome fallback (see
[WSL2 and headless Linux](#wsl2-and-headless-linux) below) keeps the same
loopback-port exposure, because the pipe transport cannot cross the
WSL/PowerShell process boundary. Complete the normal SSO and
MFA flow in that window. A managed Windows device can still authenticate
silently through Entra device SSO, even in a private window. Setup displays
the resolved ServiceNow name and username after verifying the session. The CLI
retains only cookies valid for the requested ServiceNow hostname and API path,
validates them against the Table API, closes the private
browser, and removes its temporary profile. Identity-provider cookies, including
Microsoft Entra cookies, are never retained by the CLI. (A profile you choose to
keep with `SERVICENOW_BROWSER_PROFILE` keeps them in that browser profile; see
[reusing a sign-in](#reusing-a-sign-in).) The resulting ServiceNow
cookie and anti-CSRF user token are protected like any other credential. This uses
[ServiceNow's documented support for binding REST requests to an existing
session with cookies](https://www.servicenow.com/docs/r/api-reference/rest-api-explorer/c_RESTAPI.html).
The matching `X-UserToken` is included for operations protected by
[ServiceNow's anti-CSRF validation](https://www.servicenow.com/docs/r/platform-security/instance-security-hardening-settings/sc-prevent-users-from-accepting-warning-to-bypass-csrf-validation.html).

ServiceNow can rotate session cookies while handling an API request. The CLI
uses a cookie jar for browser-authenticated requests, immediately adopts those
rotations, and writes the refreshed cookie back to the profile's existing OS
keychain or protected configuration-file credential. A cookie supplied through
`SERVICENOW_COOKIE` is never written anywhere. Refreshed cookies are persisted
only after a command succeeds; a failed or rejected response cannot replace the
last known working credential.

No ServiceNow Application Registry entry or administrator action is required.
The user's normal ServiceNow ACLs and REST access policies still apply. Browser
sessions do not have OAuth refresh tokens, so when ServiceNow expires the
session, sign in again without repeating setup:

```sh
servicenow auth login --profile work --method browser
```

The CLI never retries a failed command automatically after session expiry. This
avoids accidentally repeating a write whose outcome is uncertain.
It also does not run a hidden keepalive process: instance inactivity and
absolute-lifetime policies remain authoritative. Use managed OAuth when access
must remain available without an interactive browser session.

### Reusing a sign-in

Each browser sign-in starts from an empty profile, so the identity provider asks
for your password and MFA every time. To keep the identity provider's session
between sign-ins, point `SERVICENOW_BROWSER_PROFILE` at a directory the browser
can keep:

```sh
export SERVICENOW_BROWSER_PROFILE="$HOME/.local/share/sso-browser"
servicenow auth login --profile work --method browser
```

The next sign-in then usually completes without a prompt. Other tools that sign
in through a browser profile, such as `SHAREPOINT_BROWSER_PROFILE` for
sharepoint-cli, can point at the same directory to share that session.

- The browser opens a normal window instead of a private one, because a private
  window never writes its cookies to the profile. The CLI still retains only the
  ServiceNow cookie and user token; the identity provider's cookies stay in the
  browser profile.
- Answer Yes when Microsoft asks "Stay signed in?". A session-only sign-in is
  not guaranteed to survive to the next run.
- The CLI closes the browser cleanly after sign-in so its cookies reach the
  profile on disk.
- Use a directory of its own, not a browser's everyday profile: Chrome refuses
  automation on its default profile directory, and that browser would hold the
  profile while it is open.
- The directory must be yours and accessible only to you, because it holds
  sign-in cookies. A missing directory is created with mode 0700; one owned by
  another user or readable by other users is refused. Access control lists are
  not checked, so do not place it under a shared folder.
- Use the same browser for every sign-in on the profile (set
  `SERVICENOW_BROWSER`, and the matching variable of any tool sharing it):
  Chrome and Edge encrypt their cookies with different keys.
- Only one browser can use a profile at a time. If the profile is open in
  another window, sign-in stops before starting a browser and asks you to close
  it. A lock left behind by a browser that crashed is ignored.
- Supported with Chrome, Edge, and Chromium on Linux, macOS, and inside WSL. It
  is refused with Firefox, on Windows, and with the Windows bridge from WSL.

## WSL2 and headless Linux

On WSL2, browser sign-in prefers Chrome, Edge, Chromium, or Firefox installed
inside the Linux distribution. With WSLg this avoids Windows interop entirely. If no Linux
browser is installed, the CLI falls back to Windows Edge or Chrome through
PowerShell and performs the cookie handoff entirely on the Windows loopback
interface. The fallback works with both NAT and mirrored WSL networking and does
not open a debugging port to the LAN.

`SERVICENOW_BROWSER` accepts an executable path or a friendly name:

```sh
# Prefer the matching Linux browser on WSL, then use its Windows counterpart.
SERVICENOW_BROWSER=chrome servicenow auth login --profile work --method browser
SERVICENOW_BROWSER=edge servicenow auth login --profile work --method browser
SERVICENOW_BROWSER=chromium servicenow auth login --profile work --method browser
# Linux, macOS, or WSL only; never falls back to Windows.
SERVICENOW_BROWSER=firefox servicenow auth login --profile work --method browser

# Explicitly use the Windows bridge.
SERVICENOW_BROWSER=windows-edge servicenow auth login --profile work --method browser
SERVICENOW_BROWSER=windows-chrome servicenow auth login --profile work --method browser
```

For the Windows fallback, the CLI checks the managed
[`RemoteDebuggingAllowed` Edge policy](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/remotedebuggingallowed)
or [Chrome policy](https://chromeenterprise.google/policies/remote-debugging-allowed/)
before opening the browser. Without an explicit choice, the bridge prefers the
Windows default browser and skips any browser whose policy disables remote
debugging. When every installed browser is blocked, or an explicitly requested
one is, the CLI reports an immediate actionable error instead of waiting for the
browser channel to time out.

To see where an in-progress handoff is waiting, enable safe verbose diagnostics:

```sh
servicenow auth login --profile work --method browser --verbose
```

The timestamped stderr log includes only allowlisted stage transitions and HTTP
status codes. It never includes URLs, cookies, tokens, usernames, executable
paths, PowerShell output, or browser page content.

WSL2 and minimal Linux installations often have no Secret Service provider.
After authentication succeeds, setup automatically stores the credential in the
CLI config file and warns where it was saved. The file is created with mode
`0600` on Unix, but the credential is plaintext. Cancelling or failing browser
sign-in writes nothing.

To select file storage explicitly:

```sh
servicenow init --profile work --insecure-storage \
  --instance company --method basic --username api-user \
  --secret-stdin
```

To avoid persistent credential storage entirely, set `SERVICENOW_PASSWORD` for
Basic authentication, `SERVICENOW_COOKIE` for an existing ServiceNow session,
`SERVICENOW_USER_TOKEN` for its matching anti-CSRF token, or `SERVICENOW_TOKEN`
for bearer/OAuth authentication. Environment variables take precedence over
credentials stored by a profile. Treat session values as passwords and never
put them in command arguments, shell history, or logs.

## Managed OAuth

Under **System OAuth → Application Registry**, a ServiceNow administrator must
create an **OAuth API endpoint for external clients** and register the loopback
redirect URI. Then run:

```sh
servicenow auth login --profile work \
  --instance company \
  --method oauth \
  --client-id YOUR_CLIENT_ID \
  --redirect-uri http://127.0.0.1:8484/callback
```

The CLI uses Authorization Code with PKCE, validates the callback state, and
refreshes expiring access tokens when the instance returns a refresh token.
Only loopback HTTP redirect URIs are accepted.

For an instance whose web login redirects to `login.microsoftonline.com`, this
is still normally a **ServiceNow OAuth application**, not a new app registration
made directly against Microsoft Entra. ServiceNow starts the browser flow,
redirects the user through the configured enterprise identity provider, and
then issues the API tokens. Managed OAuth is durable because refresh tokens can
renew access without capturing a new browser session, but it requires an
instance administrator to register the client and redirect URI.

If the client ID is not ready yet, choose not to continue. Setup saves only the
instance and OAuth settings—no credential or secret—and prints the resume
command. Once the administrator responds, continue without repeating discovery:

```sh
servicenow auth login --profile work --client-id YOUR_CLIENT_ID
```

The client secret prompt is explicitly marked optional; press Enter when the
ServiceNow OAuth application is configured as a public client.

## Bearer tokens and CI

For a manually issued token, use `--method bearer`. For ephemeral automation,
prefer environment variables supplied by the CI secret store:

```sh
export SERVICENOW_INSTANCE=company
export SERVICENOW_TOKEN=...
export SERVICENOW_AUTH_TYPE=bearer
servicenow incidents mine --output json
```

Do not put secrets in command arguments, checked-in files, shell history, logs,
or issue reports.

## Production safety

Create production profiles as read-only until writes are deliberately needed:

```sh
servicenow auth login --profile production --instance company --read-only
servicenow profile use production
```

Read-only mode blocks writes locally. Incident dry runs remain available so a
change can be inspected without sending it.

## Migrating from 0.1

Version 0.2 can read the legacy `password` and `token` TOML fields, but it never
writes them. Run `servicenow auth login --profile PROFILE` to move the credential
to the OS keychain, verify with `servicenow auth status`, and then remove the
plaintext secret from any backups or copied configuration.
