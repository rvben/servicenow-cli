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

The credential is stored in Keychain Access on macOS, in the DPAPI store on
Windows and WSL2 (see [Credential stores](#credential-stores)), or the platform
credential service on Linux. The profile's instance,
username, authentication type, and safety mode are stored in the configuration
file. Pass `--method browser`, `basic`, `oauth`, or `bearer` to select a method
explicitly.

A new profile name cannot start with `-`, which commands would read as an
option. A profile saved under such a name by an earlier version still works
when you pass it as `--profile=-name`.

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

## Credential stores

`--credential-store auto|dpapi|keyring|plaintext` selects where a sign-in is
kept. `auto` is the default and never falls back to a weaker store silently:

| Store | Where | Chosen by `auto` |
| --- | --- | --- |
| `dpapi` | An encrypted entry that only the same Windows user can decrypt (Windows DPAPI), written through the Windows host on WSL2 | On WSL2 and Windows |
| `keyring` | macOS Keychain, Secret Service on Linux (on Windows, existing `keyring` profiles still work; new sign-ins use `dpapi`) | Elsewhere |
| `plaintext` | The CLI config file, mode `0600` on Unix | Never |

On WSL2 and Windows, `dpapi` profiles keep an enrollment record in
`enrollment.toml` next to `config.toml`. The record binds the profile to the
instance, authentication type and Windows user, so a sign-in is never sent to a
different instance. A request that finds the store unavailable fails with a
retryable error and sends nothing.

A stored sign-in belongs to your user (on WSL2, the distro and Linux user)
and the profile name, not to the configuration directory, in every store:
the keychain and Credential Manager key it by profile name too. Two
configuration directories (`SERVICENOW_CONFIG_DIR`) with a profile of the
same name, instance and account share one stored sign-in, so signing in or
out in one also changes the other. Give the profiles different names to
keep them apart.

When no keychain is available, `auto` fails and names the plaintext option
instead of writing a file. Plaintext storage is explicit. `--insecure-storage` is an alias for
`--credential-store plaintext`. The file is created with mode `0600` on Unix,
but the credential is plaintext. Cancelling or failing browser sign-in writes
nothing:

```sh
servicenow init --profile work --credential-store plaintext \
  --instance company --method basic --username api-user \
  --secret-stdin
```

Move a legacy plaintext profile (one saved with the `file` marker or with an
inline `password` or `token` field) into the DPAPI store with
`servicenow auth migrate --profile work`. It copies the secret, leaves the
config untouched, and prints where plaintext copies remain. Run
`servicenow auth verify --profile work` to check that the entry can be read and
matches its profile, then `servicenow auth forget-plaintext --profile work` to
remove the plaintext copies once the entry has been checked. In JSON,
`auth migrate` reports `migrated`, `plaintextLocations` (the copies that remain
now, whether or not this run moved anything) and `confirmed`: whether this
run's record write is on disk, or `null` when it wrote nothing. When it is
`false`, running `auth migrate` again changes nothing; run `auth verify` and
`auth forget-plaintext` as above, which also reports `confirmed` for its
config rewrite; when that is `false`, run `auth forget-plaintext` again to
confirm it. Copies left behind by an interrupted earlier write are listed in
`plaintextLocations` whenever they hold a secret of the profile or cannot be
read or parsed: a write cut off partway can leave a secret before the point
where the copy stops parsing. When the config directory cannot be listed, such copies cannot be ruled
out, so the directory itself is reported as a place a copy may remain, with the
advice to make it readable: `forget-plaintext` finds and removes the copies in
it only once its permissions let the tool list it. `auth status`,
`auth migrate` and `auth verify` list every copy, calling one that holds only
a field the sign-in does not use "other plaintext", and point to
`forget-plaintext` for the cleanup; a leftover copy they cannot read or parse
is named instead with the advice to inspect it and delete it by hand, since
no command deletes it. A staged copy
(`config.toml.<16 hex digits>.tmp`) is removed by the next config write, such
as the one `forget-plaintext` makes (its `plaintextRemoved` counts a removed
staged copy only when that copy held the credential just checked against the
DPAPI entry, read by the copy's own saved sign-in method), so for a profile that is not enrolled in
the DPAPI store the advice is to enroll it first with
`servicenow auth login --profile work --credential-store dpapi`. An older
leftover copy (a `.tmp` file followed by six letters or digits, written by an
earlier version) is deleted by `forget-plaintext`, `auth logout` and
`profile remove` only when each password, bearer token and client secret in it
is also in the config they just wrote, or is one they remove on purpose: for
`forget-plaintext`, the profile's credential it checked against the DPAPI
entry; for `logout` and `remove`, anything in the profile's own section.
OAuth access and refresh tokens and browser session credentials are not
among these secrets: the tool rotates them, and signing in again restores
them, so a deleted leftover may have held an older copy of them, for any
profile. A leftover is never deleted when it cannot be read or parsed. A leftover these
commands keep (one holding a secret the config lacks, such as one you have
since deleted from it, or one the tool cannot read or parse) is named with the
advice to inspect it and delete it by hand, in the warnings and summary of the
command that kept it. If you changed the
password, bearer token or client secret in the config after migrating, the
plaintext is the newer secret: `forget-plaintext` keeps it and asks you to
store it with `servicenow auth login --profile work --credential-store dpapi`,
and the advice lists the other copies, which the cleanup removes once that is
settled. A `password`
or `token` field that the profile's sign-in method does not use (a `token` on a
basic profile, say) was never compared with the DPAPI entry, so
`forget-plaintext` leaves it in the config, lists it among the remaining
plaintext locations and warns; delete it by hand if you no longer need it.
`auth login` keeps such a field too, and warns the same way, when it saves a
new sign-in over the profile. For a profile that is not in the DPAPI store,
`auth status` and `auth migrate` also read the fields by the method the
commands sign in with, which `SERVICENOW_AUTH_TYPE` can override, and never
advise deleting one that method or the saved one reads. A profile in the
DPAPI store refuses an override to a method its stored sign-in was not made
for and reads no field under one, so for it they follow the saved method, as
`forget-plaintext` does. `auth verify` and
`auth forget-plaintext` check the saved instance, method, username and client
ID against the ones the stored sign-in was made for, and refuse them when they
differ, with an error that says what is wrong with them;
`auth migrate`, in either output format, then reports that error instead of
advising the cleanup. When the environment overrides such a saved setting and
plaintext remains, the notice says the settings differ and advises
`servicenow auth verify --profile work` for the details; with no plaintext left it
prints nothing. On WSL2 and Windows
the first credential load of a legacy `file` profile migrates it automatically. A
profile saved with `--credential-store plaintext` keeps its plaintext by
choice, so `auth migrate` leaves it alone; move it with
`servicenow auth login --profile work --credential-store dpapi`. A profile that records
no instance, username (basic) or client ID (OAuth) cannot be migrated: the
error prints the full `auth login` command to run, filled in with the profile's
saved values and a placeholder for the missing one.

`servicenow auth status` and `servicenow doctor` report `credentialStore`, the
source the credential was read from: `os-keychain`, `config-file`
(`--credential-store plaintext`), `wsl-dpapi`, `windows-dpapi`, `environment`
(a `SERVICENOW_*` secret variable) or `legacy-config` (an inline `password` or
`token` field). They also list the plaintext locations that remain and any
orphaned records, and `servicenow doctor` checks the store for enrolled
profiles. `servicenow profile list` reports each profile's saved
`credential_store` setting instead: `keyring`, `plaintext`, `dpapi`, the
legacy `file`, or `configuration/environment` when none is saved.

The two `verified` fields answer different questions. In `auth status`,
`verified: true` means the instance accepted the credential and returned your
identity; `--offline` reports `verified: false` because it asks nothing. In
`auth verify`, `verified: true` means the profile's own stored sign-in can be
read and matches the profile, and only `--online` also checks it against the
instance (its `online` field says which). `auth verify` checks stored sign-ins
only: a legacy inline `password` or `token` field is refused with the next
step to store it.

`servicenow auth logout` and `servicenow profile remove` delete the store entry
and the record together. If the entry cannot be deleted, the command says so:
the leftover entry stays encrypted for the same Windows user. Both warn about
plaintext copies of the credential that remain on disk and list them in JSON
as `plaintextLocations`.

To avoid persistent credential storage entirely, set `SERVICENOW_PASSWORD` for
Basic authentication, `SERVICENOW_COOKIE` for an existing ServiceNow session,
`SERVICENOW_USER_TOKEN` for its matching anti-CSRF token, or `SERVICENOW_TOKEN`
for bearer/OAuth authentication. Environment variables take precedence over
credentials stored by a profile. Treat session values as passwords and never
put them in command arguments, shell history, or logs.

A stored credential is only used for the instance, auth type, username and
OAuth client id it was saved for. If `--instance`, `--username` or their
environment variables point a profile elsewhere, the command stops with "the
saved sign-in for PROFILE is for ..." and sends nothing, so a saved secret
never reaches another host. Sign in again for the new values, or supply the
secret through the environment variables above, which are used as given.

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

## Upgrading

Earlier versions could leave a credential in plaintext in `config.toml`:
version 0.1 wrote inline `password` and `token` fields, and versions 0.3.2 to
0.6.6 wrote a plaintext copy marked `credential_store = "file"`. Up to 0.5.2
that copy took `--insecure-storage` or a yes at a prompt; from 0.5.3 it was
also the automatic fallback when no keychain was available, as on WSL. The CLI
still reads both, but no sign-in creates them any more. Until a profile is
moved, it stays usable: a browser session or OAuth token the instance renews
is written back to the same `file` copy, and rewriting `config.toml` keeps the
0.1 fields.

A command that signs in with such a credential, `servicenow tui` and
`servicenow auth verify` included, prints one line on stderr, starting
`warning: profile work reads a plaintext copy of its credential from`, that
names the file and the command that fixes it. The TUI prints it before it
takes the screen. The notice never changes stdout, so JSON output stays
parseable, and `--quiet` turns it off. `servicenow auth status` and
`servicenow doctor` report the same plaintext in their own output
(`credentialStore` and `plaintextLocations`) instead, or print the notice
before their error when an online check fails before that output is
printed. A credential from a
`SERVICENOW_*` environment variable, and a profile saved with
`--credential-store plaintext`, which keeps its plaintext by choice, get no
notice.

On macOS and Linux, run the `servicenow auth login` command the notice names.
It stores the credential in the OS keychain and removes from `config.toml`
the plaintext field it replaces. A legacy `password` or `token` field the
sign-in does not use stays, and the sign-in warns and names it: delete it
from `config.toml` by hand if you no longer need it. Add `--secret-stdin` to pipe a password or token when not
at a terminal; a browser profile signs in through the browser again. Without a
keychain, as on a headless Linux host, the sign-in fails and names
`--credential-store plaintext`. Earlier versions wrote the `file` marker for
`--insecure-storage` too, so the notice for such a profile also names the
`servicenow auth login` command with `--credential-store plaintext`: run it if
you keep the plaintext on purpose, and the notice stops.

On WSL2 and Windows, the first command that signs in moves the credential into
the DPAPI store and prints where plaintext copies remain. Until they are gone,
each later command prints a notice that names the two steps:

```sh
servicenow auth verify --profile work
servicenow auth forget-plaintext --profile work
```

If you changed the plaintext secret after the move, `forget-plaintext` keeps
it, so the notice names
`servicenow auth login --profile work --credential-store dpapi` to store it
instead, or deleting it from `config.toml` by hand to keep the stored one.

A profile that cannot be moved automatically, because it records no instance,
username (basic) or client ID (OAuth), keeps the plaintext. A command signs
in with it only when the environment or a flag supplies the missing instance
or username, and its notice then names the full `servicenow auth login`
command with those values. A value the command cannot spell out, such as a
client ID the profile does not record, shows as a placeholder like `<id>`:
replace it with your own value before you run the command.
A legacy `password` or `token` field that the profile's sign-in does not use
stays after `forget-plaintext`; the notice names it, and you delete it from
`config.toml` by hand if you no longer need it.
[Credential stores](#credential-stores) covers migration in detail.

Removing the plaintext from `config.toml` does not remove it from backups or
copies of the file made earlier, so rotate a password or token that was ever
stored in plaintext.
