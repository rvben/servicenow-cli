//! End-to-end tests of the native Windows DPAPI store. They use the real
//! store, so each test signs in under a unique profile and logs out when it
//! ends, even on failure.
#![cfg(windows)]

use std::io::Write;
use std::process::{Command, Output, Stdio};

use assert_cmd::prelude::*;
use tempfile::TempDir;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SECRET: &str = "windows-test-secret";

struct Session {
    home: TempDir,
    profile: String,
}

impl Session {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        Self {
            home: TempDir::new().unwrap(),
            profile: format!("wintest{}x{nanos}", std::process::id()),
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("servicenow").unwrap();
        command
            .env("APPDATA", self.home.path())
            .env("SERVICENOW_CONFIG_DIR", self.home.path().join("servicenow"))
            .env("SERVICENOW_CACHE_DIR", self.home.path().join("cache"))
            .env_remove("SERVICENOW_INSTANCE")
            .env_remove("SERVICENOW_USERNAME")
            .env_remove("SERVICENOW_PASSWORD")
            .env_remove("SERVICENOW_COOKIE")
            .env_remove("SERVICENOW_USER_TOKEN")
            .env_remove("SERVICENOW_TOKEN")
            .env_remove("SERVICENOW_AUTH_TYPE")
            .env_remove("SERVICENOW_PROFILE")
            .env_remove("SERVICENOW_READ_ONLY");
        command
    }

    fn run(&self, args: &[&str], stdin: &str) -> Output {
        let mut command = self.command();
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn login(&self, server: &MockServer, store: &str) -> Output {
        self.run(
            &[
                "auth",
                "login",
                &self.profile,
                "--instance",
                &server.uri(),
                "--method",
                "basic",
                "--username",
                "alice",
                "--secret-stdin",
                "--credential-store",
                store,
            ],
            &format!("{SECRET}\n"),
        )
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.home.path().join("servicenow").join("config.toml"))
            .unwrap_or_default()
    }

    fn records(&self) -> String {
        std::fs::read_to_string(self.home.path().join("servicenow").join("enrollment.toml"))
            .unwrap_or_default()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.run(&["auth", "logout", "--profile", &self.profile], "");
    }
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

async fn server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/now/table/sys_user"))
        .and(query_param(
            "sysparm_query",
            "sys_id=javascript:gs.getUserID()",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": [{"sys_id": "0123456789abcdef0123456789abcdef", "user_name": "alice", "name": "Alice"}]
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/now/table/incident"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"result": []})))
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn sign_in_keeps_the_secret_out_of_the_config_and_records_the_backend() {
    let session = Session::new();
    let server = server().await;
    let output = session.login(&server, "dpapi");
    assert!(output.status.success(), "{}", text(&output));
    let config = session.config();
    assert!(config.contains("credential_store = \"dpapi\""), "{config}");
    assert!(!config.contains(SECRET), "{config}");
    assert!(
        session.records().contains("windows-dpapi"),
        "{}",
        session.records()
    );
}

#[tokio::test]
async fn the_stored_credential_authenticates_requests_and_status_names_the_store() {
    let session = Session::new();
    let server = server().await;
    assert!(session.login(&server, "dpapi").status.success());
    server.reset().await;
    use base64::Engine;
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("alice:{SECRET}"))
    );
    Mock::given(method("GET"))
        .and(path("/api/now/table/sys_user"))
        .and(header("authorization", expected.as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": [{"sys_id": "0123456789abcdef0123456789abcdef", "user_name": "alice", "name": "Alice"}]
        })))
        .expect(1)
        .mount(&server)
        .await;
    let status = session.run(
        &[
            "auth",
            "status",
            "--profile",
            &session.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(status.status.success(), "{}", text(&status));
    let report: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(report["credentialStore"], "windows-dpapi");
    server.verify().await;
}

#[tokio::test]
async fn doctor_passes_its_store_check() {
    let session = Session::new();
    let server = server().await;
    assert!(session.login(&server, "dpapi").status.success());
    let doctor = session.run(&["doctor", "--profile", &session.profile, "-o", "json"], "");
    assert!(doctor.status.success(), "{}", text(&doctor));
    let report: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let store = report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == "dpapi_store")
        .expect("a dpapi_store check");
    assert_eq!(store["ok"], true);
}

#[tokio::test]
async fn the_keyring_store_is_refused_on_windows() {
    let session = Session::new();
    let server = server().await;
    let output = session.login(&server, "keyring");
    assert!(!output.status.success());
    assert!(
        text(&output).contains("--credential-store dpapi"),
        "{}",
        text(&output)
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn logout_removes_the_record_and_later_requests_send_nothing() {
    let session = Session::new();
    let server = server().await;
    assert!(session.login(&server, "dpapi").status.success());
    let logout = session.run(&["auth", "logout", "--profile", &session.profile], "");
    assert!(logout.status.success(), "{}", text(&logout));
    assert!(
        !session.records().contains(&session.profile),
        "{}",
        session.records()
    );
    server.reset().await;
    let next = session.run(&["auth", "status", "--profile", &session.profile], "");
    assert!(!next.status.success());
    assert!(
        text(&next).contains("No password configured"),
        "{}",
        text(&next)
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

/// A legacy inline password migrates on the first command, which prints the
/// migration advice; each later command prints one notice naming the cleanup
/// until it is done.
#[tokio::test]
async fn copies_left_after_migration_print_a_notice_until_they_are_removed() {
    const NOTICE: &str = "plaintext copy of its credential";
    let session = Session::new();
    let server = server().await;
    let dir = session.home.path().join("servicenow");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            p = session.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    let list = || session.run(&["incidents", "list", "--profile", &session.profile], "");

    let first = list();
    assert!(first.status.success(), "{}", text(&first));
    let first = String::from_utf8_lossy(&first.stderr).into_owned();
    assert!(first.contains("now in the Windows DPAPI store"), "{first}");
    assert_eq!(first.matches(NOTICE).count(), 0, "{first}");

    let second = list();
    assert!(second.status.success(), "{}", text(&second));
    let notice = String::from_utf8_lossy(&second.stderr).into_owned();
    assert_eq!(notice.matches(NOTICE).count(), 1, "{notice}");
    assert!(!String::from_utf8_lossy(&second.stdout).contains("plaintext"));
    let commands: Vec<&str> = notice.split('`').skip(1).step_by(2).collect();
    assert_eq!(
        commands,
        [
            format!("servicenow auth verify --profile {}", session.profile),
            format!(
                "servicenow auth forget-plaintext --profile {}",
                session.profile
            ),
        ],
        "{notice}"
    );
    for command in commands {
        let args: Vec<&str> = command.split(' ').skip(1).collect();
        let step = session.run(&args, "");
        assert!(step.status.success(), "{command}: {}", text(&step));
        // `auth verify` reads the store, and the copies are still there.
        let reports = String::from_utf8_lossy(&step.stderr)
            .matches(NOTICE)
            .count();
        let expected = usize::from(args[1] == "verify");
        assert_eq!(reports, expected, "{command}: {}", text(&step));
    }
    assert!(!session.config().contains(SECRET), "{}", session.config());

    let after = list();
    assert!(after.status.success(), "{}", text(&after));
    let after = String::from_utf8_lossy(&after.stderr).into_owned();
    assert!(!after.contains("plaintext"), "{after}");
}

fn seed(session: &Session, server: &MockServer, lines: &str) {
    let dir = session.home.path().join("servicenow");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\n{lines}",
            p = session.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
}

/// A legacy profile without a username cannot move automatically: it keeps
/// its plaintext. `auth migrate` reads only the saved values, so the notice
/// for a command given the username names the full sign-in with it, and
/// following it moves the credential into the store.
#[tokio::test]
async fn an_incomplete_profile_keeps_its_plaintext_and_the_notice_names_the_full_sign_in() {
    const NOTICE: &str = "plaintext copy of its credential";
    let session = Session::new();
    let server = server().await;
    seed(&session, &server, &format!("password = \"{SECRET}\"\n"));
    let list = session.run(
        &[
            "--username",
            "alice",
            "incidents",
            "list",
            "--profile",
            &session.profile,
        ],
        "",
    );
    assert!(list.status.success(), "{}", text(&list));
    let notice = String::from_utf8_lossy(&list.stderr).into_owned();
    assert_eq!(notice.matches(NOTICE).count(), 1, "{notice}");
    let commands: Vec<&str> = notice.split('`').skip(1).step_by(2).collect();
    assert_eq!(
        commands,
        [format!(
            "servicenow auth login --profile {} --instance={} --method=basic --username=alice",
            session.profile,
            server.uri()
        )],
        "{notice}"
    );
    assert!(session.config().contains(SECRET), "{}", session.config());

    // `auth migrate` itself reports the missing username and names a sign-in.
    let migrate = session.run(&["auth", "migrate", "--profile", &session.profile], "");
    assert!(!migrate.status.success());
    assert!(
        text(&migrate).contains("records no username"),
        "{}",
        text(&migrate)
    );
    assert!(text(&migrate).contains("auth login"), "{}", text(&migrate));

    let mut login: Vec<&str> = commands[0].split(' ').skip(1).collect();
    login.push("--secret-stdin");
    let signed_in = session.run(&login, &format!("{SECRET}\n"));
    assert!(signed_in.status.success(), "{}", text(&signed_in));
    assert!(!session.config().contains(SECRET), "{}", session.config());
}

/// A legacy field the sign-in does not use survives `forget-plaintext`, so
/// the notice names it to delete by hand, and stops once it is gone.
#[tokio::test]
async fn an_unused_legacy_field_left_after_cleanup_is_named_to_delete_by_hand() {
    const TOKEN: &str = "windows-unused-token";
    let session = Session::new();
    let server = server().await;
    seed(
        &session,
        &server,
        &format!("username = \"alice\"\npassword = \"{SECRET}\"\ntoken = \"{TOKEN}\"\n"),
    );
    let list = || session.run(&["incidents", "list", "--profile", &session.profile], "");
    let first = list();
    assert!(first.status.success(), "{}", text(&first));
    for step in ["verify", "forget-plaintext"] {
        let out = session.run(&["auth", step, "--profile", &session.profile], "");
        assert!(out.status.success(), "{step}: {}", text(&out));
    }
    assert!(!session.config().contains(SECRET), "{}", session.config());
    assert!(session.config().contains(TOKEN), "{}", session.config());

    let left = list();
    assert!(left.status.success(), "{}", text(&left));
    let notice = String::from_utf8_lossy(&left.stderr).into_owned();
    assert_eq!(notice.lines().count(), 1, "{notice}");
    assert!(
        notice.contains("still holds the legacy `token` field"),
        "{notice}"
    );
    assert!(notice.contains("delete it by hand"), "{notice}");
    assert!(!notice.contains("forget-plaintext --profile"), "{notice}");

    let config = session
        .config()
        .replace(&format!("token = \"{TOKEN}\"\n"), "");
    std::fs::write(
        session.home.path().join("servicenow").join("config.toml"),
        config,
    )
    .unwrap();
    let after = list();
    assert!(after.status.success(), "{}", text(&after));
    let after = String::from_utf8_lossy(&after.stderr).into_owned();
    assert!(!after.contains("plaintext"), "{after}");
    assert!(!after.contains("legacy"), "{after}");
}

/// The notice's sign-in, pasted into PowerShell, authenticates as the
/// username given: a quote in it is doubled for PowerShell, not escaped the
/// POSIX way.
#[tokio::test]
async fn the_notice_sign_in_pasted_into_powershell_keeps_the_username() {
    use base64::Engine;
    const NOTICE: &str = "plaintext copy of its credential";
    const USERNAME: &str = "O'Brien Smith";
    let session = Session::new();
    let server = server().await;
    seed(&session, &server, &format!("password = \"{SECRET}\"\n"));
    let list = session.run(
        &[
            "--username",
            USERNAME,
            "incidents",
            "list",
            "--profile",
            &session.profile,
        ],
        "",
    );
    assert!(list.status.success(), "{}", text(&list));
    let notice = String::from_utf8_lossy(&list.stderr).into_owned();
    assert_eq!(notice.matches(NOTICE).count(), 1, "{notice}");
    let command = notice.split('`').nth(1).unwrap();
    assert!(command.ends_with("--username='O''Brien Smith'"), "{notice}");

    // The command as PowerShell runs it, `servicenow` on its PATH. The script
    // goes in encoded, so no quoting of this harness's own is involved.
    let base = session.command();
    let mut run = Command::new("powershell");
    for (key, value) in base.get_envs() {
        match value {
            Some(value) => run.env(key, value),
            None => run.env_remove(key),
        };
    }
    let bin = std::path::Path::new(base.get_program()).parent().unwrap();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs = vec![bin.to_path_buf()];
    dirs.extend(std::env::split_paths(&path));
    let script = format!("'{SECRET}' | {command} --secret-stdin\nexit $LASTEXITCODE");
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let before = server.received_requests().await.unwrap().len();
    let signed_in = run
        .env("PATH", std::env::join_paths(dirs).unwrap())
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand"])
        .arg(base64::engine::general_purpose::STANDARD.encode(utf16))
        .output()
        .unwrap();
    assert!(
        signed_in.status.success(),
        "{command}: {}",
        text(&signed_in)
    );
    let sent: Vec<String> = server.received_requests().await.unwrap()[before..]
        .iter()
        .filter_map(|request| request.headers.get("authorization"))
        .map(|value| value.to_str().unwrap().to_owned())
        .collect();
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{USERNAME}:{SECRET}"))
    );
    assert!(!sent.is_empty(), "{command}");
    assert!(
        sent.iter().all(|header| *header == expected),
        "{command}: {sent:?}"
    );
    assert!(!session.config().contains(SECRET), "{}", session.config());
}

/// A username Windows PowerShell 5.1 cannot pass to a native command intact
/// (one holding a double quote, or ending in a backslash) shows as a
/// placeholder in the notice's sign-in, never as a command that would sign in
/// as someone else.
#[tokio::test]
async fn the_notice_puts_a_placeholder_for_a_username_powershell_cannot_pass() {
    for username in ["O\"Brien Smith", "DOMAIN user\\"] {
        let session = Session::new();
        let server = server().await;
        seed(&session, &server, &format!("password = \"{SECRET}\"\n"));
        let list = session.run(
            &[
                "--username",
                username,
                "incidents",
                "list",
                "--profile",
                &session.profile,
            ],
            "",
        );
        assert!(list.status.success(), "{}", text(&list));
        let notice = String::from_utf8_lossy(&list.stderr).into_owned();
        let command = notice.split('`').nth(1).unwrap();
        assert!(command.ends_with("--username=<name>"), "{notice}");
    }
}
