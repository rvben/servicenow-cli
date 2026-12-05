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
