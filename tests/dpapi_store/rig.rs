//! Shared rig for the fake-bridge integration tests: one temp tree per test
//! holding the config, the cache and the fake DPAPI store.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use assert_cmd::prelude::*;
use tempfile::TempDir;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const BRIDGE: &str = env!("CARGO_BIN_EXE_servicenow-test-bridge");

pub struct Rig {
    pub dir: TempDir,
    pub profile: String,
    pub distro: String,
}

impl Rig {
    /// A unique profile and distro per rig keep entry lock ids from colliding
    /// across tests, because the lock directory is outside the temp tree.
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let unique = dir
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .replace(['.', '_'], "");
        Self {
            profile: format!("p{unique}"),
            distro: format!("Distro{unique}"),
            dir,
        }
    }

    pub fn config_dir(&self) -> PathBuf {
        self.dir.path().join("servicenow")
    }

    pub fn config_path(&self) -> PathBuf {
        self.config_dir().join("config.toml")
    }

    pub fn records_path(&self) -> PathBuf {
        self.config_dir().join("enrollment.toml")
    }

    pub fn store_dir(&self) -> PathBuf {
        self.dir.path().join("fake-store")
    }

    pub fn keyring_dir(&self) -> PathBuf {
        self.dir.path().join("fake-keyring")
    }

    pub fn config(&self) -> String {
        std::fs::read_to_string(self.config_path()).unwrap_or_default()
    }

    pub fn records(&self) -> String {
        std::fs::read_to_string(self.records_path()).unwrap_or_default()
    }

    /// The fake store's entry files, which hold masked bytes, never plaintext.
    pub fn entries(&self) -> usize {
        dpapi_store::test_support::files_under(&self.store_dir())
            .map(|files| {
                files
                    .iter()
                    .filter(|file| file.extension().is_some_and(|ext| ext == "dpapi"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// The bytes of every entry file, in path order.
    pub fn entry_bytes(&self) -> Vec<Vec<u8>> {
        let mut files: Vec<_> = dpapi_store::test_support::files_under(&self.store_dir())
            .unwrap_or_default()
            .into_iter()
            .filter(|file| file.extension().is_some_and(|ext| ext == "dpapi"))
            .collect();
        files.sort();
        files
            .iter()
            .map(|file| std::fs::read(file).unwrap())
            .collect()
    }

    pub fn command(&self) -> Command {
        let mut command = Command::cargo_bin("servicenow").unwrap();
        command
            .env("XDG_CONFIG_HOME", self.dir.path())
            .env("SERVICENOW_CONFIG_DIR", self.config_dir())
            .env("XDG_CACHE_HOME", self.dir.path().join("cache"))
            .env(
                "SERVICENOW_CACHE_DIR",
                self.dir.path().join("cache/servicenow"),
            )
            .env("SERVICENOW_POWERSHELL", BRIDGE)
            .env("WSL_DISTRO_NAME", &self.distro)
            .env("DPAPI_FAKE_STORE", self.store_dir())
            .env("DPAPI_FAKE_DISTRO", &self.distro)
            .env("DPAPI_FAKE_GUID", "11111111-2222-3333-4444-555555555555")
            .env_remove("WSL_INTEROP")
            .env_remove("SERVICENOW_INSTANCE")
            .env_remove("SERVICENOW_USERNAME")
            .env_remove("SERVICENOW_PASSWORD")
            .env_remove("SERVICENOW_COOKIE")
            .env_remove("SERVICENOW_USER_TOKEN")
            .env_remove("SERVICENOW_TOKEN")
            .env_remove("SERVICENOW_AUTH_TYPE")
            .env_remove("SERVICENOW_PROFILE")
            .env_remove("SERVICENOW_READ_ONLY")
            .env_remove("SERVICENOW_VERBOSE")
            .env_remove("SERVICENOW_TEST_PAUSE")
            .env_remove("SERVICENOW_TEST_WRITE_FAULT")
            .env("SERVICENOW_TEST_KEYRING_DIR", self.keyring_dir());
        command
    }

    /// Runs the CLI with `stdin` and returns the finished process.
    pub fn run(&self, args: &[&str], stdin: &str) -> Output {
        self.run_with(args, stdin, &[])
    }

    pub fn run_with(&self, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Output {
        use std::io::Write;
        let mut command = self.command();
        command
            .args(args)
            .envs(env.iter().copied())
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

    /// Runs the CLI with a pseudo-terminal as its stdin and stdout, feeding
    /// `input` to its prompts, through the system `script` utility.
    pub fn run_in_terminal(&self, args: &[&str], input: &str) -> Output {
        use std::io::Write;
        let cli = self.command();
        let mut command = Command::new("script");
        #[cfg(target_os = "macos")]
        command
            .args(["-q", "/dev/null"])
            .arg(cli.get_program())
            .args(args);
        #[cfg(not(target_os = "macos"))]
        {
            let quoted: Vec<String> =
                std::iter::once(cli.get_program().to_string_lossy().into_owned())
                    .chain(args.iter().map(|arg| format!("'{arg}'")))
                    .collect();
            command.args(["-qec", &quoted.join(" "), "/dev/null"]);
        }
        for (key, value) in cli.get_envs() {
            match value {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            };
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        // The prompt reads after the process starts; a short wait keeps the
        // input from being discarded when the terminal is configured.
        std::thread::sleep(std::time::Duration::from_millis(700));
        stdin.write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    }

    /// `init` for a basic profile against `server` with the given store.
    pub fn init_basic(&self, server: &MockServer, store: &str, secret: &str) -> Output {
        self.run(
            &[
                "init",
                "--profile",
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
            &format!("{secret}\n"),
        )
    }

    /// Writes a legacy config with an inline basic password.
    pub fn seed_legacy(&self, server: &MockServer, marker: Option<&str>, secret: &str) {
        std::fs::create_dir_all(self.config_dir()).unwrap();
        let marker = marker
            .map(|marker| format!("credential_store = \"{marker}\"\n"))
            .unwrap_or_default();
        std::fs::write(
            self.config_path(),
            format!(
                "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\n{marker}\n[profiles.{p}.credential]\nkind = \"basic\"\nusername = \"alice\"\npassword = \"{secret}\"\n",
                p = self.profile,
                uri = server.uri(),
            ),
        )
        .unwrap();
    }

    /// Writes a legacy config with an inline OAuth credential. `refresh` is
    /// the refresh token, if any; the access token is already expired.
    pub fn seed_legacy_oauth(&self, server: &MockServer, refresh: Option<&str>, client_id: &str) {
        std::fs::create_dir_all(self.config_dir()).unwrap();
        let refresh = refresh
            .map(|token| format!("refresh_token = \"{token}\"\n"))
            .unwrap_or_default();
        std::fs::write(
            self.config_path(),
            format!(
                "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"oauth\"\nclient_id = \"{client_id}\"\ncredential_store = \"file\"\n\n[profiles.{p}.credential]\nkind = \"oauth\"\naccess_token = \"old-access\"\nexpires_at = 1\n{refresh}",
                p = self.profile,
                uri = server.uri(),
            ),
        )
        .unwrap();
    }
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("{error}: {}", stdout(output)))
}

/// Whether the CLI under test treats this host as one with the DPAPI store,
/// as `dpapi::is_dpapi_platform` decides it with the environment `Rig` sets
/// (`WSL_DISTRO_NAME` set, `WSL_INTEROP` removed).
pub fn dpapi_platform() -> bool {
    cfg!(windows)
        || (cfg!(target_os = "linux")
            && std::fs::read_to_string("/proc/sys/kernel/osrelease")
                .is_ok_and(|value| value.to_ascii_lowercase().contains("microsoft")))
}

/// A server that answers the sign-in probe and `auth status` for any caller.
pub async fn user_server() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/now/table/sys_user"))
        .and(query_param(
            "sysparm_query",
            "sys_id=javascript:gs.getUserID()",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": [{
                "sys_id": "0123456789abcdef0123456789abcdef",
                "user_name": "alice",
                "name": "Alice"
            }]
        })))
        .mount(&server)
        .await;
    server
}

pub fn basic_header(user: &str, secret: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{secret}"))
    )
}

/// Mounts a mock requiring `Authorization` to equal `expected`, expecting
/// `calls` hits.
pub async fn expect_auth(server: &MockServer, expected: &str, calls: u64) {
    server.reset().await;
    Mock::given(method("GET"))
        .and(path("/api/now/table/sys_user"))
        .and(header("authorization", expected))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "result": [{"sys_id": "0123456789abcdef0123456789abcdef", "user_name": "alice", "name": "Alice"}]
        })))
        .expect(calls)
        .mount(server)
        .await;
}

/// A CLI process started in the background, with stdin already delivered.
pub struct Running {
    child: Option<std::process::Child>,
}

impl Running {
    pub fn is_running(&mut self) -> bool {
        self.child.as_mut().unwrap().try_wait().unwrap().is_none()
    }

    /// Waits up to `limit` for the process to finish.
    pub fn finish_within(&mut self, limit: std::time::Duration) -> bool {
        let started = std::time::Instant::now();
        while started.elapsed() < limit {
            if !self.is_running() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        false
    }

    pub fn wait(mut self) -> Output {
        let _ = self.finish_within(std::time::Duration::from_secs(60));
        self.child.take().unwrap().wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(child) = self.child.as_mut()
            && child.try_wait().ok().flatten().is_none()
        {
            let _ = child.kill();
        }
    }
}

impl Rig {
    pub fn spawn(&self, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Running {
        use std::io::Write;
        let mut command = self.command();
        command
            .args(args)
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let mut input = child.stdin.take().unwrap();
        input.write_all(stdin.as_bytes()).unwrap();
        drop(input);
        Running { child: Some(child) }
    }

    /// Waits up to 30 s for the pause point `name` to report that a process
    /// reached it.
    pub fn wait_reached(&self, name: &str) {
        let reached = self.config_dir().join(format!("{name}.reached"));
        let started = std::time::Instant::now();
        while !reached.exists() {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(30),
                "{name} was never reached"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    pub fn release(&self, name: &str) {
        std::fs::create_dir_all(self.config_dir()).unwrap();
        std::fs::write(self.config_dir().join(format!("{name}.go")), b"").unwrap();
    }
}
