//! The stderr notice for a credential kept in plaintext the user never chose,
//! driven through the real CLI against the fake bridge and wiremock.
#![cfg(all(unix, feature = "test-bridge"))]

#[path = "dpapi_store/rig.rs"]
#[allow(dead_code)]
mod rig;

use std::process::{Command, Output};

use base64::Engine as _;

use rig::{Rig, dpapi_platform, json, stderr, stdout, user_server};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const SECRET: &str = "s3cret-pw-1";

/// What every plaintext notice says, for counting them on stderr.
const NOTICE: &str = "plaintext copy of its credential";

/// Writes a basic profile whose section holds `lines` after its instance and
/// username.
fn seed_basic(rig: &Rig, server: &MockServer, lines: &str) {
    seed(rig, server, "auth_type = \"basic\"\n", lines);
}

/// Writes the profile with `auth_type`, which may be empty, as earlier
/// versions left it out, and `lines` after its instance and username.
fn seed(rig: &Rig, server: &MockServer, auth_type: &str, lines: &str) {
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\n{auth_type}username = \"alice\"\n{lines}",
            p = rig.profile,
            uri = server.uri(),
            lines = lines.replace("PROFILE", &rig.profile),
        ),
    )
    .unwrap();
}

/// The `file` marker with a credential table: an earlier version's plaintext,
/// saved either by `--insecure-storage` or because no keychain was available.
fn file_layout() -> String {
    format!(
        "credential_store = \"file\"\n\n[profiles.PROFILE.credential]\nkind = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n"
    )
}

/// The legacy layouts whose plaintext the user may never have chosen, each
/// with whether it is the `file` marker: an inline `password` field, and
/// the `file` marker.
fn unchosen_layouts() -> [(String, bool); 2] {
    [
        (format!("password = \"{SECRET}\"\n"), false),
        (file_layout(), true),
    ]
}

/// An ordinary command that authenticates, with `extra` arguments.
fn list_users(rig: &Rig, extra: &[&str]) -> Output {
    list_users_with(rig, extra, &[])
}

/// `list_users` with `env` set.
fn list_users_with(rig: &Rig, extra: &[&str], env: &[(&str, &str)]) -> Output {
    // The `=` form, which also takes a name that starts with '-'.
    let profile = format!("--profile={}", rig.profile);
    let mut args = vec![
        "tables",
        "list",
        "sys_user",
        "--query",
        "sys_id=javascript:gs.getUserID()",
        &profile,
    ];
    args.extend_from_slice(extra);
    rig.run_with(&args, "", env)
}

/// On a DPAPI platform the first load migrates a legacy profile and prints
/// the migration advice, not the notice; later loads find the copies left.
fn migrate_first(rig: &Rig, env: &[(&str, &str)]) {
    if dpapi_platform() {
        let first = list_users_with(rig, &[], env);
        assert!(first.status.success(), "{}", stderr(&first));
        let text = stderr(&first);
        assert!(text.contains("now in the Windows DPAPI store"), "{text}");
        assert_eq!(text.matches(NOTICE).count(), 0, "{text}");
    }
}

/// `migrate_first` for a test whose server answers nothing: on a DPAPI
/// platform `auth migrate` moves the profile into the store without a
/// request, so later loads find the copies left.
fn migrate_offline(rig: &Rig) {
    if dpapi_platform() {
        let out = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
        assert!(out.status.success(), "{}", stderr(&out));
    }
}

/// The backquoted commands in the notice line on stderr, as arguments.
fn notice_commands(output: &Output) -> Vec<Vec<String>> {
    let text = stderr(output);
    let line = text
        .lines()
        .find(|line| line.contains(NOTICE))
        .unwrap_or_else(|| panic!("no notice in {text}"));
    line.split('`')
        .skip(1)
        .step_by(2)
        .map(|command| command.split(' ').skip(1).map(String::from).collect())
        .collect()
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_string()).collect()
}

#[tokio::test]
async fn a_command_on_plaintext_the_user_never_chose_prints_one_notice_naming_the_fix() {
    for (layout, marked_file) in unchosen_layouts() {
        let rig = Rig::new();
        let server = user_server().await;
        seed_basic(&rig, &server, &layout);
        migrate_first(&rig, &[]);

        let out = list_users(&rig, &[]);
        assert!(out.status.success(), "{}", stderr(&out));
        assert_eq!(json(&out)["result"][0]["user_name"], "alice");
        assert!(!stdout(&out).contains("plaintext"), "{}", stdout(&out));
        let text = stderr(&out);
        assert_eq!(text.matches(NOTICE).count(), 1, "{text}");
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(
            text.contains(&rig.config_path().display().to_string()),
            "{text}"
        );
        let p = rig.profile.as_str();
        let expected = if dpapi_platform() {
            vec![
                args(&["auth", "verify", "--profile", p]),
                args(&["auth", "forget-plaintext", "--profile", p]),
            ]
        } else if marked_file {
            vec![
                args(&["auth", "login", "--profile", p]),
                args(&[
                    "auth",
                    "login",
                    "--profile",
                    p,
                    "--credential-store",
                    "plaintext",
                ]),
            ]
        } else {
            vec![args(&["auth", "login", "--profile", p])]
        };
        assert_eq!(notice_commands(&out), expected, "{text}");
    }
}

#[tokio::test]
async fn following_the_notice_removes_the_plaintext_and_the_notice() {
    for (layout, _) in unchosen_layouts() {
        let rig = Rig::new();
        let server = user_server().await;
        seed_basic(&rig, &server, &layout);
        follow_the_notice(&rig, &[]);
    }
}

/// The notice's commands also work for a profile whose name starts with '-',
/// which a command reads as an option unless it is attached with `=`, and
/// for one without `auth_type`, which earlier versions read as basic.
#[tokio::test]
async fn the_notice_names_commands_that_work_for_any_profile() {
    let cases = [
        (true, "auth_type = \"basic\"\n"),
        (false, ""),
        (true, ""),
        // A blank method reads as unset, so as basic.
        (false, "auth_type = \"  \"\n"),
    ];
    for (option_like, auth_type) in cases {
        for (layout, _) in unchosen_layouts() {
            let mut rig = Rig::new();
            if option_like {
                rig.profile = format!("-{}", rig.profile);
            }
            let server = user_server().await;
            seed(&rig, &server, auth_type, &layout);
            follow_the_notice(&rig, &[]);
        }
    }
}

/// For a profile without `auth_type`, `SERVICENOW_AUTH_TYPE` selects the
/// method the credential is read with, and the notice names that method.
#[tokio::test]
async fn the_notice_names_the_method_the_environment_selects() {
    if dpapi_platform() {
        // There the first load migrates by the saved values, not these; the
        // unit tests cover the notice's DPAPI remedy for them.
        return;
    }
    let rig = Rig::new();
    let server = user_server().await;
    seed(&rig, &server, "", &format!("token = \"{SECRET}\"\n"));
    follow_the_notice(&rig, &[("SERVICENOW_AUTH_TYPE", "bearer")]);
}

/// `SERVICENOW_PROFILE` sets the `--profile` option, which `auth login`
/// refuses beside a positional name, so the notice names the option.
#[tokio::test]
async fn the_notice_commands_work_with_the_profile_from_the_environment() {
    for (layout, _) in unchosen_layouts() {
        let rig = Rig::new();
        let server = user_server().await;
        seed_basic(&rig, &server, &layout);
        follow_the_notice(&rig, &[("SERVICENOW_PROFILE", rig.profile.as_str())]);
    }
}

/// An instance or username the section does not save, taken from the
/// environment, is named in the sign-in the notice gives, since `auth login`
/// resumes only what the section saves.
#[tokio::test]
async fn the_notice_names_the_instance_and_username_the_environment_supplies() {
    if dpapi_platform() {
        // There the first load migrates by the saved values, not these; the
        // unit tests cover the notice's DPAPI remedy for them.
        return;
    }
    for missing in ["instance", "username"] {
        for (layout, _) in unchosen_layouts() {
            let rig = Rig::new();
            let server = user_server().await;
            let uri = server.uri();
            let (saved, env) = if missing == "instance" {
                (
                    "username = \"alice\"\n".to_owned(),
                    ("SERVICENOW_INSTANCE", uri.as_str()),
                )
            } else {
                (
                    format!("instance = \"{uri}\"\n"),
                    ("SERVICENOW_USERNAME", "alice"),
                )
            };
            std::fs::create_dir_all(rig.config_dir()).unwrap();
            std::fs::write(
                rig.config_path(),
                format!(
                    "active_profile = \"{p}\"\n\n[profiles.{p}]\nauth_type = \"basic\"\n{saved}{lines}",
                    p = rig.profile,
                    lines = layout.replace("PROFILE", &rig.profile),
                ),
            )
            .unwrap();
            let notice = notice_commands(&list_users_with(&rig, &[], &[env]));
            assert!(
                notice[0].contains(&format!("--{missing}={}", env.1)),
                "{missing}: {notice:?}"
            );
            follow_the_notice(&rig, &[env]);
        }
    }
}

/// A saved redirect URI holding a password never reaches stderr: the notice
/// names the sign-in with a placeholder for it.
#[tokio::test]
async fn the_notice_never_prints_a_password_in_the_saved_redirect_uri() {
    if dpapi_platform() {
        // There the first load migrates, and the notice follows later.
        return;
    }
    const PASSWORD: &str = "fixture-redirect-password";
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\nauth_type = \"oauth\"\nclient_id = \"c\"\nredirect_uri = \"http://u:{PASSWORD}@127.0.0.1:9000/cb\"\ntoken = \"{SECRET}\"\n",
            p = rig.profile,
        ),
    )
    .unwrap();
    let uri = server.uri();
    let out = list_users_with(&rig, &[], &[("SERVICENOW_INSTANCE", uri.as_str())]);
    let text = stderr(&out);
    assert!(!text.contains(PASSWORD), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    let notice = notice_commands(&out);
    assert!(
        notice[0].contains(&"--redirect-uri=<uri>".to_owned()),
        "{notice:?}"
    );
}

/// Runs the commands the notice names with `env` set, answering a sign-in
/// with the secret, then checks the plaintext and the notice are gone.
fn follow_the_notice(rig: &Rig, env: &[(&str, &str)]) {
    migrate_first(rig, env);
    let out = list_users_with(rig, &[], env);
    let mut commands = notice_commands(&out);
    if !dpapi_platform() {
        // The first command moves the credential to the keychain; a second
        // one keeps it in plaintext instead.
        commands.truncate(1);
    }
    for command in commands {
        let mut command: Vec<&str> = command.iter().map(String::as_str).collect();
        let stdin = if command.contains(&"login") {
            command.push("--secret-stdin");
            format!("{SECRET}\n")
        } else {
            String::new()
        };
        let step = rig.run_with(&command, &stdin, env);
        assert!(step.status.success(), "{command:?}: {}", stderr(&step));
    }
    assert!(!rig.config().contains(SECRET), "{}", rig.config());

    let after = list_users_with(rig, &[], env);
    assert!(after.status.success(), "{}", stderr(&after));
    assert!(!stderr(&after).contains("plaintext"), "{}", stderr(&after));
}

#[tokio::test]
async fn plaintext_by_choice_prints_no_notice() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(
        rig.init_basic(&server, "plaintext", SECRET)
            .status
            .success()
    );
    assert!(rig.config().contains(SECRET), "{}", rig.config());

    let out = list_users(&rig, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains("plaintext"), "{}", stderr(&out));
}

#[tokio::test]
async fn quiet_and_auth_status_print_no_plaintext_notice() {
    let rig = Rig::new();
    let server = user_server().await;
    seed_basic(&rig, &server, &format!("password = \"{SECRET}\"\n"));
    migrate_first(&rig, &[]);
    // The positive control: without --quiet the same load prints it.
    let loud = list_users(&rig, &[]);
    assert_eq!(
        stderr(&loud).matches(NOTICE).count(),
        1,
        "{}",
        stderr(&loud)
    );

    let quiet = list_users(&rig, &["--quiet"]);
    assert!(quiet.status.success(), "{}", stderr(&quiet));
    assert_eq!(
        stderr(&quiet).matches(NOTICE).count(),
        0,
        "{}",
        stderr(&quiet)
    );

    // `auth status` reports the plaintext in its own output instead.
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", stderr(&status));
    assert_eq!(
        stderr(&status).matches(NOTICE).count(),
        0,
        "{}",
        stderr(&status)
    );
    let report = json(&status);
    if dpapi_platform() {
        assert_eq!(
            report["plaintextLocations"].as_array().unwrap().len(),
            1,
            "{report}"
        );
    } else {
        assert_eq!(report["credentialStore"], "legacy-config", "{report}");
    }
}

#[tokio::test]
async fn keeping_a_file_profile_in_plaintext_on_purpose_ends_the_notice() {
    if dpapi_platform() {
        // There the first command moves a `file` profile into the store.
        return;
    }
    let rig = Rig::new();
    let server = user_server().await;
    seed_basic(&rig, &server, &file_layout());
    let out = list_users(&rig, &[]);
    let keep = notice_commands(&out).pop().unwrap();
    let mut keep: Vec<&str> = keep.iter().map(String::as_str).collect();
    assert_eq!(keep[keep.len() - 1], "plaintext", "{keep:?}");
    keep.push("--secret-stdin");
    let step = rig.run(&keep, &format!("{SECRET}\n"));
    assert!(step.status.success(), "{}", stderr(&step));
    assert!(
        rig.config().contains("credential_store = \"plaintext\""),
        "{}",
        rig.config()
    );

    let after = list_users(&rig, &[]);
    assert!(after.status.success(), "{}", stderr(&after));
    assert!(!stderr(&after).contains("plaintext"), "{}", stderr(&after));
}

#[tokio::test]
async fn an_environment_credential_prints_no_notice() {
    let rig = Rig::new();
    let server = user_server().await;
    seed_basic(&rig, &server, &format!("password = \"{SECRET}\"\n"));
    let env = rig.run_with(
        &[
            "tables",
            "list",
            "sys_user",
            "--query",
            "sys_id=javascript:gs.getUserID()",
            "--profile",
            &rig.profile,
        ],
        "",
        &[("SERVICENOW_PASSWORD", "env-secret-1")],
    );
    assert!(env.status.success(), "{}", stderr(&env));
    assert!(!stderr(&env).contains("plaintext"), "{}", stderr(&env));

    // The positive control: without the environment secret the same profile
    // prints the notice.
    migrate_first(&rig, &[]);
    let loud = list_users(&rig, &[]);
    assert_eq!(
        stderr(&loud).matches(NOTICE).count(),
        1,
        "{}",
        stderr(&loud)
    );
}

#[tokio::test]
async fn auth_verify_of_a_file_profile_prints_the_notice_unless_quiet() {
    let rig = Rig::new();
    let server = user_server().await;
    seed_basic(&rig, &server, &file_layout());
    for online in [false, true] {
        let mut words = vec!["auth", "verify", "--profile", rig.profile.as_str()];
        if online {
            words.push("--online");
        }
        let out = rig.run(&words, "");
        assert!(out.status.success(), "{words:?}: {}", stderr(&out));
        let text = stderr(&out);
        assert_eq!(text.matches(NOTICE).count(), 1, "{words:?}: {text}");
        assert!(!stdout(&out).contains("plaintext"), "{}", stdout(&out));

        words.push("--quiet");
        let quiet = rig.run(&words, "");
        assert!(quiet.status.success(), "{words:?}: {}", stderr(&quiet));
        assert!(!stderr(&quiet).contains(NOTICE), "{}", stderr(&quiet));
    }
}

/// `auth verify --online` prints the notice before its online check, so a
/// failing check does not hide it.
#[tokio::test]
async fn a_failing_online_verify_still_prints_the_notice() {
    let rig = Rig::new();
    // Answers nothing, so the online check fails.
    let server = MockServer::start().await;
    seed_basic(&rig, &server, &file_layout());
    let out = rig.run(
        &["auth", "verify", "--online", "--profile", &rig.profile],
        "",
    );
    assert!(!out.status.success(), "{}", stdout(&out));
    let text = stderr(&out);
    assert_eq!(text.matches(NOTICE).count(), 1, "{text}");
}

/// `auth status` and `doctor` report the plaintext in their own output only
/// when their online checks succeed, so a failing one prints the notice
/// before the error envelope, unless `--quiet`.
#[tokio::test]
async fn a_failing_auth_status_or_doctor_still_prints_the_notice() {
    let rig = Rig::new();
    // Answers nothing, so the online check fails.
    let server = MockServer::start().await;
    seed_basic(&rig, &server, &file_layout());
    migrate_offline(&rig);
    for command in [&["auth", "status"][..], &["doctor"][..]] {
        let profile = ["--profile", rig.profile.as_str()];
        let out = rig.run(&[command, &profile[..]].concat(), "");
        assert!(!out.status.success(), "{command:?}: {}", stdout(&out));
        let text = stderr(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{command:?}: {text}");
        assert!(
            lines[0].starts_with("warning: ") && lines[0].contains(NOTICE),
            "{command:?}: {text}"
        );
        assert!(lines[1].contains("\"error\""), "{command:?}: {text}");

        let quiet = rig.run(&[command, &["--quiet"], &profile[..]].concat(), "");
        assert!(!quiet.status.success(), "{command:?}: {}", stdout(&quiet));
        assert!(
            !stderr(&quiet).contains(NOTICE),
            "{command:?}: {}",
            stderr(&quiet)
        );
    }
}

/// A `doctor` that prints its report and then fails, here on an expired
/// OAuth credential it cannot refresh, names the plaintext in that report
/// and prints no notice beside it.
#[tokio::test]
async fn a_doctor_that_fails_after_its_report_prints_no_notice() {
    if dpapi_platform() {
        // There the first command moves a `file` profile into the store.
        return;
    }
    let rig = Rig::new();
    let server = MockServer::start().await;
    // No client ID, so the expired token cannot be refreshed.
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"oauth\"\ncredential_store = \"file\"\n\n[profiles.{p}.credential]\nkind = \"oauth\"\naccess_token = \"fixture-access\"\nexpires_at = 1\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    for json in [false, true] {
        let mut args = vec!["doctor", "--profile", rig.profile.as_str()];
        if json {
            args.push("--json");
        }
        let out = rig.run(&args, "");
        assert!(!out.status.success(), "{}", stdout(&out));
        assert!(stdout(&out).contains("credentials"), "{}", stdout(&out));
        assert!(
            stdout(&out).contains(&rig.config_path().display().to_string()),
            "{}",
            stdout(&out)
        );
        assert!(!stderr(&out).contains(NOTICE), "{}", stderr(&out));
    }
}

/// `auth status` and `auth migrate` read a legacy field by the method the
/// commands sign in with, `SERVICENOW_AUTH_TYPE` included: a `token` a
/// bearer sign-in uses is the credential's plaintext copy, never a field to
/// delete by hand. Nor is a `password` the saved basic method reads, which
/// every run without the override (and its token) uses.
#[tokio::test]
async fn a_legacy_field_is_read_by_the_method_the_environment_selects() {
    let rig = Rig::new();
    let server = MockServer::start().await;
    seed(&rig, &server, "", "token = \"fixture-bearer-token\"\n");
    let run = |args: &[&str]| {
        let out = rig.run_with(args, "", &[("SERVICENOW_AUTH_TYPE", "bearer")]);
        assert!(out.status.success(), "{}", stderr(&out));
        stdout(&out)
    };
    let config = rig.config_path().display().to_string();
    let status = run(&[
        "auth",
        "status",
        "--offline",
        "--profile",
        &rig.profile,
        "-o",
        "text",
    ]);
    assert!(
        status.contains(&format!(
            "A plaintext copy of the credential remains in {config}"
        )),
        "{status}"
    );
    assert!(!status.contains("by hand"), "{status}");
    let migrate = run(&["auth", "migrate", "--profile", &rig.profile, "-o", "text"]);
    assert!(
        migrate.contains(&format!("a plaintext copy remains in {config}")),
        "{migrate}"
    );
    assert!(!migrate.contains("by hand"), "{migrate}");

    // With and without a field the override reads: the password the saved
    // method reads is a copy either way.
    for fields in [
        "password = \"fixture-password\"\ntoken = \"fixture-bearer-token\"\n",
        "password = \"fixture-password\"\n",
    ] {
        let rig = Rig::new();
        seed_basic(&rig, &server, fields);
        let status = rig.run_with(
            &[
                "auth",
                "status",
                "--offline",
                "--profile",
                &rig.profile,
                "-o",
                "text",
            ],
            "",
            &[
                ("SERVICENOW_AUTH_TYPE", "bearer"),
                ("SERVICENOW_TOKEN", "fixture-environment-token"),
            ],
        );
        assert!(status.status.success(), "{}", stderr(&status));
        let text = stdout(&status);
        assert!(text.contains("Authentication: bearer"), "{text}");
        assert!(
            text.contains(&format!(
                "A plaintext copy of the credential remains in {}",
                rig.config_path().display()
            )),
            "{text}"
        );
        assert!(!text.contains("by hand"), "{text}");
    }
}

/// A field the saved method reads stays a copy of the enrolled credential
/// when `SERVICENOW_AUTH_TYPE` selects another method: `forget-plaintext`,
/// which clears by the saved method, removes it, so `auth migrate` and
/// `auth status` name it as a copy, never as a field to delete by hand.
#[tokio::test]
async fn an_override_keeps_the_saved_method_s_field_a_copy() {
    let rig = Rig::new();
    let server = MockServer::start().await;
    seed(
        &rig,
        &server,
        "auth_type = \"bearer\"\n",
        "token = \"fixture-bearer-token\"\n",
    );
    let enroll = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(enroll.status.success(), "{}", stderr(&enroll));
    let run = |args: &[&str]| {
        let out = rig.run_with(
            args,
            "",
            &[
                ("SERVICENOW_AUTH_TYPE", "basic"),
                ("SERVICENOW_PASSWORD", "fixture-environment-password"),
            ],
        );
        assert!(out.status.success(), "{}", stderr(&out));
        stdout(&out)
    };
    let config = rig.config_path().display().to_string();
    let migrate = run(&["auth", "migrate", "--profile", &rig.profile, "-o", "text"]);
    assert!(
        migrate.contains(&format!("a plaintext copy remains in {config}")),
        "{migrate}"
    );
    assert!(!migrate.contains("by hand"), "{migrate}");
    let status = run(&[
        "auth",
        "status",
        "--offline",
        "--profile",
        &rig.profile,
        "-o",
        "text",
    ]);
    assert!(
        status.contains(&format!(
            "A plaintext copy of the credential remains in {config}"
        )),
        "{status}"
    );
}

/// A `doctor` whose checks pass reports the plaintext in its output and
/// prints no notice.
#[tokio::test]
async fn a_passing_doctor_prints_no_notice() {
    let rig = Rig::new();
    let server = user_server().await;
    Mock::given(method("GET"))
        .and(path("/api/now/table/incident"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"result": []})))
        .mount(&server)
        .await;
    seed_basic(&rig, &server, &file_layout());
    migrate_first(&rig, &[]);
    let out = rig.run(&["doctor", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stderr(&out).contains(NOTICE), "{}", stderr(&out));
}

/// An enrolled profile reads from the DPAPI store whatever the marker in
/// `config.toml` says, so a `plaintext` marker there does not make the copy
/// left beside it a choice: every command names it, as `auth verify` does.
#[tokio::test]
async fn a_plaintext_marker_on_an_enrolled_profile_does_not_hide_the_copy_left() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", stderr(&migrate));
    let config = rig.config();
    assert_eq!(
        config.matches("credential_store = \"file\"").count(),
        1,
        "{config}"
    );
    std::fs::write(
        rig.config_path(),
        config.replace(
            "credential_store = \"file\"",
            "credential_store = \"plaintext\"",
        ),
    )
    .unwrap();
    assert!(rig.config().contains(SECRET), "{}", rig.config());
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", stderr(&verify));
    assert!(
        stderr(&verify).contains("is in the DPAPI store"),
        "{}",
        stderr(&verify)
    );

    let out = list_users(&rig, &[]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stderr(&out);
    assert_eq!(text.matches(NOTICE).count(), 1, "{text}");
    assert!(text.contains("is in the DPAPI store"), "{text}");
}

/// A control character in the config path, such as a newline, is shown
/// escaped, so the notice stays one `warning:` line.
#[tokio::test]
async fn a_newline_in_the_config_path_does_not_split_the_notice() {
    let rig = Rig::new();
    let server = user_server().await;
    seed_basic(&rig, &server, &file_layout());
    let dir = rig.config_dir().with_file_name("line\nbreak");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(rig.config_path(), dir.join("config.toml")).unwrap();
    let env = [("SERVICENOW_CONFIG_DIR", dir.to_str().unwrap())];
    let profile = format!("--profile={}", rig.profile);
    let list = [
        "tables",
        "list",
        "sys_user",
        "--query",
        "sys_id=javascript:gs.getUserID()",
        &profile,
    ];
    if dpapi_platform() {
        // The first run migrates; the second names the copy it leaves.
        let first = rig.run_with(&list, "", &env);
        assert!(first.status.success(), "{}", stderr(&first));
    }

    let out = rig.run_with(&list, "", &env);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stderr(&out);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.starts_with("warning: ") && text.contains(NOTICE),
        "{text}"
    );
    assert!(text.contains("line\\nbreak"), "{text}");
}

/// The notice a basic profile whose username comes from the environment
/// prints, for `username`: its one line, after checking it is one line.
async fn notice_for_username(rig: &Rig, server: &MockServer, username: &str) -> String {
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\nauth_type = \"basic\"\ninstance = \"{uri}\"\n{lines}",
            p = rig.profile,
            uri = server.uri(),
            lines = file_layout().replace("PROFILE", &rig.profile),
        ),
    )
    .unwrap();
    let out = list_users_with(rig, &[], &[("SERVICENOW_USERNAME", username)]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stderr(&out);
    assert_eq!(text.lines().count(), 1, "{text}");
    assert!(
        text.starts_with("warning: ") && text.contains(NOTICE),
        "{text}"
    );
    text
}

/// A value the notice's command carries is quoted for the shell it is pasted
/// into: run there, the command saves the value as given.
#[tokio::test]
async fn the_notice_command_pasted_into_a_shell_signs_in_with_the_value_given() {
    if dpapi_platform() {
        // There the first load migrates by the saved values, as in
        // the_notice_names_the_instance_and_username_the_environment_supplies.
        return;
    }
    const USERNAME: &str = "o'brien x";
    let shells: Vec<&str> = ["sh", "dash", "bash", "zsh"]
        .into_iter()
        .filter(|shell| Command::new(shell).arg("-c").arg("true").output().is_ok())
        .collect();
    assert!(shells.contains(&"sh"), "{shells:?}");
    for shell in shells {
        let rig = Rig::new();
        let server = user_server().await;
        let text = notice_for_username(&rig, &server, USERNAME).await;
        let command = text.split('`').nth(1).unwrap();
        let before = server.received_requests().await.unwrap().len();

        // The command as the user's shell runs it, `servicenow` on its PATH.
        let base = rig.command();
        let mut run = Command::new(shell);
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
        let signed_in = run
            .env("PATH", std::env::join_paths(dirs).unwrap())
            .arg("-c")
            .arg(format!(
                "printf '%s\\n' {SECRET} | {command} --secret-stdin"
            ))
            .output()
            .unwrap();
        assert!(
            signed_in.status.success(),
            "{shell}: {command}: {}",
            stderr(&signed_in)
        );
        // The sign-in authenticated as the username the notice carried.
        let sent: Vec<String> = server.received_requests().await.unwrap()[before..]
            .iter()
            .filter_map(|request| request.headers.get("authorization"))
            .map(|value| value.to_str().unwrap().to_owned())
            .collect();
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("{USERNAME}:{SECRET}"))
        );
        assert!(!sent.is_empty(), "{shell}: {command}");
        assert!(
            sent.iter().all(|header| *header == expected),
            "{shell}: {command}: {sent:?}"
        );
        assert!(!rig.config().contains(SECRET), "{}", rig.config());
    }
}

/// A value holding a control character has no quoting every shell reads
/// back on one line, so the notice's command names a placeholder for it.
#[tokio::test]
async fn the_notice_puts_a_placeholder_for_a_username_holding_a_newline() {
    if dpapi_platform() {
        return;
    }
    let rig = Rig::new();
    let server = user_server().await;
    let text = notice_for_username(&rig, &server, "o'brien\nx").await;
    let command = text.split('`').nth(1).unwrap();
    assert!(command.ends_with(" --username=<name>"), "{text}");
}

/// In JSON mode the notice comes before the error envelope, which stays the
/// last line on stderr, as the README tells parsers.
#[tokio::test]
async fn a_failing_json_command_ends_stderr_with_the_error_envelope() {
    let rig = Rig::new();
    // Answers nothing, so the request fails.
    let server = MockServer::start().await;
    seed_basic(&rig, &server, &file_layout());
    migrate_offline(&rig);
    let out = list_users(&rig, &["--output", "json"]);
    assert!(!out.status.success(), "{}", stdout(&out));
    let text = stderr(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[0].starts_with("warning: ") && lines[0].contains(NOTICE),
        "{text}"
    );
    let envelope: serde_json::Value =
        serde_json::from_str(lines[1]).unwrap_or_else(|error| panic!("{error}: {text}"));
    assert!(envelope["error"]["kind"].is_string(), "{text}");
}

/// `auth login PROFILE` reads a blank saved method as unset, as every other
/// command does, instead of rejecting it.
#[tokio::test]
async fn sign_in_reads_a_blank_saved_method_as_unset() {
    let mut outcomes = Vec::new();
    for auth_type in ["auth_type = \"  \"\n", ""] {
        let rig = Rig::new();
        // Discovery finds nothing here, so an unset method ends in its error.
        let server = MockServer::start().await;
        seed(&rig, &server, auth_type, "");
        let out = rig.run(
            &["auth", "login", &rig.profile, "--secret-stdin"],
            &format!("{SECRET}\n"),
        );
        assert!(!out.status.success(), "{}", stdout(&out));
        outcomes.push(
            stderr(&out)
                .replace(&server.uri(), "SERVER")
                .replace(&rig.profile, "PROFILE"),
        );
    }
    assert!(outcomes[1].contains("auto-detect"), "{}", outcomes[1]);
    assert_eq!(outcomes[0], outcomes[1]);
}

/// A method given to `auth login PROFILE` replaces the saved one, even one
/// this version cannot read.
#[tokio::test]
async fn sign_in_with_a_method_replaces_an_unreadable_saved_one() {
    let rig = Rig::new();
    let server = user_server().await;
    seed(&rig, &server, "auth_type = \"kerberos\"\n", "");
    let out = rig.run(
        &[
            "auth",
            "login",
            &rig.profile,
            "--method=basic",
            "--secret-stdin",
        ],
        &format!("{SECRET}\n"),
    );
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        rig.config().contains("auth_type = \"basic\""),
        "{}",
        rig.config()
    );
    let after = list_users(&rig, &[]);
    assert!(after.status.success(), "{}", stderr(&after));
    assert_eq!(json(&after)["result"][0]["user_name"], "alice");
}

/// `auth verify --online` refreshes an expiring OAuth access token through
/// the configuration load, which on a DPAPI platform first moves a legacy
/// profile into the store. Its notice describes the plaintext left after
/// that, never advice the same run already followed.
#[tokio::test]
async fn an_online_verify_that_refreshes_names_the_plaintext_left_after_it() {
    let rig = Rig::new();
    let server = user_server().await;
    Mock::given(method("POST"))
        .and(path("/oauth_token.do"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "access_token": "fresh-access",
            "refresh_token": "new-refresh",
            "token_type": "Bearer",
            "expires_in": 3600
        })))
        .expect(1)
        .mount(&server)
        .await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    let out = rig.run(
        &["auth", "verify", "--online", "--profile", &rig.profile],
        "",
    );
    assert!(out.status.success(), "{}", stderr(&out));
    server.verify().await;
    let text = stderr(&out);
    if dpapi_platform() {
        // The migration advice names the copy left, as on any first load.
        assert!(text.contains("now in the Windows DPAPI store"), "{text}");
        assert_eq!(text.matches(NOTICE).count(), 0, "{text}");
        assert!(!text.contains("auth migrate"), "{text}");
    } else {
        assert_eq!(text.matches(NOTICE).count(), 1, "{text}");
    }
}

/// A `SERVICENOW_TOKEN` in the environment leaves the profile where it is
/// and gives that load an environment credential, while the online check
/// still sends the saved one, so the profile's notice is printed.
#[tokio::test]
async fn an_online_verify_that_refreshes_beside_an_environment_token_prints_the_notice() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    let out = rig.run_with(
        &["auth", "verify", "--online", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_TOKEN", "fixture-environment-token")],
    );
    let text = stderr(&out);
    assert_eq!(text.matches(NOTICE).count(), 1, "{text}");
    assert!(!text.contains("now in the Windows DPAPI store"), "{text}");
}

/// When the load for that refresh fails, here because the DPAPI store is
/// unusable, the plaintext stays where it was read from, and the notice read
/// before the load still precedes the error.
#[tokio::test]
async fn an_online_verify_whose_refresh_fails_still_prints_the_notice() {
    let rig = Rig::new();
    // Answers no token exchange, so the refresh fails where the load does not.
    let server = user_server().await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    let out = rig.run_with(
        &["auth", "verify", "--online", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_POWERSHELL", "/nonexistent/pwsh")],
    );
    assert!(!out.status.success(), "{}", stdout(&out));
    let text = stderr(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines[0].starts_with("warning: ") && lines[0].contains(NOTICE),
        "{text}"
    );
    assert!(lines[1].contains("\"error\""), "{text}");
    if dpapi_platform() {
        assert!(lines[1].contains("DPAPI store is not usable"), "{text}");
    }
}
