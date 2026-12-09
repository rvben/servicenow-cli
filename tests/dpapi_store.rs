//! Integration tests for the DPAPI credential store, driven through the real
//! CLI against dpapi-store's fake bridge and wiremock.
#![cfg(all(unix, feature = "test-bridge"))]

#[path = "dpapi_store/rig.rs"]
mod rig;

use rig::{Rig, basic_header, dpapi_platform, expect_auth, json, stderr, stdout, user_server};

const SECRET: &str = "s3cret-pw-1";

#[tokio::test]
async fn dpapi_sign_in_keeps_the_secret_in_the_store_only() {
    let rig = Rig::new();
    let server = user_server().await;
    let output = rig.init_basic(&server, "dpapi", SECRET);
    assert!(output.status.success(), "{}", stderr(&output));
    let result = json(&output);
    assert_eq!(result["credentialStore"], "wsl-dpapi", "{result}");

    let config = rig.config();
    assert!(config.contains("credential_store = \"dpapi\""), "{config}");
    assert!(!config.contains(SECRET), "{config}");
    assert!(!rig.records().contains(SECRET));
    assert!(rig.records().contains("wsl-dpapi"), "{}", rig.records());
    assert_eq!(rig.entries(), 1);

    // The stored secret authenticates later commands.
    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", stderr(&status));
    server.verify().await;
}

/// PowerShell with a UTF-8 `$OutputEncoding` pipes a byte-order mark before
/// the text and ends the line with CRLF; the secret read from stdin is the
/// text alone.
#[tokio::test]
async fn a_secret_piped_with_a_byte_order_mark_and_crlf_is_read_without_them() {
    let rig = Rig::new();
    let server = user_server().await;
    let output = rig.init_basic(&server, "dpapi", &format!("\u{feff}{SECRET}\r"));
    assert!(output.status.success(), "{}", stderr(&output));

    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", stderr(&status));
    server.verify().await;
}

#[tokio::test]
async fn logout_removes_the_record_and_the_entry_and_later_commands_send_nothing() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", stderr(&out));
    assert_eq!(rig.entries(), 0);
    assert!(!rig.records().contains(&rig.profile), "{}", rig.records());

    server.reset().await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!status.status.success());
    assert!(
        stderr(&status).contains("No password configured")
            || stdout(&status).contains("No password configured"),
        "{} {}",
        stderr(&status),
        stdout(&status)
    );
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn an_unavailable_keyring_is_an_error_and_never_falls_back_to_plaintext() {
    let rig = Rig::new();
    let server = user_server().await;
    let output = rig.run_with(
        &[
            "init",
            "--profile",
            &rig.profile,
            "--instance",
            &server.uri(),
            "--method",
            "basic",
            "--username",
            "alice",
            "--secret-stdin",
            "--credential-store",
            "keyring",
        ],
        &format!("{SECRET}\n"),
        &[("SERVICENOW_TEST_KEYRING_DIR", "unavailable")],
    );
    assert!(!output.status.success());
    let message = format!("{}{}", stderr(&output), stdout(&output));
    assert!(
        message.contains("run this command again with `--credential-store plaintext`"),
        "a first sign-in cannot be repeated with `auth login`: {message}"
    );
    assert!(!message.contains("auth login"), "{message}");
    assert!(!rig.config().contains(SECRET));
    assert!(!rig.config_path().exists() || !rig.config().contains("[profiles."));
}

#[tokio::test]
async fn explicit_migration_copies_the_secret_and_leaves_the_config_untouched() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let before = std::fs::read(rig.config_path()).unwrap();

    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
    assert_eq!(rig.entries(), 1);
    assert!(rig.records().contains("wsl-dpapi"), "{}", rig.records());

    // The enrollment record outranks the legacy inline fields: change the
    // legacy password and the stored secret still authenticates.
    let edited = String::from_utf8(before)
        .unwrap()
        .replace(SECRET, "legacy-other");
    std::fs::write(rig.config_path(), edited).unwrap();
    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(
        &["auth", "status", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert!(status.status.success(), "{}", stderr(&status));
    assert_eq!(json(&status)["credentialStore"], "wsl-dpapi");
    server.verify().await;
}

/// Removes the enrollment record, leaving the store entry behind.
fn drop_record(rig: &Rig) {
    std::fs::remove_file(rig.records_path()).unwrap();
}

#[tokio::test]
async fn migration_reports_nothing_to_do_once_a_record_exists() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let again = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert!(again.status.success(), "{}", stderr(&again));
    assert_eq!(json(&again)["migrated"], false);
    assert_eq!(rig.entries(), 1);
}

#[tokio::test]
async fn migration_finds_the_same_secret_already_present_and_refuses_a_different_one() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    drop_record(&rig);

    // Same secret in the legacy fields: AlreadyPresent re-creates the record.
    rig.seed_legacy(&server, Some("file"), SECRET);
    let output = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(json(&output)["migrated"], true);
    assert!(rig.records().contains("wsl-dpapi"));

    // A different legacy secret conflicts and changes nothing.
    drop_record(&rig);
    rig.seed_legacy(&server, Some("file"), "another-secret");
    let before = std::fs::read(rig.config_path()).unwrap();
    let conflict = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(!conflict.status.success());
    let message = format!("{}{}", stderr(&conflict), stdout(&conflict));
    assert!(
        message.contains("already holds a different credential"),
        "{message}"
    );
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
    assert!(!rig.records_path().exists());
}

#[tokio::test]
async fn migration_fails_closed_when_the_bridge_is_unavailable() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let before = std::fs::read(rig.config_path()).unwrap();
    let output = rig.run_with(
        &["auth", "migrate", "--profile", &rig.profile],
        "",
        &[("DPAPI_FAKE_FAULT", "exit-before-handshake")],
    );
    assert!(!output.status.success());
    let message = format!("{}{}", stderr(&output), stdout(&output));
    assert!(
        message.contains("--credential-store plaintext"),
        "{message}"
    );
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
    assert!(!rig.records_path().exists());
    assert_eq!(rig.entries(), 0);
}

#[tokio::test]
async fn a_retryable_store_error_during_migration_fails_the_command_and_stores_nothing() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let output = rig.run_with(
        &["auth", "migrate", "--profile", &rig.profile],
        "",
        &[(
            "DPAPI_FAKE_FAULT",
            "get=error:busy,get_locked=error:busy,set=error:busy",
        )],
    );
    assert!(!output.status.success());
    let message = format!("{}{}", stderr(&output), stdout(&output));
    assert!(message.contains("retry"), "{message}");
    assert!(!rig.records_path().exists());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn logout_right_after_a_migration_leaves_nothing_usable_or_migratable() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!rig.config().contains(SECRET), "{}", rig.config());
    assert_eq!(rig.entries(), 0);

    server.reset().await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!status.status.success());
    let message = format!("{}{}", stderr(&status), stdout(&status));
    assert!(message.contains("No password configured"), "{message}");
    let again = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert_eq!(json(&again)["migrated"], false, "{}", stderr(&again));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn forget_plaintext_removes_the_legacy_secret_after_the_store_entry_is_checked() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );

    let doctor = rig.run(
        &[
            "doctor",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(
        stdout(&doctor).contains("config.toml"),
        "{}",
        stdout(&doctor)
    );

    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forgotten.status.success(), "{}", stderr(&forgotten));
    let config = rig.config();
    assert!(!config.contains(SECRET), "{config}");
    assert!(config.contains("credential_store = \"dpapi\""), "{config}");

    let doctor = rig.run(
        &[
            "doctor",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    let report = json(&doctor);
    assert!(!report.to_string().contains("config.toml\""), "{report}");
    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", stderr(&status));
}

/// The advice for a changed plaintext password also names the other places
/// plaintext remains, and the cleanup that clears them once the password is
/// settled, in `auth verify` and in `auth migrate`.
#[tokio::test]
async fn the_advice_for_a_changed_plaintext_password_lists_the_other_copies() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, rig.config()).unwrap();
    std::fs::write(
        rig.config_path(),
        rig.config().replace(SECRET, "fixture-newer-password"),
    )
    .unwrap();
    let others = format!(
        "a plaintext copy of the credential also remains in {}, so after that, run \
         `servicenow auth verify --profile {p}`, then run \
         `servicenow auth forget-plaintext --profile {p}`, which keeps and names",
        holding.display(),
        p = rig.profile
    );

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let text = stderr(&verify);
    assert!(text.contains("differs from the stored one"), "{text}");
    assert!(text.contains(&others), "{text}");
    let migrate = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(migrate.status.success(), "{}", message(&migrate));
    let text = stdout(&migrate);
    assert!(text.contains("differs from the stored one"), "{text}");
    assert!(text.contains(&others), "{text}");
}

/// A plaintext password changed after migration is one `forget-plaintext`
/// refuses to remove, so the notice names storing it instead, and following
/// that ends the notice.
#[tokio::test]
async fn the_notice_for_a_changed_plaintext_password_leads_to_storing_it() {
    const NEWER: &str = "fixture-newer-password";
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let config_path = rig.config_dir().join("config.toml");
    let config = rig.config();
    assert!(config.contains(SECRET), "{config}");
    std::fs::write(&config_path, config.replace(SECRET, NEWER)).unwrap();

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let text = String::from_utf8_lossy(&verify.stderr).into_owned();
    assert!(
        text.contains(&format!(
            "profile {p} is in the DPAPI store, but the plaintext credential in {} differs from the stored one, so `forget-plaintext` keeps it; run `servicenow auth login --profile {p} --credential-store dpapi` to store it, or delete it from {} by hand to keep the stored one",
            config_path.display(),
            config_path.display(),
            p = rig.profile
        )),
        "{text}"
    );
    assert!(
        !text.contains("then run `servicenow auth forget-plaintext"),
        "{text}"
    );
    let migrate = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(migrate.status.success(), "{}", message(&migrate));
    assert!(
        stdout(&migrate).contains(&format!(
            "Profile {} has no credential left to move, but the plaintext credential in {} differs from the stored one, so `forget-plaintext` keeps it;",
            rig.profile,
            config_path.display()
        )),
        "{}",
        stdout(&migrate)
    );
    let forget = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(!forget.status.success(), "{}", message(&forget));

    let login = rig.run(
        &[
            "auth",
            "login",
            "--profile",
            &rig.profile,
            "--credential-store",
            "dpapi",
            "--secret-stdin",
        ],
        &format!("{NEWER}\n"),
    );
    assert!(login.status.success(), "{}", message(&login));
    let config = rig.config();
    assert!(!config.contains(NEWER), "{config}");
    let after = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(after.status.success(), "{}", message(&after));
    let after = String::from_utf8_lossy(&after.stderr).into_owned();
    assert!(!after.contains("plaintext"), "{after}");
}

/// The sign-in the notice names for a changed plaintext password signs in
/// as the method the profile is enrolled with, also for a 0.1 profile that
/// saves no `auth_type`, where `auth login` would otherwise detect one from
/// an instance that may not say.
#[tokio::test]
async fn the_changed_password_sign_in_keeps_the_method_of_a_profile_that_saves_none() {
    const NEWER: &str = "fixture-newer-password";
    let rig = Rig::new();
    // Answers only the user lookup, so detecting a method fails.
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let config = rig.config();
    assert!(
        config.contains(SECRET) && !config.contains("auth_type"),
        "{config}"
    );
    std::fs::write(rig.config_path(), config.replace(SECRET, NEWER)).unwrap();

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let text = stderr(&verify);
    let advised = text
        .split("; run `")
        .nth(1)
        .and_then(|rest| rest.split('`').next())
        .unwrap_or_else(|| panic!("no advised command in {text}"));
    let mut words: Vec<&str> = advised.split(' ').skip(1).collect();
    assert!(words.contains(&"--credential-store"), "{advised}");
    words.push("--secret-stdin");
    let login = rig.run(&words, &format!("{NEWER}\n"));
    assert!(login.status.success(), "{advised}: {}", message(&login));
    let after = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(after.status.success(), "{}", message(&after));
    assert!(!stderr(&after).contains("differs"), "{}", stderr(&after));
}

/// Seeds an interrupted earlier writer's temporary copy of the config
/// holding the profile's secret, and one of an unrelated configuration.
fn seed_leftovers(rig: &Rig) -> (std::path::PathBuf, std::path::PathBuf) {
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, rig.config()).unwrap();
    assert!(std::fs::read_to_string(&holding).unwrap().contains(SECRET));
    let unrelated = rig.config_dir().join(".tmpZz99Yy");
    std::fs::write(&unrelated, "[profiles.other]\npassword = \"x\"\n").unwrap();
    (holding, unrelated)
}

#[tokio::test]
async fn logout_removes_leftover_temporary_copies_holding_the_secret() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let (holding, unrelated) = seed_leftovers(&rig);

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(!holding.exists(), "the copy holding the secret is removed");
    assert!(unrelated.exists(), "an unrelated temporary file is kept");
    assert!(!message(&out).contains(".tmpAb12Cd"), "{}", message(&out));
}

/// `auth login` saves the section of the sign-in it makes, which reads one
/// legacy field: another one that holds a secret is kept and named, as
/// `forget-plaintext` keeps it, not dropped with the rest of the section.
#[tokio::test]
async fn login_keeps_a_legacy_field_its_sign_in_does_not_use() {
    let rig = Rig::new();
    let server = user_server().await;
    let stray = "stray-token-never-migrated";
    seed_with_stray_token(&rig, &server, stray);

    let out = rig.run(
        &["auth", "login", "--profile", &rig.profile, "--secret-stdin"],
        &format!("{SECRET}\n"),
    );
    assert!(out.status.success(), "{}", message(&out));
    let config = rig.config();
    assert!(!config.contains(SECRET), "the stored secret goes: {config}");
    assert!(config.contains(stray), "the unused token stays: {config}");
    let text = stderr(&out);
    assert!(text.contains("`token`"), "the kept field is named: {text}");
    assert!(!text.contains("`password`"), "{text}");
}

/// A legacy basic profile whose section also holds a `token` field with
/// `stray`, which its basic sign-in does not use.
fn seed_with_stray_token(rig: &Rig, server: &wiremock::MockServer, stray: &str) {
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\ntoken = \"{stray}\"\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
}

#[tokio::test]
async fn forget_plaintext_keeps_a_legacy_field_its_sign_in_never_compared() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let stray = "stray-token-never-migrated";
    let edited = rig.config().replacen(
        "username = \"alice\"\n",
        &format!("username = \"alice\"\ntoken = \"{stray}\"\n"),
        1,
    );
    std::fs::write(rig.config_path(), edited).unwrap();
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );

    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forgotten.status.success(), "{}", message(&forgotten));
    let config = rig.config();
    assert!(
        !config.contains(SECRET),
        "the compared secret goes: {config}"
    );
    assert!(
        config.contains(stray),
        "the uncompared token stays: {config}"
    );
    assert!(
        json(&forgotten)["plaintextLocations"]
            .as_array()
            .is_some_and(|paths| paths
                .iter()
                .any(|path| path.as_str().unwrap().ends_with("config.toml"))),
        "{}",
        stdout(&forgotten)
    );
    assert!(
        stderr(&forgotten).contains("`token`"),
        "the kept field is named: {}",
        stderr(&forgotten)
    );
}

/// A legacy field the sign-in does not use is not a copy of the credential:
/// once `forget-plaintext` removed the copy, neither it, a later
/// `auth migrate` nor `auth status` reports a copy left or advises
/// `forget-plaintext`, which keeps the field; they name the field to delete
/// by hand instead, also where `SERVICENOW_AUTH_TYPE` names the method that
/// reads it.
#[tokio::test]
async fn a_kept_legacy_field_is_never_reported_as_a_credential_copy() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let edited = rig.config().replacen(
        "username = \"alice\"\n",
        "username = \"alice\"\ntoken = \"stray-token-never-migrated\"\n",
        1,
    );
    std::fs::write(rig.config_path(), edited).unwrap();
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let status_text = || {
        let status = rig.run(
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
        );
        assert!(status.status.success(), "{}", message(&status));
        stdout(&status)
    };
    let text = status_text();
    assert!(
        text.contains(&format!(
            "A plaintext copy of the credential remains in {}",
            rig.config_path().display()
        )),
        "{text}"
    );

    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forgotten.status.success(), "{}", message(&forgotten));
    let text = stderr(&forgotten);
    assert!(text.contains("`token`"), "{text}");
    assert!(!text.contains("plaintext copy"), "{text}");
    let text = status_text();
    assert!(
        text.contains("`token`") && text.contains("by hand"),
        "names the field to delete: {text}"
    );
    assert!(!text.to_lowercase().contains("plaintext cop"), "{text}");

    // `forget-plaintext` keeps the field under a method override that reads
    // it too, so the advice is the same with one.
    for env in [&[][..], &[("SERVICENOW_AUTH_TYPE", "bearer")][..]] {
        let again = rig.run_with(
            &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
            "",
            env,
        );
        assert!(again.status.success(), "{env:?}: {}", message(&again));
        let text = stdout(&again);
        assert!(
            text.contains("`token`") && text.contains("by hand"),
            "{env:?} names the field to delete: {text}"
        );
        assert!(
            !text.contains("plaintext copy") && !text.contains("forget-plaintext --profile"),
            "{env:?} advises no forget-plaintext, which keeps the field: {text}"
        );
    }
}

/// A blank `password` or `token` holds no secret (the sign-in reads it as
/// unset), so an enrolled profile whose only plaintext field is blank is
/// reported as holding none: no notice, no copy, nothing to move.
#[tokio::test]
async fn a_blank_legacy_field_is_never_reported_as_plaintext() {
    for field in ["password", "token"] {
        let rig = Rig::new();
        let server = user_server().await;
        rig.seed_legacy(&server, Some("file"), SECRET);
        let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
        assert!(migrate.status.success(), "{}", message(&migrate));
        let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
        assert!(forgotten.status.success(), "{}", message(&forgotten));
        let edited = rig.config().replacen(
            "username = \"alice\"\n",
            &format!("username = \"alice\"\n{field} = \"  \"\n"),
            1,
        );
        std::fs::write(rig.config_path(), edited).unwrap();

        let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
        assert!(verify.status.success(), "{field}: {}", message(&verify));
        assert!(
            !stderr(&verify).contains("warning"),
            "{field}: {}",
            stderr(&verify)
        );
        let again = rig.run(
            &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
            "",
        );
        assert!(again.status.success(), "{field}: {}", message(&again));
        assert!(
            stdout(&again).contains("no plaintext credential to move"),
            "{field}: {}",
            stdout(&again)
        );
        let status = rig.run(
            &["auth", "status", "--offline", "--profile", &rig.profile],
            "",
        );
        assert!(status.status.success(), "{field}: {}", message(&status));
        assert_eq!(
            json(&status)["plaintextLocations"],
            serde_json::json!([]),
            "{field}: {}",
            stdout(&status)
        );
        let forget = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
        assert!(forget.status.success(), "{field}: {}", message(&forget));
        assert_eq!(
            json(&forget)["plaintextRemoved"],
            false,
            "{field}: {}",
            stdout(&forget)
        );
    }
}

#[tokio::test]
async fn forget_plaintext_removes_leftover_temporary_copies_holding_the_secret() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let (holding, unrelated) = seed_leftovers(&rig);

    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(!holding.exists(), "the copy holding the secret is removed");
    assert!(unrelated.exists(), "an unrelated temporary file is kept");
}

/// A leftover holding only the credential the migration stored is a copy
/// `forget-plaintext` removes, so the advice after the migration, the
/// notice and `auth status` name it with the config's copy and lead to the
/// cleanup, not to deleting it by hand.
#[tokio::test]
async fn a_leftover_forget_plaintext_removes_is_named_with_the_cleanup() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let (holding, _) = seed_leftovers(&rig);
    let copies = format!(
        "remains in {}, {}; run",
        rig.config_path().display(),
        holding.display()
    );

    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    for out in [
        migrate,
        rig.run(&["auth", "verify", "--profile", &rig.profile], ""),
    ] {
        let text = message(&out);
        assert!(text.contains(&copies), "{text}");
        assert!(!text.contains("by hand"), "{text}");
    }
    let status = rig.run(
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
    );
    let text = stdout(&status);
    assert!(
        text.contains(&format!(
            "A plaintext copy of the credential remains in {}, {}.",
            rig.config_path().display(),
            holding.display()
        )),
        "{text}"
    );
    assert!(!text.contains("by hand"), "{text}");
}

/// The config of `content` with a legacy `token` field holding `stray` in
/// the profile's basic section, which its sign-in does not read.
fn with_stray_token(content: &str, stray: &str) -> String {
    let out = content.replacen(
        "username = \"alice\"\n",
        &format!("username = \"alice\"\ntoken = \"{stray}\"\n"),
        1,
    );
    assert!(out.contains(stray), "{out}");
    out
}

/// A leftover copy of the configuration that holds a secret the config no
/// longer does, here a legacy field the basic sign-in never compared with the
/// store, is the only copy of that secret: `forget-plaintext` keeps it and
/// names it, without printing either secret.
#[tokio::test]
async fn forget_plaintext_keeps_a_leftover_holding_a_secret_the_config_lacks() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let stray = "stray-only-in-the-leftover";
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, with_stray_token(&rig.config(), stray)).unwrap();

    let out = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(holding.exists(), "the only copy of the token is kept");
    let text = message(&out);
    assert!(
        text.contains(&format!(
            "a leftover copy of the configuration, {}, holds a secret that {} does not, so it is kept",
            holding.display(),
            rig.config_path().display()
        )),
        "{text}"
    );
    assert!(!text.contains(SECRET) && !text.contains(stray), "{text}");
    assert!(!rig.config().contains(SECRET), "{}", rig.config());
}

/// A leftover whose legacy `password` field holds the secret now in the
/// store holds nothing the store or the config lacks, so `forget-plaintext`
/// removes it with the config's copy.
#[tokio::test]
async fn forget_plaintext_removes_a_leftover_holding_the_stored_legacy_password() {
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, rig.config()).unwrap();
    assert!(std::fs::read_to_string(&holding).unwrap().contains(SECRET));

    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        !holding.exists(),
        "the copy of the stored password is removed"
    );
    assert!(!message(&out).contains(".tmpAb12Cd"), "{}", message(&out));
}

/// A leftover cut off by an interrupted write can hold a secret before the
/// point where it stops parsing: it is listed where a copy may remain, and
/// `forget-plaintext` keeps it and names it for deleting by hand.
#[tokio::test]
async fn a_truncated_leftover_is_listed_and_kept() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(
        &holding,
        format!(
            "{}\n[profiles.",
            with_stray_token(&rig.config(), "stray-in-a-truncated-copy")
        ),
    )
    .unwrap();
    let by_hand = format!(
        "{} may hold plaintext, so inspect it and delete it by hand",
        holding.display()
    );

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    assert!(stderr(&verify).contains(&by_hand), "{}", stderr(&verify));
    let text_status = rig.run(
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
    );
    assert!(text_status.status.success(), "{}", message(&text_status));
    assert!(
        stdout(&text_status).contains(&format!("{by_hand}.")),
        "{}",
        stdout(&text_status)
    );
    let status = rig.run(
        &[
            "auth",
            "status",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(status.status.success(), "{}", message(&status));
    assert!(
        json(&status)["plaintextLocations"]
            .as_array()
            .unwrap()
            .contains(&serde_json::json!(holding.display().to_string())),
        "{}",
        stdout(&status)
    );
    let out = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        holding.exists(),
        "a copy that does not parse is never removed"
    );
    assert_eq!(
        json(&out)["plaintextLocations"],
        serde_json::json!([holding.display().to_string()])
    );
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "{} may hold plaintext, so inspect it and delete it by hand",
            holding.display()
        )),
        "{text}"
    );
    assert!(!text.contains("stray-in-a-truncated-copy"), "{text}");
}

/// A staged copy whose own sign-in does not read its legacy field holds
/// other plaintext, not a copy of the credential, even when the profile's
/// sign-in reads that field: it is listed as such, and pruning it does not
/// count as removing the credential.
#[tokio::test]
async fn a_staged_copy_is_judged_by_its_own_sign_in_method() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    assert!(
        rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let staged = rig.config_dir().join("config.toml.0123456789abcdef.tmp");
    std::fs::write(
        &staged,
        format!(
            "[profiles.{}]\nauth_type = \"bearer\"\npassword = \"{SECRET}\"\n",
            rig.profile
        ),
    )
    .unwrap();

    let status = rig.run(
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
    );
    assert!(status.status.success(), "{}", message(&status));
    let text = stdout(&status);
    assert!(
        text.contains(&format!("Plaintext remains in {}.", staged.display())),
        "{text}"
    );
    assert!(!text.contains("copy of the credential"), "{text}");
    let out = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(!staged.exists(), "the config write removes the staged copy");
    assert_eq!(json(&out)["plaintextRemoved"], serde_json::json!(false));
}

/// No command removes a leftover it cannot parse, so `auth migrate` names
/// one for deleting by hand from the start instead of sending the user to
/// enroll a profile and run a cleanup that would keep it.
#[tokio::test]
async fn migrate_names_a_truncated_leftover_of_an_unenrolled_profile_for_deleting_by_hand() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "keyring", SECRET).status.success());
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, "[profiles.\n").unwrap();

    let out = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "Profile {} has no credential to move, but {} may hold plaintext, so inspect it \
             and delete it by hand.",
            rig.profile,
            holding.display()
        )),
        "{text}"
    );
    assert!(!text.contains("credential-store dpapi"), "{text}");
    assert!(!text.contains("forget-plaintext"), "{text}");
}

/// A legacy field the sign-in does not use, left in the config, is named
/// beside a leftover that may hold plaintext; neither hides the other.
#[tokio::test]
async fn migrate_names_an_unused_field_beside_a_truncated_leftover() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    assert!(
        rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "")
            .status
            .success()
    );
    std::fs::write(
        rig.config_path(),
        with_stray_token(&rig.config(), "stray-unused-token"),
    )
    .unwrap();
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, "[profiles.\n").unwrap();

    let out = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "{} still holds the legacy `token` field",
            rig.config_path().display()
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "{} may hold plaintext, so inspect it and delete it by hand",
            holding.display()
        )),
        "{text}"
    );
    assert!(!text.contains("stray-unused-token"), "{text}");
}

/// The advice after a migration names a leftover that no command removes,
/// one that does not parse, for deleting by hand.
#[tokio::test]
async fn the_migration_advice_names_a_truncated_leftover_for_deleting_by_hand() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, "[profiles.\n").unwrap();

    let out = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(json(&out)["migrated"], serde_json::json!(true));
    assert!(
        message(&out).contains(&format!(
            "{} may hold plaintext, so inspect it and delete it by hand.",
            holding.display()
        )),
        "{}",
        message(&out)
    );
}

/// A blank `auth_type` in a leftover reads as no method, as the sign-in
/// reads it: basic. Its copy of the stored password is removed as when the
/// field is absent.
#[tokio::test]
async fn forget_plaintext_reads_a_blank_auth_type_in_a_leftover_as_basic() {
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let holding = rig.config_dir().join(".tmpAb12Cd");
    let copy = rig
        .config()
        .replacen("username = ", "auth_type = \"   \"\nusername = ", 1);
    assert!(
        copy.contains("auth_type = \"   \"") && copy.contains(SECRET),
        "{copy}"
    );
    std::fs::write(&holding, copy).unwrap();

    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        !holding.exists(),
        "the copy of the stored password is removed: {}",
        message(&out)
    );
}

/// `logout` removes the profile's secrets on purpose, but not another
/// profile's: a leftover that holds one the config lacks is kept.
#[tokio::test]
async fn logout_keeps_a_leftover_holding_another_profiles_secret_the_config_lacks() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(
        &holding,
        format!(
            "{}\n[profiles.other]\ninstance = \"https://other.example.com\"\npassword = \"only-in-the-leftover\"\n",
            rig.config()
        ),
    )
    .unwrap();

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(holding.exists(), "the other profile's only secret is kept");
    let text = message(&out);
    assert!(text.contains(".tmpAb12Cd"), "{text}");
    assert!(!text.contains("only-in-the-leftover"), "{text}");
}

/// An inline secret is used as written: one that differs from the config's
/// only in surrounding spaces is another secret, so `logout` keeps the
/// leftover that holds it.
#[tokio::test]
async fn logout_compares_another_profiles_inline_secret_as_written() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let other = "\n[profiles.other]\ninstance = \"https://other.example.com\"\nauth_type = \"basic\"\nusername = \"bob\"\ncredential_store = \"file\"\n\n[profiles.other.credential]\nkind = \"basic\"\nusername = \"bob\"\n";
    let live = format!("{}{other}password = \"other-pw\"\n", rig.config());
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(
        &holding,
        format!("{}{other}password = \" other-pw \"\n", rig.config()),
    )
    .unwrap();
    std::fs::write(rig.config_path(), live).unwrap();

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        holding.exists(),
        "the spaced password is another secret, kept"
    );
    assert!(message(&out).contains(".tmpAb12Cd"), "{}", message(&out));
}

/// A leftover written while the profile signed in with a bearer token holds
/// that token as a secret the user set, not as an OAuth token the tool
/// rotates: after a switch to OAuth, `forget-plaintext` keeps the leftover
/// holding the only copy of it.
#[tokio::test]
async fn forget_plaintext_keeps_a_leftover_bearer_token_after_a_switch_to_oauth() {
    let rig = Rig::new();
    let server = token_server("new-access", 0).await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    migrate_oauth(&rig);
    let bearer = "bearer-only-in-the-leftover";
    let config = rig.config();
    assert_eq!(config.matches("auth_type = \"oauth\"").count(), 1);
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(
        &holding,
        config.replace(
            "auth_type = \"oauth\"",
            &format!("auth_type = \"bearer\"\ntoken = \"{bearer}\""),
        ),
    )
    .unwrap();

    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        holding.exists(),
        "the only copy of the bearer token is kept"
    );
    let text = message(&out);
    assert!(text.contains(".tmpAb12Cd"), "{text}");
    assert!(!text.contains(bearer), "{text}");
}

/// `[profiles.default]` is not the `default` profile, which is `[default]`:
/// `logout --profile default` removes the secrets of `[default]` on purpose,
/// but keeps a leftover holding one only `[profiles.default]` has.
#[tokio::test]
async fn logout_of_default_keeps_a_leftover_holding_a_named_default_sections_secret() {
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    let config = format!(
        "[default]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
        uri = server.uri(),
    );
    std::fs::write(rig.config_path(), &config).unwrap();
    let named = "only-in-the-named-default";
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(
        &holding,
        format!(
            "{config}\n[profiles.default]\ninstance = \"{uri}\"\npassword = \"{named}\"\n",
            uri = server.uri()
        ),
    )
    .unwrap();

    let out = rig.run(&["auth", "logout", "--profile", "default"], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(holding.exists(), "the named section's only secret is kept");
    let text = message(&out);
    assert!(text.contains(".tmpAb12Cd"), "{text}");
    assert!(!text.contains(named) && !text.contains(SECRET), "{text}");
}

/// A staged copy whose only secret is a legacy field the profile's sign-in
/// does not read holds no copy of the credential, but it holds plaintext: it
/// is listed as other plaintext, and the config write `forget-plaintext`
/// makes removes it.
#[tokio::test]
async fn a_staged_copy_holding_only_an_unused_field_is_listed_as_other_plaintext() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    assert!(
        rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let staged = rig.config_dir().join("config.toml.0123456789abcdef.tmp");
    std::fs::write(
        &staged,
        with_stray_token(&rig.config(), "stray-only-in-staged"),
    )
    .unwrap();

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let text = message(&verify);
    assert!(
        text.contains(&format!(
            "but plaintext remains in {}; run `servicenow auth verify --profile {p}`, \
             then run `servicenow auth forget-plaintext --profile {p}`",
            staged.display(),
            p = rig.profile
        )),
        "{text}"
    );
    assert!(!text.contains("copy of its credential"), "{text}");
    assert!(!text.contains("by hand"), "{text}");
    assert!(!text.contains("stray-only-in-staged"), "{text}");
    let status = rig.run(
        &[
            "auth",
            "status",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(status.status.success(), "{}", message(&status));
    assert_eq!(
        json(&status)["plaintextLocations"],
        serde_json::json!([staged.display().to_string()])
    );
    let forget = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forget.status.success(), "{}", message(&forget));
    assert!(!staged.exists(), "the config write removes the staged copy");
}

/// Before the cleanup, the notice lists a leftover with every other copy and
/// says `forget-plaintext` keeps a leftover holding a secret the config
/// lacks. `forget-plaintext` keeps it and leaves it to the user by name, and
/// the summary does not read as if no plaintext remained.
#[tokio::test]
async fn a_leftover_forget_plaintext_keeps_is_named_for_deleting_by_hand() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(
        &holding,
        with_stray_token(&rig.config(), "stray-only-in-the-leftover"),
    )
    .unwrap();
    let by_hand = format!(
        "{} holds plaintext, so inspect it and delete it by hand",
        holding.display()
    );

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let text = message(&verify);
    assert!(
        text.contains(&format!(
            "a plaintext copy of its credential remains in {}, {}; run \
             `servicenow auth verify --profile {p}`, then run \
             `servicenow auth forget-plaintext --profile {p}`, which keeps and names \
             a leftover copy that holds a secret the config lacks",
            rig.config_path().display(),
            holding.display(),
            p = rig.profile
        )),
        "{text}"
    );
    assert!(!text.contains("by hand"), "{text}");

    let text_run = |args: &[&str]| {
        let mut full = args.to_vec();
        full.extend(["--profile", &rig.profile, "-o", "text"]);
        let out = rig.run(&full, "");
        assert!(out.status.success(), "{}", message(&out));
        assert!(holding.exists(), "the only copy of the token is kept");
        stdout(&out)
    };
    let first = text_run(&["auth", "forget-plaintext"]);
    assert!(
        first.contains(&format!(
            "Removed the plaintext credential of profile {}, but {by_hand}.",
            rig.profile
        )),
        "{first}"
    );
    let again = text_run(&["auth", "forget-plaintext"]);
    assert!(
        again.contains(&format!(
            "Profile {} had no plaintext credential to remove, but {by_hand}.",
            rig.profile
        )),
        "{again}"
    );
    let status = text_run(&["auth", "status", "--offline"]);
    assert!(
        status.contains(&format!(
            "A plaintext copy of the credential remains in {}.",
            holding.display()
        )),
        "{status}"
    );
}

/// A leftover that cannot be read may hold the credential: it is named
/// where a copy may remain, and never removed, since nothing shows what
/// it holds.
#[cfg(unix)]
#[tokio::test]
async fn an_unreadable_leftover_is_named_and_kept() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let holding = rig.config_dir().join(".tmpAb12Cd");
    std::fs::write(&holding, rig.config()).unwrap();
    let mut no_access = std::fs::metadata(&holding).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut no_access, 0o000);
    std::fs::set_permissions(&holding, no_access).unwrap();
    if std::fs::read(&holding).is_ok() {
        // Root reads a mode-000 file.
        return;
    }

    let out = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(holding.exists(), "an unreadable leftover is never removed");
    assert_eq!(
        json(&out)["plaintextLocations"],
        serde_json::json!([holding.display().to_string()])
    );
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "{} may hold plaintext, so inspect it and delete it by hand",
            holding.display()
        )),
        "{text}"
    );
}

/// `plaintextRemoved` counts a staged copy that held the credential and that
/// the config write removed.
#[tokio::test]
async fn forget_plaintext_reports_a_pruned_staged_copy_as_removed() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    assert!(
        rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let staged = rig.config_dir().join("config.toml.0123456789abcdef.tmp");
    std::fs::write(
        &staged,
        format!(
            "[profiles.{}]\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            rig.profile
        ),
    )
    .unwrap();

    let out = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(!staged.exists(), "the config write removes the staged copy");
    assert_eq!(json(&out)["plaintextRemoved"], serde_json::json!(true));
    assert_eq!(json(&out)["plaintextLocations"], serde_json::json!([]));
}

/// A pruned staged copy whose only secret is a field the profile's sign-in
/// does not read held no copy of the credential, and nothing shows that one
/// which does not parse held one, so `plaintextRemoved` stays false.
#[tokio::test]
async fn forget_plaintext_does_not_count_a_pruned_staged_copy_without_the_credential() {
    for content in [None, Some("!".to_owned())] {
        forget_plaintext_prunes_a_staged_copy(content, &[], false).await;
    }
}

/// A pruned staged copy counts only when it holds the stored credential
/// itself: an inline credential of another kind or a different password is
/// no copy of it, and a legacy `password` in a section saved for a bearer
/// sign-in is not one either, whatever `SERVICENOW_AUTH_TYPE` says. An
/// inline credential with the stored password is one.
#[tokio::test]
async fn forget_plaintext_counts_a_pruned_staged_copy_only_when_it_holds_the_stored_credential() {
    let section = "[profiles.PROFILE]\nusername = \"alice\"\n";
    let other_kind = format!(
        "{section}auth_type = \"bearer\"\n[profiles.PROFILE.credential]\nkind = \"bearer\"\naccess_token = \"other-token\"\n"
    );
    let other_password = format!("{section}password = \"other-password\"\n");
    let bearer_section = format!("{section}auth_type = \"bearer\"\npassword = \"{SECRET}\"\n");
    let inline_copy = format!(
        "{section}[profiles.PROFILE.credential]\nkind = \"basic\"\npassword = \"{SECRET}\"\n"
    );
    forget_plaintext_prunes_a_staged_copy(Some(other_kind), &[], false).await;
    forget_plaintext_prunes_a_staged_copy(Some(other_password), &[], false).await;
    forget_plaintext_prunes_a_staged_copy(
        Some(bearer_section),
        &[("SERVICENOW_AUTH_TYPE", "basic")],
        false,
    )
    .await;
    forget_plaintext_prunes_a_staged_copy(Some(inline_copy), &[], true).await;
}

/// Runs `forget-plaintext` on a migrated profile beside a staged copy (by
/// default the config with a stray token added; `PROFILE` in `content`
/// stands for the rig's profile) and checks that the config write prunes
/// it and whether `plaintextRemoved` counts it.
async fn forget_plaintext_prunes_a_staged_copy(
    content: Option<String>,
    env: &[(&str, &str)],
    counted: bool,
) {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    assert!(
        rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let staged = rig.config_dir().join("config.toml.0123456789abcdef.tmp");
    std::fs::write(
        &staged,
        content.map_or_else(
            || with_stray_token(&rig.config(), "stray-only-in-staged"),
            |content| content.replace("PROFILE", &rig.profile),
        ),
    )
    .unwrap();

    let out = rig.run_with(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
        env,
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(!staged.exists(), "the config write removes the staged copy");
    assert_eq!(json(&out)["plaintextRemoved"], serde_json::json!(counted));
    assert_eq!(json(&out)["plaintextLocations"], serde_json::json!([]));
}

#[tokio::test]
async fn logout_without_a_config_write_removes_old_staged_copies_and_reports_young_ones() {
    for command in [
        vec!["auth", "logout", "--profile"],
        vec!["profile", "remove", "--yes"],
    ] {
        retire_without_a_config_write_reports_young_staged_copies(&command).await;
    }
}

async fn retire_without_a_config_write_reports_young_staged_copies(command: &[&str]) {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    // An orphan record: the profile's section is gone, so logout writes no config.
    std::fs::write(rig.config_path(), "").unwrap();
    let staged = |random: &str| rig.config_dir().join(format!("config.toml.{random}.tmp"));
    let old = staged("0123456789abcdef");
    let young = staged("fedcba9876543210");
    let content = format!("[profiles.{}]\npassword = \"{SECRET}\"\n", rig.profile);
    std::fs::write(&old, &content).unwrap();
    std::fs::write(&young, &content).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
        .unwrap();

    let mut args = command.to_vec();
    args.extend([rig.profile.as_str(), "-o", "json"]);
    let out = rig.run(&args, "");
    assert!(out.status.success(), "{command:?}: {}", message(&out));
    assert!(!rig.records().contains(&rig.profile), "{}", rig.records());
    assert!(!old.exists(), "the old staged copy is removed");
    assert!(young.exists(), "a young staged copy is kept");
    assert!(
        stderr(&out).contains("fedcba9876543210"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        json(&out)["plaintextLocations"],
        serde_json::json!([young.display().to_string()]),
        "{command:?}"
    );
}

/// What follows a config directory that cannot be listed in the places a
/// plaintext copy may remain.
const UNLISTED: &str = "(a directory that cannot be listed: make it readable so they can be found)";

/// A config directory that cannot be listed hides any staged or leftover
/// copy in it, so the directory is reported as a place a plaintext copy may
/// remain, never read as holding none.
#[cfg(unix)]
#[tokio::test]
async fn an_unlistable_config_directory_may_hold_a_plaintext_copy() {
    use std::os::unix::fs::PermissionsExt;
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let dir = rig.config_dir();
    std::fs::write(
        dir.join("config.toml.fedcba9876543210.tmp"),
        format!("[profiles.{}]\npassword = \"{SECRET}\"\n", rig.profile),
    )
    .unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o300)).unwrap();
    // Root lists any directory, so there is nothing hidden to report.
    let unlistable = std::fs::read_dir(&dir).is_err();
    let status = rig.run(
        &["auth", "status", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    let status_text = rig.run(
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
    );
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    if !unlistable {
        return;
    }
    assert!(status.status.success(), "{}", message(&status));
    assert_eq!(
        json(&status)["plaintextLocations"],
        serde_json::json!([dir.display().to_string()]),
        "{}",
        stdout(&status)
    );
    // Cleaning up cannot find the copies until the directory can be listed,
    // so the advice says to make it readable.
    let unlisted = format!("may remain in {} {UNLISTED}", dir.display());
    assert!(verify.status.success(), "{}", message(&verify));
    assert!(stderr(&verify).contains(&unlisted), "{}", stderr(&verify));
    assert!(status_text.status.success(), "{}", message(&status_text));
    let text = stdout(&status_text);
    assert!(
        text.contains(&format!("A plaintext copy of the credential {unlisted}")),
        "{text}"
    );
    assert!(!text.contains("copies remain"), "{text}");
}

/// A staged copy of the configuration counts as a plaintext copy of the
/// profile's credential only while it may hold one: a copy that holds it, or
/// one that cannot be read as a configuration. A copy that parses and holds
/// no secret for the profile is not reported.
#[tokio::test]
async fn status_reports_a_staged_copy_only_when_it_may_hold_the_credential() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let staged = |random: &str| rig.config_dir().join(format!("config.toml.{random}.tmp"));
    let empty = staged("0123456789abcdef");
    let other = staged("1111111111111111");
    let holding = staged("fedcba9876543210");
    let unreadable = staged("abcdefabcdefabcd");
    std::fs::write(&empty, "").unwrap();
    std::fs::write(&other, "[profiles.other]\npassword = \"elsewhere\"\n").unwrap();
    std::fs::write(
        &holding,
        format!("[profiles.{}]\npassword = \"{SECRET}\"\n", rig.profile),
    )
    .unwrap();
    std::fs::write(&unreadable, "[profiles.\npassword = ").unwrap();
    let denied = staged("dddddddddddddddd");
    // Empty, so only its unreadability can make it count.
    std::fs::write(&denied, "").unwrap();
    let mut no_access = std::fs::metadata(&denied).unwrap().permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut no_access, 0o000);
    std::fs::set_permissions(&denied, no_access).unwrap();
    // Root reads a mode-000 file; it then parses as empty and holds nothing.
    let denied_unreadable = std::fs::read(&denied).is_err();

    let status = rig.run(
        &["auth", "status", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert!(status.status.success(), "{}", message(&status));
    let mut reported: Vec<String> = json(&status)["plaintextLocations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|place| place.as_str().unwrap().to_owned())
        .collect();
    reported.sort();
    let mut expected = vec![
        unreadable.display().to_string(),
        holding.display().to_string(),
    ];
    if denied_unreadable {
        expected.push(denied.display().to_string());
    }
    expected.sort();
    assert_eq!(reported, expected);
}

/// The notice names a staged copy that holds the credential as one where it
/// remains, and one that cannot be parsed as one where it may remain: a
/// parse failure does not show the copy holds it.
#[tokio::test]
async fn the_notice_says_a_staged_copy_that_cannot_be_parsed_may_hold_the_credential() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let holding = rig.config_dir().join("config.toml.fedcba9876543210.tmp");
    let unfinished = rig.config_dir().join("config.toml.abcdefabcdefabcd.tmp");
    std::fs::write(
        &holding,
        format!("[profiles.{}]\npassword = \"{SECRET}\"\n", rig.profile),
    )
    .unwrap();
    std::fs::write(&unfinished, "[unfinished").unwrap();

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let text = String::from_utf8_lossy(&verify.stderr);
    assert!(
        text.contains(&format!(
            "a plaintext copy of its credential remains in {} and may remain in {};",
            holding.display(),
            unfinished.display()
        )),
        "{text}"
    );
    assert!(!text.contains(SECRET), "{text}");
}

/// The scan for plaintext copies reads only regular files: a FIFO under a
/// staged copy's name, or under a leftover temporary file's name, directly
/// or behind a symlink, would block the read until a writer appeared. A
/// staged name that is not a regular file counts as a copy, since it cannot
/// be read to clear it; a leftover name is reported only when it parses.
#[tokio::test]
async fn status_does_not_open_a_fifo_where_a_copy_may_be() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let fifo = |path: &std::path::Path| {
        let made = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .unwrap();
        assert!(made.success(), "mkfifo {}", path.display());
    };
    let staged = rig.config_dir().join("config.toml.0123456789abcdef.tmp");
    fifo(&staged);
    fifo(&rig.config_dir().join(".tmpAbC123"));
    let target = rig.config_dir().join("elsewhere");
    fifo(&target);
    std::os::unix::fs::symlink(&target, rig.config_dir().join(".tmpXyZ789")).unwrap();
    let linked = rig.config_dir().join("config.toml.fedcba9876543210.tmp");
    std::os::unix::fs::symlink(&target, &linked).unwrap();

    let mut child = rig
        .command()
        .args([
            "auth",
            "status",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            panic!("auth status blocked on a FIFO");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let status = child.wait_with_output().unwrap();
    assert!(status.status.success(), "{}", message(&status));
    let mut reported: Vec<String> = json(&status)["plaintextLocations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|place| place.as_str().unwrap().to_owned())
        .collect();
    reported.sort();
    let mut expected = vec![staged.display().to_string(), linked.display().to_string()];
    expected.sort();
    assert_eq!(reported, expected);
}

#[tokio::test]
async fn offline_status_and_doctor_report_the_configured_powershell_only_for_dpapi() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let bridge = env!("CARGO_BIN_EXE_servicenow-test-bridge");
    let status = rig.run(
        &[
            "auth",
            "status",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(status.status.success(), "{}", message(&status));
    assert_eq!(json(&status)["powershell"], bridge, "{}", stdout(&status));
    let doctor = rig.run(
        &[
            "doctor",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert_eq!(
        json(&doctor)["checks"][1]["powershell"],
        bridge,
        "{}",
        stdout(&doctor)
    );
    let text = rig.run(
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
    );
    assert!(
        stdout(&text).contains(&format!("PowerShell: {bridge}")),
        "{}",
        stdout(&text)
    );

    let plain = Rig::new();
    plain.seed_legacy(&server, Some("plaintext"), SECRET);
    let status = plain.run(
        &[
            "auth",
            "status",
            "--offline",
            "--profile",
            &plain.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(status.status.success(), "{}", message(&status));
    assert!(
        json(&status).get("powershell").is_none(),
        "{}",
        stdout(&status)
    );
}

#[tokio::test]
async fn offline_status_and_doctor_fail_for_a_profile_without_a_credential() {
    let server = user_server().await;
    let offline = |rig: &Rig| {
        [
            rig.run(
                &["auth", "status", "--offline", "--profile", &rig.profile],
                "",
            ),
            rig.run(&["doctor", "--offline", "--profile", &rig.profile], ""),
        ]
    };

    // Positive control: a keyring profile with its entry passes.
    let keyring = Rig::new();
    let login = keyring.run(&login_args(&keyring, &server.uri(), "keyring"), "pw\n");
    assert!(login.status.success(), "{}", message(&login));
    for out in offline(&keyring) {
        assert!(out.status.success(), "{}", message(&out));
    }
    // The keyring marker without its entry.
    std::fs::remove_file(
        keyring
            .keyring_dir()
            .join(format!("{}.json", keyring.profile)),
    )
    .unwrap();
    for out in offline(&keyring) {
        assert!(!out.status.success(), "{}", message(&out));
        assert!(
            message(&out).contains(&format!(
                "Not signed in for profile '{0}'; run `servicenow auth login --profile {0}`",
                keyring.profile
            )),
            "{}",
            message(&out)
        );
    }

    // No credential and no marker at all.
    let none = Rig::new();
    std::fs::create_dir_all(none.config_dir()).unwrap();
    std::fs::write(
        none.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\n",
            p = none.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    for out in offline(&none) {
        assert!(!out.status.success(), "{}", message(&out));
        assert!(
            message(&out).contains("No password configured"),
            "{}",
            message(&out)
        );
    }
}

#[tokio::test]
async fn offline_status_and_doctor_refuse_an_enrolled_sign_in_for_an_instance_override() {
    let rig = Rig::new();
    let one = user_server().await;
    let other = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    // Any bridge launch fails, so a passing offline run never reached the store.
    let no_bridge = [("DPAPI_FAKE_FAULT", "exit-before-handshake")];
    let offline = |instance: Option<&str>| {
        let mut prefix = Vec::new();
        if let Some(instance) = instance {
            prefix.extend(["--instance", instance]);
        }
        [
            vec!["auth", "status", "--offline"],
            vec!["doctor", "--offline"],
        ]
        .map(|command| {
            let mut args = prefix.clone();
            args.extend(command);
            args.extend(["--profile", rig.profile.as_str()]);
            rig.run_with(&args, "", &no_bridge)
        })
    };

    for out in offline(None) {
        assert!(out.status.success(), "{}", message(&out));
    }
    let other_uri = other.uri();
    for out in offline(Some(&other_uri)) {
        assert!(!out.status.success(), "{}", message(&out));
        assert!(
            message(&out).contains("the saved sign-in"),
            "{}",
            message(&out)
        );
    }
}

#[tokio::test]
async fn a_malformed_config_is_reported_by_position_without_quoting_its_lines() {
    let rig = Rig::new();
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    // An unquoted password: the parse error must not echo the line.
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"https://example.com\"\npassword = {SECRET}\n",
            p = rig.profile
        ),
    )
    .unwrap();
    for args in [
        vec!["auth", "status", "--offline"],
        vec!["doctor", "--offline"],
        vec!["config", "show"],
    ] {
        let out = rig.run(&args, "");
        assert!(!out.status.success(), "{args:?}: {}", message(&out));
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert!(text.contains("config.toml"), "{args:?}: {text}");
        assert!(text.contains("line 5"), "{args:?}: {text}");
        assert!(!text.contains(SECRET), "{args:?}: {text}");
    }
}

/// Without `WSL_DISTRO_NAME` the store cannot bind a sign-in: an explicit
/// choice of it is refused with the reason and the alternatives, before any
/// secret is read or the bridge launched.
#[cfg(unix)]
#[tokio::test]
async fn an_explicit_dpapi_choice_without_a_distro_name_names_the_reason() {
    let rig = Rig::new();
    let server = user_server().await;
    let output = rig
        .command()
        .args(login_args(&rig, &server.uri(), "dpapi"))
        .env("DPAPI_FAKE_FAULT", "exit-before-handshake")
        .env_remove("WSL_DISTRO_NAME")
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = message(&output);
    assert!(text.contains("WSL_DISTRO_NAME is not set"), "{text}");
    assert!(text.contains("--credential-store keyring"), "{text}");
    assert!(!rig.records_path().exists());
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_mistyped_config_value_is_not_echoed_in_the_parse_error() {
    // A value of the wrong type is quoted by the deserializer's message.
    for (line, secret) in [
        ("password = 48151623".to_string(), "48151623"),
        (format!("credential = \"{SECRET}\""), SECRET),
        // An escaped quote inside the value must not end the redaction.
        (
            format!("credential = \"{SECRET}\\\"tail-canary\""),
            "tail-canary",
        ),
        (format!("credential = \"{SECRET}\\\"tail-canary\""), SECRET),
    ] {
        let rig = Rig::new();
        std::fs::create_dir_all(rig.config_dir()).unwrap();
        std::fs::write(
            rig.config_path(),
            format!(
                "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"https://example.com\"\n{line}\n",
                p = rig.profile
            ),
        )
        .unwrap();
        let out = rig.run(&["auth", "status", "--offline"], "");
        assert!(!out.status.success(), "{line}: {}", message(&out));
        let text = format!("{}{}", stdout(&out), stderr(&out));
        assert!(text.contains("config.toml"), "{line}: {text}");
        assert!(text.contains("invalid type"), "{line}: {text}");
        assert!(!text.contains(secret), "{line}: {text}");
    }
}

#[tokio::test]
async fn a_sign_in_over_plaintext_removes_a_young_staged_copy_holding_it() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(
        rig.init_basic(&server, "plaintext", SECRET)
            .status
            .success()
    );
    // An interrupted write leaves a staged copy of the config holding SECRET.
    let killed = rig.run_with(
        &["profile", "use", &rig.profile],
        "",
        &[("SERVICENOW_TEST_WRITE_FAULT", "config.toml:leave-staged")],
    );
    assert!(!killed.status.success());
    let staged = || dpapi_store::durable::staged_copies(&rig.config_path()).unwrap();
    assert_eq!(staged().len(), 1);

    let login = rig.run(&login_args(&rig, &server.uri(), "dpapi"), "newer-pw\n");
    assert!(login.status.success(), "{}", message(&login));
    assert_eq!(staged(), Vec::<std::path::PathBuf>::new());
    assert!(!rig.config().contains(SECRET), "{}", rig.config());
}

#[tokio::test]
async fn logout_after_an_interrupted_switch_from_keyring_removes_the_keyring_entry() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "keyring", SECRET).status.success());
    let entry = rig.keyring_dir().join(format!("{}.json", rig.profile));
    assert!(entry.exists());
    // The switch writes config.toml (marker dpapi) and dies before the record.
    let switch = rig.run_with(
        &login_args(&rig, &server.uri(), "dpapi"),
        "newer-pw\n",
        &[(
            "SERVICENOW_TEST_WRITE_FAULT",
            "enrollment.toml:leave-staged",
        )],
    );
    assert!(!switch.status.success());
    assert!(
        rig.config().contains("credential_store = \"dpapi\""),
        "{}",
        rig.config()
    );
    assert!(!rig.records().contains(&rig.profile));

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(!entry.exists());
    assert_eq!(json(&out)["loggedOut"], true, "{}", stdout(&out));
}

#[tokio::test]
async fn logout_of_a_plaintext_profile_leaves_the_os_keychain_alone() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(
        rig.init_basic(&server, "plaintext", SECRET)
            .status
            .success()
    );
    // A keyring entry under the same name that logout must not touch.
    std::fs::create_dir_all(rig.keyring_dir()).unwrap();
    let entry = rig.keyring_dir().join(format!("{}.json", rig.profile));
    std::fs::write(&entry, b"{}").unwrap();

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(!rig.config().contains(SECRET), "{}", rig.config());
    assert!(entry.exists());
    assert!(!message(&out).contains("keychain"), "{}", message(&out));
}

#[tokio::test]
async fn logout_warns_when_a_stray_keyring_entry_cannot_be_removed() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    // A directory where the keyring entry file would be makes its removal fail.
    std::fs::create_dir_all(rig.keyring_dir().join(format!("{}.json", rig.profile))).unwrap();

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        message(&out).contains("may remain in the OS keychain"),
        "{}",
        message(&out)
    );
    assert_eq!(rig.entries(), 0);
}

#[tokio::test]
async fn forget_plaintext_with_the_entry_deleted_removes_nothing() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    for file in dpapi_store::test_support::files_under(&rig.store_dir()).unwrap() {
        if file.extension().is_some_and(|ext| ext == "dpapi") {
            std::fs::remove_file(file).unwrap();
        }
    }
    let (holding, unrelated) = seed_leftovers(&rig);
    let before = std::fs::read(rig.config_path()).unwrap();
    let output = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
    assert!(
        holding.exists(),
        "the only remaining copy of the secret must survive a refused forget"
    );
    assert!(unrelated.exists());
}

#[tokio::test]
async fn verify_fails_when_the_entry_is_gone_even_with_an_environment_token() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let ok = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(ok.status.success(), "{}", stderr(&ok));
    for file in dpapi_store::test_support::files_under(&rig.store_dir()).unwrap() {
        if file.extension().is_some_and(|ext| ext == "dpapi") {
            std::fs::remove_file(file).unwrap();
        }
    }
    let gone = rig.run_with(
        &["auth", "verify", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_PASSWORD", "from-the-environment")],
    );
    assert!(!gone.status.success(), "{}{}", stdout(&gone), stderr(&gone));
}

#[tokio::test]
async fn an_unparsable_enrollment_record_is_an_error() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    std::fs::write(rig.records_path(), "[[[ not toml").unwrap();
    let output = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    let message = format!("{}{}", stderr(&output), stdout(&output));
    assert!(message.contains("enrollment"), "{message}");
}

fn message(output: &std::process::Output) -> String {
    format!("{}{}", stderr(output), stdout(output))
}

fn login_args<'a>(rig: &'a Rig, instance: &'a str, store: &'a str) -> Vec<&'a str> {
    vec![
        "auth",
        "login",
        &rig.profile,
        "--instance",
        instance,
        "--method",
        "basic",
        "--username",
        "alice",
        "--secret-stdin",
        "--credential-store",
        store,
    ]
}

const RECORD_WRITE_FAILS: &str = "enrollment.toml:before-rename";

#[tokio::test]
async fn a_keyring_re_login_whose_config_write_fails_keeps_the_previous_keyring_sign_in() {
    let rig = Rig::new();
    let server = user_server().await;
    let first = rig.run(&login_args(&rig, &server.uri(), "keyring"), "first-pw\n");
    assert!(first.status.success(), "{}", message(&first));

    let again = rig.run_with(
        &login_args(&rig, &server.uri(), "keyring"),
        "second-pw\n",
        &[("SERVICENOW_TEST_WRITE_FAULT", "config.toml:before-rename")],
    );
    assert!(!again.status.success(), "{}", message(&again));

    server.reset().await;
    expect_auth(&server, &basic_header("alice", "first-pw"), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;
}

#[tokio::test]
async fn a_first_keyring_login_whose_config_write_fails_leaves_no_keyring_entry() {
    let rig = Rig::new();
    let server = user_server().await;
    let out = rig.run_with(
        &login_args(&rig, &server.uri(), "keyring"),
        "pw\n",
        &[("SERVICENOW_TEST_WRITE_FAULT", "config.toml:before-rename")],
    );
    assert!(!out.status.success(), "{}", message(&out));
    assert!(
        !rig.keyring_dir()
            .join(format!("{}.json", rig.profile))
            .exists(),
        "the new keyring entry is removed"
    );
}

fn port_of(server: &wiremock::MockServer) -> String {
    server.address().port().to_string()
}

fn record_port(rig: &Rig) -> String {
    rig.records()
        .lines()
        .find_map(|line| line.strip_prefix("port = "))
        .unwrap_or_default()
        .to_string()
}

#[tokio::test]
async fn signing_in_to_another_instance_replaces_the_entry_and_deletes_the_old_one() {
    let rig = Rig::new();
    let one = user_server().await;
    let two = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    let out = rig.run(&login_args(&rig, &two.uri(), "dpapi"), "second-pw\n");
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(rig.entries(), 1);
    assert_eq!(record_port(&rig), port_of(&two));
    expect_auth(&two, &basic_header("alice", "second-pw"), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    two.verify().await;
}

/// A stored entry that cannot be decrypted, or that belongs to another
/// environment, is fixed by signing in again: an authentication error whose
/// remediation names the active profile, since `auth login` without one
/// signs in `default`.
#[tokio::test]
async fn an_unreadable_entry_is_an_auth_error_naming_the_active_profile() {
    for fault in ["get=error:corrupt", "get=error:wrong-environment"] {
        let rig = Rig::new();
        let server = user_server().await;
        assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
        assert!(
            rig.config()
                .contains(&format!("active_profile = \"{}\"", rig.profile))
        );
        for args in [
            &["auth", "verify", "-o", "json"][..],
            &["auth", "status", "-o", "json"][..],
        ] {
            let out = rig.run_with(args, "", &[("DPAPI_FAKE_FAULT", fault)]);
            assert_eq!(
                out.status.code(),
                Some(3),
                "{fault} {args:?}: {}",
                message(&out)
            );
            let envelope: serde_json::Value = serde_json::from_str(stderr(&out).trim())
                .unwrap_or_else(|_| panic!("{fault} {args:?}: {}", stderr(&out)));
            let error = &envelope["error"];
            assert_eq!(error["kind"], "auth", "{envelope}");
            assert_eq!(
                error["remediation"],
                format!(
                    "run `servicenow auth login --profile {}` to sign in again",
                    rig.profile
                ),
                "{envelope}"
            );
            assert!(
                !error["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("auth login"),
                "{envelope}"
            );
        }
    }
}

/// A delete whose outcome is unknown may have been applied, so the warning
/// says the entry may remain; a delete that was refused says it remains.
#[tokio::test]
async fn a_logout_warning_says_may_remain_only_when_the_delete_outcome_is_unknown() {
    for (fault, verb, left) in [
        ("delete=apply-then-exit", "may remain", 0),
        ("delete=error:corrupt", "remains", 1),
    ] {
        let rig = Rig::new();
        let server = user_server().await;
        assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
        let out = rig.run_with(
            &["auth", "logout", "--profile", &rig.profile],
            "",
            &[("DPAPI_FAKE_FAULT", fault)],
        );
        assert!(out.status.success(), "{fault}: {}", message(&out));
        let text = stderr(&out);
        assert!(
            text.contains(&format!("an encrypted entry {verb} in the DPAPI store")),
            "{fault}: {text}"
        );
        assert_eq!(rig.entries(), left, "{fault}");
    }
}

/// `auth migrate` leaves a plaintext-by-choice profile alone and says so.
#[tokio::test]
async fn migrating_a_plaintext_profile_says_it_keeps_plaintext_by_choice() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(
        rig.init_basic(&server, "plaintext", SECRET)
            .status
            .success()
    );
    let out = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(json(&out)["migrated"], false, "{}", stdout(&out));
    assert_eq!(json(&out)["keptPlaintext"], true, "{}", stdout(&out));
    let out = rig.run(
        &[
            "auth",
            "migrate",
            "--profile",
            &rig.profile,
            "--output",
            "text",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        stdout(&out).contains("keeps its credential in plaintext by choice"),
        "{}",
        stdout(&out)
    );
    assert!(rig.config().contains(SECRET), "{}", rig.config());
}

#[tokio::test]
async fn switching_to_plaintext_with_the_bridge_down_warns_and_drops_the_record() {
    let rig = Rig::new();
    let one = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "plaintext"),
        "plain-pw\n",
        &[("DPAPI_FAKE_FAULT", "exit-before-handshake")],
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        stderr(&out).contains("an encrypted entry remains"),
        "{}",
        stderr(&out)
    );
    assert!(!rig.records().contains(&rig.profile), "{}", rig.records());
    assert!(rig.config().contains("credential_store = \"plaintext\""));
    assert!(rig.config().contains("plain-pw"));
}

#[tokio::test]
async fn a_failed_record_write_on_first_sign_in_deletes_only_its_own_entry() {
    let rig = Rig::new();
    let one = user_server().await;
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "pw\n",
        &[("SERVICENOW_TEST_WRITE_FAULT", RECORD_WRITE_FAILS)],
    );
    assert!(!out.status.success());
    assert_eq!(rig.entries(), 0);
    assert!(!rig.records().contains(&rig.profile));
    assert!(!rig.config().contains("[profiles."), "{}", rig.config());
}

#[tokio::test]
async fn an_unconfirmed_record_write_keeps_the_entry_and_the_record() {
    let rig = Rig::new();
    let one = user_server().await;
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "pw\n",
        &[(
            "SERVICENOW_TEST_WRITE_FAULT",
            "enrollment.toml:not-confirmed",
        )],
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        stderr(&out).contains("not confirmed on disk"),
        "{}",
        stderr(&out)
    );
    assert_eq!(rig.entries(), 1);
    assert!(rig.records().contains("wsl-dpapi"));
}

#[tokio::test]
async fn an_unconfirmed_record_write_on_a_changed_binding_keeps_both_entries() {
    let rig = Rig::new();
    let one = user_server().await;
    let two = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    let out = rig.run_with(
        &login_args(&rig, &two.uri(), "dpapi"),
        "second-pw\n",
        &[(
            "SERVICENOW_TEST_WRITE_FAULT",
            "enrollment.toml:not-confirmed",
        )],
    );
    assert!(out.status.success(), "{}", message(&out));
    assert!(
        stderr(&out).contains("previous sign-in's encrypted entry was kept"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        rig.entries(),
        2,
        "the old entry stays until the record is confirmed"
    );
}

#[tokio::test]
async fn a_changed_binding_with_a_failing_record_write_keeps_the_old_sign_in_working() {
    let rig = Rig::new();
    let one = user_server().await;
    let two = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    let out = rig.run_with(
        &login_args(&rig, &two.uri(), "dpapi"),
        "second-pw\n",
        &[("SERVICENOW_TEST_WRITE_FAULT", RECORD_WRITE_FAILS)],
    );
    assert!(!out.status.success());
    assert_eq!(rig.entries(), 1, "the new entry is deleted");
    assert_eq!(record_port(&rig), port_of(&one), "the old record stays");
    assert!(rig.config().contains(&one.uri()), "{}", rig.config());

    expect_auth(&one, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    one.verify().await;
}

#[tokio::test]
async fn when_the_restore_fails_too_the_mismatch_is_reported_and_the_next_command_sends_nothing() {
    let rig = Rig::new();
    let one = user_server().await;
    let two = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    let out = rig.run_with(
        &login_args(&rig, &two.uri(), "dpapi"),
        "second-pw\n",
        &[(
            "SERVICENOW_TEST_WRITE_FAULT",
            "enrollment.toml:before-rename,config.toml:before-rename:2",
        )],
    );
    assert!(!out.status.success());
    assert!(
        message(&out).contains("no longer matches the profile"),
        "{}",
        message(&out)
    );

    one.reset().await;
    two.reset().await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!status.status.success());
    assert!(
        message(&status).contains("the saved sign-in"),
        "{}",
        message(&status)
    );
    assert!(one.received_requests().await.unwrap().is_empty());
    assert!(two.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_same_binding_re_login_with_a_failing_config_write_keeps_a_working_sign_in() {
    let rig = Rig::new();
    let one = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "newer-pw\n",
        &[("SERVICENOW_TEST_WRITE_FAULT", "config.toml:before-rename")],
    );
    assert!(!out.status.success());
    assert!(
        message(&out).contains("could not be saved"),
        "{}",
        message(&out)
    );
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    assert_eq!(rig.entries(), 1);
}

#[tokio::test]
async fn an_outcome_unknown_set_that_landed_completes_only_after_the_second_set_succeeds() {
    // Bridge launches on a first sign-in: identify 0, probe 1, set 2,
    // get_locked 3, retried set 4.
    let one = user_server().await;
    let rig = Rig::new();
    std::fs::create_dir_all(rig.store_dir()).unwrap();
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "pw\n",
        &[("DPAPI_FAKE_FAULT", "set=apply-then-exit@2")],
    );
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(rig.entries(), 1);
    assert!(rig.records().contains("wsl-dpapi"));

    let rig = Rig::new();
    std::fs::create_dir_all(rig.store_dir()).unwrap();
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "pw\n",
        &[(
            "DPAPI_FAKE_FAULT",
            "set=apply-then-exit@2,set=apply-then-exit@4",
        )],
    );
    assert!(!out.status.success());
    assert!(message(&out).contains("unknown"), "{}", message(&out));
    assert!(
        !rig.records().contains(&rig.profile),
        "no record without a confirmed entry"
    );
}

#[tokio::test]
async fn a_failed_second_set_after_an_unknown_outcome_removes_the_new_entry_and_reports_unknown() {
    // Bridge launches on a first sign-in: identify 0, probe 1, set 2,
    // get_locked 3, retried set 4. The first set lands; the retried one fails.
    let one = user_server().await;
    let rig = Rig::new();
    std::fs::create_dir_all(rig.store_dir()).unwrap();
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "pw\n",
        &[(
            "DPAPI_FAKE_FAULT",
            "set=apply-then-exit@2,set=exit-during-request@4",
        )],
    );
    assert!(!out.status.success());
    assert!(
        message(&out).contains("outcome unknown"),
        "{}",
        message(&out)
    );
    assert_eq!(rig.entries(), 0, "the unconfirmed new entry is removed");
    assert!(!rig.records().contains(&rig.profile), "{}", rig.records());
}

#[tokio::test]
async fn a_set_that_never_landed_leaves_no_entry_and_no_record() {
    let one = user_server().await;
    let rig = Rig::new();
    let out = rig.run_with(
        &login_args(&rig, &one.uri(), "dpapi"),
        "pw\n",
        &[("DPAPI_FAKE_FAULT", "set=exit-during-request")],
    );
    assert!(!out.status.success());
    assert_eq!(rig.entries(), 0);
    assert!(!rig.records().contains(&rig.profile));
}

#[tokio::test]
async fn a_stored_sign_in_is_refused_for_an_instance_override_and_nothing_is_sent_there() {
    let rig = Rig::new();
    let one = user_server().await;
    let other = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    other.reset().await;
    let out = rig.run(
        &[
            "--instance",
            &other.uri(),
            "--profile",
            &rig.profile,
            "auth",
            "status",
        ],
        "",
    );
    assert!(!out.status.success());
    assert!(
        message(&out).contains("the saved sign-in"),
        "{}",
        message(&out)
    );
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn a_legacy_inline_password_is_not_sent_to_an_overriding_instance() {
    let rig = Rig::new();
    let one = user_server().await;
    let other = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            p = rig.profile,
            uri = one.uri(),
        ),
    )
    .unwrap();
    other.reset().await;
    let out = rig.run(
        &[
            "--instance",
            &other.uri(),
            "--profile",
            &rig.profile,
            "auth",
            "status",
        ],
        "",
    );
    assert!(!out.status.success());
    assert!(other.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn profile_use_keeps_another_profiles_legacy_password() {
    let rig = Rig::new();
    let one = user_server().await;
    rig.seed_legacy(&one, Some("file"), SECRET);
    let mut config = rig.config();
    config.push_str(
        "\n[profiles.other]\ninstance = \"https://other.example.com\"\nauth_type = \"basic\"\nusername = \"bob\"\npassword = \"legacy-bob\"\n",
    );
    std::fs::write(rig.config_path(), config).unwrap();
    let out = rig.run(&["profile", "use", "other"], "");
    assert!(out.status.success(), "{}", message(&out));
    let config = rig.config();
    assert!(config.contains("password = \"legacy-bob\""), "{config}");
    assert!(config.contains(SECRET), "{config}");
}

#[tokio::test]
async fn a_sign_in_over_the_kind_limit_is_refused_and_one_at_the_limit_is_stored() {
    let one = user_server().await;
    let rig = Rig::new();
    let out = rig.run(
        &login_args(&rig, &one.uri(), "dpapi"),
        &format!("{}\n", "x".repeat(4096)),
    );
    assert!(!out.status.success());
    assert!(message(&out).contains("4 KiB"), "{}", message(&out));
    assert_eq!(rig.entries(), 0);
    assert!(!rig.records().contains(&rig.profile));

    let ok = rig.run(
        &login_args(&rig, &one.uri(), "dpapi"),
        &format!("{}\n", "x".repeat(3000)),
    );
    assert!(ok.status.success(), "{}", message(&ok));
    assert_eq!(rig.entries(), 1);
}

/// Two first sign-ins to different instances, ordered by `frame-guarded`:
/// A holds its binding's guard and pauses, B signs in and completes, A is
/// released, finds a record implying a guard it does not hold, restarts, and
/// the run ends with A's record, its entry, and B's entry retired.
#[tokio::test]
async fn a_sign_in_that_finds_a_record_it_holds_no_guard_for_restarts_and_retires_the_other_entry()
{
    let rig = Rig::new();
    let first = user_server().await;
    let second = user_server().await;
    let (first_uri, second_uri) = (first.uri(), second.uri());
    let mut a = rig.spawn(
        &[&["--verbose"][..], &login_args(&rig, &first_uri, "dpapi")].concat(),
        "a-pw\n",
        &[("SERVICENOW_TEST_PAUSE", "frame-guarded")],
    );
    rig.wait_reached("frame-guarded");
    let b = rig.run(&login_args(&rig, &second_uri, "dpapi"), "b-pw\n");
    assert!(b.status.success(), "{}", message(&b));
    assert_eq!(rig.entries(), 1);
    assert_eq!(record_port(&rig), port_of(&second));
    assert!(a.is_running(), "A is still paused");

    rig.release("frame-guarded");
    let a = a.wait();
    assert!(a.status.success(), "{}", message(&a));
    let restarts = stderr(&a)
        .lines()
        .filter(|line| *line == "profile changed by another process; restarting")
        .count();
    assert_eq!(restarts, 1, "{}", stderr(&a));
    assert_eq!(rig.entries(), 1, "B's entry is retired");
    assert_eq!(record_port(&rig), port_of(&first), "{}", rig.records());
}

/// Starts `racer` while `paused` sits at a point that holds the config lock,
/// following the plan's sequence: the racer pre-releases `config-lock-wait`,
/// reports that it reached the lock, and must still be running 3 s later.
/// Returns the racer for the caller to finish after releasing `paused`.
fn start_blocked_racer(rig: &Rig, args: &[&str], stdin: &str) -> rig::Running {
    rig.release("config-lock-wait");
    let mut racer = rig.spawn(
        args,
        stdin,
        &[("SERVICENOW_TEST_PAUSE", "config-lock-wait")],
    );
    rig.wait_reached("config-lock-wait");
    assert!(
        !racer.finish_within(std::time::Duration::from_secs(3)),
        "the racer finished while the lock was held"
    );
    racer
}

#[tokio::test]
async fn a_paired_read_holds_the_shared_lock_so_a_racing_re_login_cannot_split_it() {
    let rig = Rig::new();
    let one = user_server().await;
    let two = user_server().await;
    assert!(rig.init_basic(&one, "dpapi", SECRET).status.success());
    expect_auth(&one, &basic_header("alice", SECRET), 1).await;

    let reader = rig.spawn(
        &["auth", "status", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_TEST_PAUSE", "between-reads")],
    );
    rig.wait_reached("between-reads");
    let two_uri = two.uri();
    let racer = start_blocked_racer(&rig, &login_args(&rig, &two_uri, "dpapi"), "second-pw\n");

    rig.release("between-reads");
    let reader = reader.wait();
    assert!(reader.status.success(), "{}", message(&reader));
    let racer = racer.wait();
    assert!(racer.status.success(), "{}", message(&racer));
    one.verify().await;
    assert_eq!(record_port(&rig), port_of(&two));
}

#[tokio::test]
async fn a_write_back_holds_the_lock_from_its_compare_to_its_write() {
    let rig = Rig::new();
    let one = user_server().await;
    let two = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"browser\"\ncredential_store = \"plaintext\"\n\n[profiles.{p}.credential]\nkind = \"browser\"\ncookie = \"JSESSIONID=initial-session\"\nuser_token = \"synthetic-user-token\"\n",
            p = rig.profile,
            uri = one.uri(),
        ),
    )
    .unwrap();
    one.reset().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/api/now/table/incident"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header("set-cookie", "JSESSIONID=rotated-session; Path=/; HttpOnly")
                .set_body_json(serde_json::json!({"result": []})),
        )
        .mount(&one)
        .await;

    let writer = rig.spawn(
        &["--profile", &rig.profile, "incidents", "list"],
        "",
        &[("SERVICENOW_TEST_PAUSE", "writeback-compare")],
    );
    rig.wait_reached("writeback-compare");
    let two_uri = two.uri();
    let racer = start_blocked_racer(
        &rig,
        &login_args(&rig, &two_uri, "plaintext"),
        "second-pw\n",
    );

    rig.release("writeback-compare");
    let writer = writer.wait();
    assert!(writer.status.success(), "{}", message(&writer));
    let racer = racer.wait();
    assert!(racer.status.success(), "{}", message(&racer));
    let config = rig.config();
    assert!(config.contains(&two.uri()), "{config}");
    assert!(
        !config.contains("rotated-session"),
        "the old instance's cookie survives under the new one: {config}"
    );
}

fn token_response(access: &str) -> wiremock::ResponseTemplate {
    wiremock::ResponseTemplate::new(200)
        .set_delay(std::time::Duration::from_millis(700))
        .set_body_json(serde_json::json!({
            "access_token": access,
            "refresh_token": "new-refresh",
            "token_type": "Bearer",
            "expires_in": 3600
        }))
}

async fn token_server(access: &str, calls: u64) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    let server = user_server().await;
    wiremock::Mock::given(method("POST"))
        .and(path("/oauth_token.do"))
        .respond_with(token_response(access))
        .expect(calls)
        .mount(&server)
        .await;
    server
}

fn migrate_oauth(rig: &Rig) {
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(rig.records().contains("oauth"), "{}", rig.records());
}

#[tokio::test]
async fn two_processes_refreshing_an_expired_oauth_token_send_one_exchange() {
    let rig = Rig::new();
    let server = token_server("fresh-access", 1).await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    migrate_oauth(&rig);

    let args = [
        "auth",
        "status",
        "--profile",
        rig.profile.as_str(),
        "-o",
        "json",
    ];
    let first = rig.spawn(&args, "", &[]);
    let second = rig.spawn(&args, "", &[]);
    for output in [first.wait(), second.wait()] {
        assert!(output.status.success(), "{}", stderr(&output));
    }
    server.verify().await;
}

/// A refresh the server refuses with an OAuth error asks for a new sign-in
/// (the AUTH exit code); a server-side outage is a retryable general failure.
#[tokio::test]
async fn a_refused_refresh_asks_for_a_new_login_and_an_outage_says_retry() {
    use wiremock::matchers::{method, path};
    for (status, code, exit) in [
        (401, "access_denied", 3),
        (400, "invalid_grant", 3),
        (401, "invalid_client", 3),
        (400, "unauthorized_client", 3),
        (503, "temporarily_unavailable", 1),
        (500, "server_error", 1),
    ] {
        let rig = Rig::new();
        let server = user_server().await;
        wiremock::Mock::given(method("POST"))
            .and(path("/oauth_token.do"))
            .respond_with(wiremock::ResponseTemplate::new(status).set_body_json(
                if code == "access_denied" {
                    // ServiceNow's answer to an expired or revoked refresh token.
                    serde_json::json!({ "error": "server_error", "error_description": code })
                } else {
                    serde_json::json!({ "error": code })
                },
            ))
            .mount(&server)
            .await;
        rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
        migrate_oauth(&rig);
        let output = rig.run(
            &["auth", "status", "--profile", &rig.profile, "-o", "json"],
            "",
        );
        let text = message(&output);
        assert_eq!(output.status.code(), Some(exit), "{code}: {text}");
        assert!(text.contains(code), "{code}: {text}");
        assert_eq!(text.contains("retry"), exit == 1, "{code}: {text}");
    }
}

#[tokio::test]
async fn an_oauth_sign_in_without_a_refresh_token_asks_for_a_new_login() {
    let rig = Rig::new();
    let server = token_server("unused", 0).await;
    rig.seed_legacy_oauth(&server, None, "client-1");
    migrate_oauth(&rig);

    let output = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    let text = message(&output);
    assert!(text.contains("no refresh token is available"), "{text}");
    assert!(text.contains("auth login"), "{text}");
    assert!(!text.contains("retry"), "{text}");
    server.verify().await;
}

#[tokio::test]
async fn a_changed_oauth_client_id_is_refused_without_a_request() {
    let rig = Rig::new();
    let server = token_server("unused", 0).await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    migrate_oauth(&rig);
    let edited = rig.config().replace("client-1", "client-2");
    std::fs::write(rig.config_path(), edited).unwrap();

    let output = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    assert!(
        message(&output).contains("sign in again"),
        "{}",
        message(&output)
    );
    server.verify().await;
}

fn with_marker(rig: &Rig, marker: &str) {
    let edited = rig.config().replace(
        "credential_store = \"file\"",
        &format!("credential_store = \"{marker}\""),
    );
    assert!(edited.contains(marker), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();
}

#[tokio::test]
async fn an_unknown_marker_fails_every_credential_command_and_an_env_secret_still_works() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    with_marker(&rig, "from-the-future");

    for args in [
        vec!["auth", "status"],
        vec!["auth", "logout"],
        vec!["incident", "list"],
        vec!["doctor"],
    ] {
        let mut full = args.clone();
        full.extend(["--profile", rig.profile.as_str()]);
        let output = rig.run(&full, "");
        let text = message(&output);
        assert!(!output.status.success(), "{args:?}: {text}");
        assert!(
            text.contains("unknown credential_store `from-the-future`"),
            "{args:?}: {text}"
        );
    }
    assert!(rig.config().contains(SECRET), "the legacy secret must stay");

    expect_auth(&server, &basic_header("alice", "env-secret"), 1).await;
    let output = rig.run_with(
        &["auth", "status", "--profile", &rig.profile, "-o", "json"],
        "",
        &[("SERVICENOW_PASSWORD", "env-secret")],
    );
    assert!(output.status.success(), "{}", message(&output));
    server.verify().await;
}

#[tokio::test]
async fn logout_of_an_enrolled_profile_with_an_unknown_marker_follows_the_record() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let edited = rig.config().replace(
        "credential_store = \"dpapi\"",
        "credential_store = \"from-the-future\"",
    );
    assert!(edited.contains("from-the-future"), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();

    let out = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(rig.entries(), 0);
    assert!(!rig.records().contains(&rig.profile), "{}", rig.records());
    assert!(
        !rig.config().contains("from-the-future"),
        "{}",
        rig.config()
    );
}

#[tokio::test]
async fn profile_remove_with_an_unknown_marker_warns_and_removes_the_profile() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    with_marker(&rig, "from-the-future");

    let output = rig.run(&["profile", "remove", &rig.profile, "--yes"], "");
    assert!(output.status.success(), "{}", message(&output));
    assert!(
        message(&output).contains("from-the-future"),
        "{}",
        message(&output)
    );
    assert!(!rig.config().contains("[profiles."), "{}", rig.config());
}

#[tokio::test]
async fn logout_of_a_plaintext_profile_removes_the_inline_secret() {
    let rig = Rig::new();
    let server = user_server().await;
    let init = rig.init_basic(&server, "plaintext", SECRET);
    assert!(init.status.success(), "{}", message(&init));
    assert!(rig.config().contains(SECRET));

    let output = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(output.status.success(), "{}", message(&output));
    assert!(!rig.config().contains(SECRET), "{}", rig.config());
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(
        message(&status).contains("No password configured"),
        "{}",
        message(&status)
    );
}

#[tokio::test]
async fn status_reports_the_source_of_every_store_marker() {
    let cases = [
        ("plaintext", "config-file"),
        ("keyring", "os-keychain"),
        ("dpapi", "wsl-dpapi"),
    ];
    for (store, source) in cases {
        let rig = Rig::new();
        let server = user_server().await;
        let init = rig.init_basic(&server, store, SECRET);
        assert!(init.status.success(), "{store}: {}", message(&init));
        let status = rig.run(
            &["auth", "status", "--profile", &rig.profile, "-o", "json"],
            "",
        );
        assert!(status.status.success(), "{store}: {}", message(&status));
        let report = json(&status);
        assert_eq!(report["credentialStore"], source, "{store}");
        assert_eq!(report["insideGuarantee"], store == "dpapi", "{store}");
        assert_eq!(
            report["plaintextLocations"].as_array().unwrap().len(),
            usize::from(store == "plaintext"),
            "{store}"
        );
    }
}

fn make_foreign(rig: &Rig) {
    let edited = rig
        .records()
        .lines()
        .map(|line| {
            if line.starts_with("uid = ") {
                "uid = 7777"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(edited.contains("uid = 7777"), "{edited}");
    std::fs::write(rig.records_path(), edited).unwrap();
}

#[tokio::test]
async fn a_record_of_another_user_is_not_usable_here_and_sends_nothing() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    make_foreign(&rig);
    server.reset().await;

    let output = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    let text = message(&output);
    assert!(text.contains("7777"), "{text}");
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn signing_in_over_a_foreign_record_replaces_it() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    make_foreign(&rig);

    let again = rig.init_basic(&server, "dpapi", "second-secret");
    assert!(again.status.success(), "{}", message(&again));
    assert!(!rig.records().contains("uid = 7777"), "{}", rig.records());
    expect_auth(&server, &basic_header("alice", "second-secret"), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;
}

#[tokio::test]
async fn switching_away_from_and_logging_out_of_a_foreign_record_retire_it() {
    for action in ["switch", "logout"] {
        let rig = Rig::new();
        let server = user_server().await;
        assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
        make_foreign(&rig);
        let output = if action == "switch" {
            rig.init_basic(&server, "plaintext", "plain-secret")
        } else {
            rig.run(&["auth", "logout", "--profile", &rig.profile], "")
        };
        assert!(output.status.success(), "{action}: {}", message(&output));
        assert!(
            !rig.records_path().exists() || !rig.records().contains(&rig.profile),
            "{action}: {}",
            rig.records()
        );
    }
}

#[tokio::test]
async fn a_failed_store_preflight_asks_for_no_secret_and_sends_nothing() {
    let rig = Rig::new();
    let server = user_server().await;
    // Without --secret-stdin and without a terminal, reading the password
    // would fail with a prompt error; the store error must come first.
    let output = rig.run_with(
        &[
            "auth",
            "login",
            &rig.profile,
            "--instance",
            &server.uri(),
            "--method",
            "basic",
            "--username",
            "alice",
            "--credential-store",
            "dpapi",
        ],
        "",
        &[("DPAPI_FAKE_FAULT", "exit-before-handshake")],
    );
    assert!(!output.status.success());
    let text = message(&output);
    assert!(text.contains("--credential-store plaintext"), "{text}");
    assert!(!text.to_lowercase().contains("password"), "{text}");
    assert!(server.received_requests().await.unwrap().is_empty());
    assert!(!rig.config_path().exists());
}

#[tokio::test]
async fn profile_remove_retires_the_record_and_the_entry_and_reports_an_orphan_otherwise() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let removed = rig.run(&["profile", "remove", &rig.profile, "--yes"], "");
    assert!(removed.status.success(), "{}", message(&removed));
    assert_eq!(rig.entries(), 0);
    assert!(!rig.records().contains(&rig.profile), "{}", rig.records());

    // A record whose profile is gone is reported by the status of another.
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    let other = rig.run(
        &[
            "init",
            "--profile",
            "other",
            "--instance",
            &server.uri(),
            "--method",
            "basic",
            "--username",
            "alice",
            "--secret-stdin",
            "--credential-store",
            "plaintext",
        ],
        "other-pw\n",
    );
    assert!(other.status.success(), "{}", message(&other));
    let mut config: toml::Table = rig.config().parse().unwrap();
    config["profiles"]
        .as_table_mut()
        .unwrap()
        .remove(&rig.profile);
    std::fs::write(rig.config_path(), toml::to_string(&config).unwrap()).unwrap();
    let status = rig.run(&["auth", "status", "--profile", "other", "-o", "json"], "");
    assert!(status.status.success(), "{}", message(&status));
    assert_eq!(
        json(&status)["orphanedRecords"],
        serde_json::json!([rig.profile])
    );
}

fn seed_browser(rig: &Rig, server: &wiremock::MockServer) {
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"browser\"\nusername = \"alice\"\ncredential_store = \"file\"\n\n[profiles.{p}.credential]\nkind = \"browser\"\ncookie = \"JSESSIONID=initial-session\"\nuser_token = \"synthetic-user-token\"\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
}

async fn rotating_server(delay_ms: u64, cookie_in: &str, calls: u64) -> wiremock::MockServer {
    use wiremock::matchers::{header, method, path};
    let server = user_server().await;
    server.reset().await;
    wiremock::Mock::given(method("GET"))
        .and(path("/api/now/table/incident"))
        .and(header("cookie", cookie_in))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .set_delay(std::time::Duration::from_millis(delay_ms))
                .insert_header("set-cookie", "JSESSIONID=rotated-session; Path=/; HttpOnly")
                .set_body_json(serde_json::json!({"result": []})),
        )
        .expect(calls)
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn a_dpapi_browser_profile_persists_a_rotated_cookie() {
    let rig = Rig::new();
    let server = rotating_server(0, "JSESSIONID=initial-session", 1).await;
    seed_browser(&rig, &server);
    let migrated = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrated.status.success(), "{}", message(&migrated));

    let first = rig.run(&["--profile", &rig.profile, "incidents", "list"], "");
    assert!(first.status.success(), "{}", message(&first));
    server.verify().await;

    // The next command sends the rotated cookie.
    server.reset().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/api/now/table/incident"))
        .and(wiremock::matchers::header(
            "cookie",
            "JSESSIONID=rotated-session",
        ))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"result": []})),
        )
        .expect(1)
        .mount(&server)
        .await;
    // A different limit keeps the first answer out of the response cache.
    let second = rig.run(
        &[
            "--profile",
            &rig.profile,
            "incidents",
            "list",
            "--limit",
            "2",
        ],
        "",
    );
    assert!(second.status.success(), "{}", message(&second));
    server.verify().await;
    assert!(!rig.config().contains("rotated-session"));
}

#[tokio::test]
async fn a_rotated_cookie_is_not_saved_over_a_sign_in_that_changed_meanwhile() {
    let rig = Rig::new();
    let server = rotating_server(1500, "JSESSIONID=initial-session", 1).await;
    seed_browser(&rig, &server);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );

    let list = rig.spawn(&["--profile", &rig.profile, "incidents", "list"], "", &[]);
    std::thread::sleep(std::time::Duration::from_millis(700));
    let logout = rig.run(&["auth", "logout", "--profile", &rig.profile], "");
    assert!(logout.status.success(), "{}", message(&logout));
    let list = list.wait();
    assert!(list.status.success(), "{}", message(&list));
    assert_eq!(
        rig.entries(),
        0,
        "the rotated cookie must not resurrect the entry"
    );
}

/// Runs the `auth login` command an advice message names, with `value` for
/// its placeholder and the secret on stdin.
fn run_advised_login(
    rig: &Rig,
    advice: &str,
    placeholder: &str,
    value: &str,
) -> std::process::Output {
    let command = advice
        .split('`')
        .find(|part| part.starts_with("servicenow ") && part.contains(" auth login"))
        .unwrap_or_else(|| panic!("no auth login command in: {advice}"));
    assert!(command.contains(placeholder), "{command}");
    let command = command.replace(placeholder, value);
    assert!(
        !command.contains('<'),
        "only the missing field may be left to fill in: {command}"
    );
    let mut args: Vec<&str> = command.split_whitespace().skip(1).collect();
    args.push("--secret-stdin");
    rig.run(&args, &format!("{SECRET}\n"))
}

#[tokio::test]
async fn migration_advice_for_a_missing_field_enrolls_the_profile_as_printed() {
    for (field, placeholder, value) in [("username", "<name>", "alice"), ("instance", "<url>", "")]
    {
        let rig = Rig::new();
        let server = user_server().await;
        rig.seed_legacy(&server, Some("file"), SECRET);
        let line = rig
            .config()
            .lines()
            .find(|line| line.starts_with(&format!("{field} =")))
            .unwrap()
            .to_owned();
        let edited = rig.config().replacen(&format!("{line}\n"), "", 1);
        std::fs::write(rig.config_path(), edited).unwrap();
        let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
        assert_eq!(output.status.code(), Some(2), "{}", message(&output));
        let value = if value.is_empty() {
            server.uri()
        } else {
            value.to_owned()
        };
        let login = run_advised_login(&rig, &message(&output), placeholder, &value);
        assert!(login.status.success(), "{field}: {}", message(&login));
        assert_eq!(rig.entries(), 1, "{field}: the advised login must enroll");
        expect_auth(&server, &basic_header("alice", SECRET), 1).await;
        let verify = rig.run(
            &["auth", "verify", "--profile", &rig.profile, "--online"],
            "",
        );
        assert!(verify.status.success(), "{field}: {}", message(&verify));
    }
}

#[tokio::test]
async fn running_the_migration_advice_keeps_a_read_only_profile_read_only() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let edited = rig
        .config()
        .replacen("username = \"alice\"\n", "read_only = true\n", 1);
    std::fs::write(rig.config_path(), edited).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert_eq!(output.status.code(), Some(2), "{}", message(&output));
    let login = run_advised_login(&rig, &message(&output), "<name>", "alice");
    assert!(login.status.success(), "{}", message(&login));
    assert!(
        rig.config().contains("read_only = true"),
        "{}",
        rig.config()
    );
}

#[tokio::test]
async fn a_new_profile_name_that_reads_as_an_option_is_refused() {
    let rig = Rig::new();
    let server = user_server().await;
    for command in [&["auth", "login"][..], &["init"][..]] {
        let mut args = vec!["--profile=-new"];
        args.extend_from_slice(command);
        let uri = server.uri();
        args.extend_from_slice(&[
            "--instance",
            &uri,
            "--method",
            "basic",
            "--username",
            "alice",
            "--secret-stdin",
            "--credential-store",
            "plaintext",
        ]);
        let output = rig.run(&args, &format!("{SECRET}\n"));
        assert_eq!(output.status.code(), Some(2), "{}", message(&output));
        assert!(
            message(&output).contains("cannot start with '-'"),
            "{}",
            message(&output)
        );
        assert!(
            !rig.config_path().exists() || !rig.config().contains("-new"),
            "nothing is saved"
        );
    }
    assert!(
        server.received_requests().await.unwrap().is_empty(),
        "the name is refused before any sign-in request"
    );
}

#[tokio::test]
async fn running_the_verify_advice_keeps_the_profile_store_and_name() {
    for (name, method) in [
        ("w", "auth_type = \"bearer\"\ntoken"),
        ("-w", "auth_type = \"bearer\"\ntoken"),
        (
            "w",
            "auth_type = \"basic\"\nusername = \"-alice\"\npassword",
        ),
    ] {
        let rig = Rig::new();
        let server = user_server().await;
        std::fs::create_dir_all(rig.config_dir()).unwrap();
        std::fs::write(
            rig.config_path(),
            format!(
                "[profiles.{name}]\n{method} = \"{SECRET}\"\nread_only = true\ncredential_store = \"plaintext\"\n"
            ),
        )
        .unwrap();
        let verify = rig.run(&["auth", "verify", &format!("--profile={name}")], "");
        assert_eq!(
            verify.status.code(),
            Some(2),
            "{name}: {}",
            message(&verify)
        );
        let login = run_advised_login(&rig, &message(&verify), "<url>", &server.uri());
        assert!(login.status.success(), "{name}: {}", message(&login));
        let config = rig.config();
        assert!(
            config.contains(&format!("[profiles.{name}]")),
            "{name}: {config}"
        );
        assert!(
            config.contains("credential_store = \"plaintext\""),
            "{name}: {config}"
        );
        assert!(config.contains("read_only = true"), "{name}: {config}");
    }
}

#[tokio::test]
async fn migration_advice_never_echoes_credentials_in_the_saved_instance() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let edited = rig
        .config()
        .replacen(&server.uri(), "https://u:urlpw@host.example.com", 1)
        .replacen("username = \"alice\"\n", "", 1);
    assert!(edited.contains("u:urlpw@"), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert_eq!(output.status.code(), Some(2), "{}", message(&output));
    let text = message(&output);
    assert!(!text.contains("urlpw"), "{text}");
    assert!(text.contains("--instance=<url>"), "{text}");
}

#[tokio::test]
async fn migration_of_a_profile_missing_a_binding_field_names_the_field() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let edited = rig.config().replacen("username = \"alice\"\n", "", 1);
    std::fs::write(rig.config_path(), edited).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    assert!(
        message(&output).contains("records no username"),
        "{}",
        message(&output)
    );
    assert_eq!(rig.entries(), 0);

    let rig = Rig::new();
    let server = token_server("unused", 0).await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    let edited = rig.config().replace("client_id = \"client-1\"\n", "");
    std::fs::write(rig.config_path(), edited).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    assert!(
        message(&output).contains("records no client_id"),
        "{}",
        message(&output)
    );
    assert_eq!(rig.entries(), 0);
}

#[tokio::test]
async fn a_legacy_password_wins_over_an_inline_credential_when_both_are_set() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), "inline-pw");
    let edited = rig.config().replacen(
        "username = \"alice\"\n",
        "username = \"alice\"\npassword = \"legacy-pw\"\n",
        1,
    );
    std::fs::write(rig.config_path(), edited).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(output.status.success(), "{}", message(&output));

    expect_auth(&server, &basic_header("alice", "legacy-pw"), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;
}

/// `Config::load` trims the profile's identity fields, so the migrated
/// record must hold them trimmed too, or every later command refuses it.
#[tokio::test]
async fn migrating_a_profile_with_a_padded_username_keeps_it_usable() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let padded = rig
        .config()
        .replacen("username = \"alice\"\n", "username = \" alice \"\n", 1);
    std::fs::write(rig.config_path(), padded).unwrap();
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    assert!(!rig.records().contains(" alice "), "{}", rig.records());

    for args in [
        vec!["auth", "status", "--offline", "--profile", &rig.profile],
        vec!["auth", "verify", "--profile", &rig.profile],
    ] {
        let output = rig.run(&args, "");
        assert!(output.status.success(), "{args:?}: {}", message(&output));
    }
    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;
}

/// The host check of a keyring, plaintext or legacy profile compares the
/// trimmed values `Config::load` uses, so a padded username in a
/// hand-edited config keeps working as before.
#[tokio::test]
async fn a_plaintext_profile_with_a_padded_username_still_signs_in() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(
        rig.init_basic(&server, "plaintext", SECRET)
            .status
            .success()
    );
    let edited = rig
        .config()
        .replacen("username = \"alice\"\n", "username = \" alice \"\n", 1);
    assert_ne!(edited, rig.config());
    std::fs::write(rig.config_path(), edited).unwrap();
    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;
}

/// Online `doctor` reports its checks, then fails with the credential's own
/// error, so its exit code and kind are those of any other command.
#[tokio::test]
async fn doctor_for_a_profile_without_a_credential_exits_with_the_input_code() {
    let rig = Rig::new();
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"https://example.com\"\nauth_type = \"basic\"\nusername = \"alice\"\ncredential_store = \"plaintext\"\n",
            p = rig.profile
        ),
    )
    .unwrap();
    let output = rig.run(&["doctor", "--profile", &rig.profile, "-o", "json"], "");
    assert_eq!(output.status.code(), Some(2), "{}", message(&output));
    assert_eq!(json(&output)["ok"], false, "{}", stdout(&output));
}

/// Answering "no" at the OAuth client-ID prompt saves a credential-free
/// draft, except over a profile that has a sign-in: the draft would only
/// lose it, so the profile is left as it was.
#[tokio::test]
async fn an_oauth_draft_over_a_signed_in_profile_keeps_the_sign_in() {
    for store in ["dpapi", "plaintext"] {
        let rig = Rig::new();
        let server = user_server().await;
        assert!(rig.init_basic(&server, store, SECRET).status.success());
        let config = rig.config();
        let records = rig.records_path().exists().then(|| rig.records());
        let entries = rig.entries();

        let output = rig.run_in_terminal(
            &[
                "auth",
                "login",
                &rig.profile,
                "--instance",
                &server.uri(),
                "--method",
                "oauth",
            ],
            "n\n",
        );
        let text = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            text.contains("keeps its current sign-in"),
            "{store}: {text}"
        );
        assert_eq!(rig.config(), config, "{store}");
        assert_eq!(
            rig.records_path().exists().then(|| rig.records()),
            records,
            "{store}"
        );
        assert_eq!(rig.entries(), entries, "{store}");

        expect_auth(&server, &basic_header("alice", SECRET), 1).await;
        let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
        assert!(status.status.success(), "{store}: {}", message(&status));
        server.verify().await;
    }
}

/// A pre-0.2 profile keeps its secret in a top-level `password` or `token`
/// field, which is a sign-in too: answering "no" at the client-ID prompt
/// must not save a draft over it.
#[tokio::test]
async fn an_oauth_draft_over_a_legacy_inline_secret_keeps_it() {
    for (auth_type, field) in [("basic", "password"), ("bearer", "token")] {
        let rig = Rig::new();
        let server = user_server().await;
        std::fs::create_dir_all(rig.config_dir()).unwrap();
        std::fs::write(
            rig.config_path(),
            format!(
                "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"{auth_type}\"\nusername = \"alice\"\n{field} = \"{SECRET}\"\n",
                p = rig.profile,
                uri = server.uri(),
            ),
        )
        .unwrap();
        let config = rig.config();

        let output = rig.run_in_terminal(
            &[
                "auth",
                "login",
                &rig.profile,
                "--instance",
                &server.uri(),
                "--method",
                "oauth",
            ],
            "n\n",
        );
        let text = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            text.contains("keeps its current sign-in"),
            "{field}: {text}"
        );
        assert_eq!(rig.config(), config, "{field}");
        assert_eq!(rig.entries(), 0, "{field}");
    }
}

/// `[default]` may hold a secret without an instance, which
/// `SERVICENOW_INSTANCE` or `--instance` then supplies. A declined OAuth setup
/// keeps it, and `auth logout` finds and removes it.
#[tokio::test]
async fn an_instance_less_default_section_with_a_secret_is_a_sign_in() {
    for (auth_type, field) in [("basic", "password"), ("bearer", "token")] {
        let rig = Rig::new();
        let server = user_server().await;
        std::fs::create_dir_all(rig.config_dir()).unwrap();
        std::fs::write(
            rig.config_path(),
            format!(
                "[default]\nauth_type = \"{auth_type}\"\nusername = \"alice\"\n{field} = \"{SECRET}\"\n"
            ),
        )
        .unwrap();
        let config = rig.config();

        let output = rig.run_in_terminal(
            &[
                "auth",
                "login",
                "--instance",
                &server.uri(),
                "--method",
                "oauth",
            ],
            "n\n",
        );
        let text = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            text.contains("keeps its current sign-in"),
            "{field}: {text}"
        );
        assert_eq!(rig.config(), config, "{field}");

        let logout = rig.run(
            &["auth", "logout", "--profile", "default", "-o", "json"],
            "",
        );
        assert!(logout.status.success(), "{field}: {}", message(&logout));
        assert!(!rig.config().contains(SECRET), "{field}: {}", rig.config());
    }
}

#[tokio::test]
async fn an_instance_less_default_section_is_listed_and_verify_names_the_fix() {
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "[default]\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n"
        ),
    )
    .unwrap();

    let list = rig.run(&["profile", "list", "-o", "json"], "");
    assert!(list.status.success(), "{}", message(&list));
    let rows = json(&list)["result"].as_array().cloned().unwrap();
    let names: Vec<&str> = rows
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["default"], "{}", stdout(&list));

    let unknown = rig.run(&["--profile", "nope", "auth", "status"], "");
    assert!(
        message(&unknown).contains("Available: default"),
        "the available profiles must name default: {}",
        message(&unknown)
    );

    let verify = rig.run(&["auth", "verify", "--profile", "default"], "");
    assert_eq!(verify.status.code(), Some(2), "{}", message(&verify));
    let login = run_advised_login(&rig, &message(&verify), "<url>", &server.uri());
    assert!(login.status.success(), "{}", message(&login));
    expect_auth(&server, &basic_header("alice", SECRET), 1).await;
    let verify = rig.run(&["auth", "verify", "--profile", "default", "--online"], "");
    assert!(verify.status.success(), "{}", message(&verify));
}

#[tokio::test]
async fn an_oauth_draft_for_a_profile_without_a_sign_in_is_saved() {
    let rig = Rig::new();
    let server = user_server().await;
    let output = rig.run_in_terminal(
        &[
            "auth",
            "login",
            &rig.profile,
            "--instance",
            &server.uri(),
            "--method",
            "oauth",
        ],
        "n\n",
    );
    let text = format!("{}{}", stdout(&output), stderr(&output));
    assert!(text.contains("no credential was stored"), "{text}");
    assert!(
        rig.config().contains("auth_type = \"oauth\""),
        "{}",
        rig.config()
    );
    assert_eq!(rig.entries(), 0);
}

#[tokio::test]
async fn a_switch_from_a_migrated_dpapi_profile_to_keyring_with_a_failing_record_removal_leaves_no_plaintext()
 {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    assert!(
        rig.config().contains(SECRET),
        "the legacy copy remains after migration"
    );

    let out = rig.run_with(
        &login_args(&rig, &server.uri(), "keyring"),
        "keyring-pw\n",
        &[("SERVICENOW_TEST_WRITE_FAULT", RECORD_WRITE_FAILS)],
    );
    assert!(!out.status.success(), "{}", message(&out));
    assert!(
        message(&out).contains("record could not be removed"),
        "{}",
        message(&out)
    );
    assert!(!rig.config().contains(SECRET), "{}", rig.config());

    // The encrypted entry and its record stay, and they are what the next
    // command authenticates with.
    assert_eq!(rig.entries(), 1);
    let next = rig.run(
        &["auth", "status", "--profile", &rig.profile, "-o", "json"],
        "",
    );
    assert!(next.status.success(), "{}", message(&next));
    assert_eq!(json(&next)["credentialStore"], "wsl-dpapi");
}

async fn mount_incidents(server: &wiremock::MockServer) {
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/api/now/table/incident"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"result": []})),
        )
        .mount(server)
        .await;
}

fn check<'a>(report: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|check| check["name"] == name)
        .unwrap_or_else(|| panic!("no {name} check in {report}"))
}

#[tokio::test]
async fn doctor_checks_the_store_of_an_enrolled_profile_and_reports_a_broken_bridge() {
    let rig = Rig::new();
    let server = user_server().await;
    assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
    mount_incidents(&server).await;
    let args = ["doctor", "--profile", rig.profile.as_str(), "-o", "json"];

    let healthy = rig.run(&args, "");
    assert!(healthy.status.success(), "{}", message(&healthy));
    assert_eq!(check(&json(&healthy), "dpapi_store")["ok"], true);

    let broken = rig.run_with(&args, "", &[("DPAPI_FAKE_FAULT", "exit-before-handshake")]);
    assert!(!broken.status.success(), "{}", message(&broken));
    assert_eq!(check(&json(&broken), "dpapi_store")["ok"], false);

    // A failing store probe alone, with the credential still readable, fails
    // the report and the exit code.
    let probe = rig.run_with(&args, "", &[("DPAPI_FAKE_FAULT", "probe=error:io")]);
    let report = json(&probe);
    assert_eq!(check(&report, "credentials")["ok"], true, "{report}");
    assert_eq!(check(&report, "dpapi_store")["ok"], false, "{report}");
    assert_eq!(report["ok"], false, "{report}");
    assert!(!probe.status.success(), "{}", message(&probe));

    // A profile outside the store has no such check.
    let other = Rig::new();
    let plain = user_server().await;
    assert!(
        other
            .init_basic(&plain, "plaintext", SECRET)
            .status
            .success()
    );
    mount_incidents(&plain).await;
    let report = json(&other.run(&["doctor", "--profile", &other.profile, "-o", "json"], ""));
    assert!(
        report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["name"] != "dpapi_store")
    );
}

#[tokio::test]
async fn a_config_lock_timeout_is_retryable_and_changes_nothing() {
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    let holder = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(rig.config_dir().join("config.lock"))
        .unwrap();
    holder.lock().unwrap();

    let started = std::time::Instant::now();
    let output = rig.run(&login_args(&rig, &server.uri(), "plaintext"), "pw\n");
    assert!(started.elapsed() >= std::time::Duration::from_secs(9));
    assert!(!output.status.success());
    let text = message(&output);
    assert!(
        text.contains("another servicenow process is changing the configuration"),
        "{text}"
    );
    assert!(text.contains("retry"), "{text}");
    assert!(!rig.config_path().exists());
}

#[tokio::test]
async fn a_bearer_sign_in_is_stored_at_its_limit_and_refused_above_it() {
    let rig = Rig::new();
    let server = user_server().await;
    let bearer = |rig: &Rig, token: String| {
        let uri = server.uri();
        rig.run(
            &[
                "auth",
                "login",
                &rig.profile,
                "--instance",
                &uri,
                "--method",
                "bearer",
                "--secret-stdin",
                "--credential-store",
                "dpapi",
            ],
            &format!("{token}\n"),
        )
    };
    let refused = bearer(&rig, "t".repeat(16 * 1024));
    assert!(!refused.status.success());
    assert!(
        message(&refused).contains("16 KiB"),
        "{}",
        message(&refused)
    );
    assert_eq!(rig.entries(), 0);

    let stored = bearer(&rig, "t".repeat(16 * 1024 - 64));
    assert!(stored.status.success(), "{}", message(&stored));
    assert_eq!(rig.entries(), 1);
}

#[tokio::test]
async fn a_legacy_secret_over_the_limit_is_not_migrated() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), &"p".repeat(5000));
    let before = std::fs::read(rig.config_path()).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    assert!(message(&output).contains("4 KiB"), "{}", message(&output));
    assert_eq!(rig.entries(), 0);
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
}

#[tokio::test]
async fn a_refreshed_oauth_bundle_over_the_limit_is_refused_and_the_entry_kept() {
    use wiremock::matchers::{method, path};
    let rig = Rig::new();
    let server = user_server().await;
    wiremock::Mock::given(method("POST"))
        .and(path("/oauth_token.do"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "a".repeat(33 * 1024),
                "refresh_token": "new-refresh",
                "token_type": "Bearer",
                "expires_in": 3600
            })),
        )
        .mount(&server)
        .await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    migrate_oauth(&rig);
    let before = rig.entry_bytes();

    let output = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(!output.status.success());
    assert!(message(&output).contains("32 KiB"), "{}", message(&output));
    assert_eq!(rig.entry_bytes(), before);
}

/// On WSL the first credential load of a legacy `file` profile migrates it.
/// `WSL_INTEROP` makes the CLI treat the Linux host as WSL.
#[cfg(target_os = "linux")]
mod on_wsl {
    use super::*;

    fn wsl_env(rig: &Rig) -> [(&'static str, String); 1] {
        let marker = rig.config_dir().parent().unwrap().join("wsl-interop");
        std::fs::write(&marker, b"").unwrap();
        [("WSL_INTEROP", marker.to_string_lossy().into_owned())]
    }

    fn with<'a>(env: &'a [(&'static str, String)]) -> Vec<(&'a str, &'a str)> {
        env.iter()
            .map(|(key, value)| (*key, value.as_str()))
            .collect()
    }

    #[tokio::test]
    async fn the_first_load_of_a_legacy_file_profile_migrates_it_automatically() {
        let rig = Rig::new();
        let server = user_server().await;
        rig.seed_legacy(&server, Some("file"), SECRET);
        let env = wsl_env(&rig);
        expect_auth(&server, &basic_header("alice", SECRET), 1).await;
        let output = rig.run_with(
            &["auth", "status", "--profile", &rig.profile],
            "",
            &with(&env),
        );
        assert!(output.status.success(), "{}", message(&output));
        assert_eq!(rig.entries(), 1);
        assert!(rig.records().contains("wsl-dpapi"), "{}", rig.records());
        server.verify().await;
    }

    #[tokio::test]
    async fn a_retryable_error_during_the_automatic_migration_sends_no_request() {
        let rig = Rig::new();
        let server = user_server().await;
        rig.seed_legacy(&server, Some("file"), SECRET);
        let mut env = with(&[]).to_vec();
        let owned = wsl_env(&rig);
        env.extend(with(&owned));
        env.push((
            "DPAPI_FAKE_FAULT",
            "get=error:busy,get_locked=error:busy,set=error:busy",
        ));
        let output = rig.run_with(&["auth", "status", "--profile", &rig.profile], "", &env);
        assert!(!output.status.success());
        assert!(message(&output).contains("retry"), "{}", message(&output));
        assert!(server.received_requests().await.unwrap().is_empty());
        assert!(!rig.records_path().exists());
    }

    #[tokio::test]
    async fn auto_selects_the_dpapi_store() {
        let rig = Rig::new();
        let server = user_server().await;
        let env = wsl_env(&rig);
        let output = rig.run_with(
            &[
                "init",
                "--profile",
                &rig.profile,
                "--instance",
                &server.uri(),
                "--method",
                "basic",
                "--username",
                "alice",
                "--secret-stdin",
            ],
            &format!("{SECRET}\n"),
            &with(&env),
        );
        assert!(output.status.success(), "{}", message(&output));
        assert!(rig.records().contains("wsl-dpapi"), "{}", rig.records());
        assert!(!rig.config().contains(SECRET));
    }

    /// A WSL kernel without `WSL_DISTRO_NAME` (cron, `sudo`, a container)
    /// cannot bind the DPAPI store, so the CLI treats it as plain Linux: a
    /// legacy profile keeps working as before, without migrating or
    /// launching the bridge.
    #[tokio::test]
    async fn without_a_distro_name_a_legacy_profile_works_without_migration() {
        let rig = Rig::new();
        let server = user_server().await;
        rig.seed_legacy(&server, Some("file"), SECRET);
        let env = wsl_env(&rig);
        expect_auth(&server, &basic_header("alice", SECRET), 1).await;
        let output = rig
            .command()
            .args(["auth", "status", "--profile", &rig.profile])
            .envs(with(&env))
            .env("DPAPI_FAKE_FAULT", "exit-before-handshake")
            .env_remove("WSL_DISTRO_NAME")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", message(&output));
        assert_eq!(rig.entries(), 0);
        assert!(!rig.records_path().exists());
        assert!(rig.config().contains(SECRET), "{}", rig.config());
        server.verify().await;
    }
}

/// Every canary found anywhere under the rig's tree except the fake store,
/// whose mask is not encryption. The entry lock files live under the passwd
/// home, outside this tree, and hold no data.
fn canaries_found(rig: &Rig, canaries: &[&str]) -> Vec<(String, std::path::PathBuf)> {
    let root = rig.config_dir().parent().unwrap().to_path_buf();
    let store = rig.store_dir();
    let mut found = Vec::new();
    for file in dpapi_store::test_support::files_under(&root).unwrap() {
        if file.starts_with(&store) {
            continue;
        }
        let bytes = std::fs::read(&file).unwrap();
        for canary in canaries {
            if !dpapi_store::test_support::canary_encodings(&bytes, canary.as_bytes()).is_empty() {
                found.push(((*canary).to_string(), file.clone()));
            }
        }
    }
    found
}

#[tokio::test]
async fn no_canary_secret_reaches_disk_outside_the_store_after_dpapi_sign_ins_and_refreshes() {
    const BASIC: &str = "canary-basic-4f9a1c";
    const BEARER: &str = "canary-bearer-7b2e55";
    const OLD_REFRESH: &str = "canary-old-refresh-91d3e0";
    const NEW_ACCESS: &str = "canary-new-access-0c6a47";
    const NEW_REFRESH: &str = "canary-new-refresh-e83b12";
    const COOKIE: &str = "canary-cookie-5d0f9a";
    const ROTATED: &str = "canary-rotated-a17c68";
    const PLAIN: &str = "canary-plaintext-3e8b70";
    let all = [
        BASIC,
        BEARER,
        OLD_REFRESH,
        NEW_ACCESS,
        NEW_REFRESH,
        COOKIE,
        ROTATED,
    ];

    let rig = Rig::new();
    let root = rig.config_dir().parent().unwrap().to_path_buf();
    std::fs::create_dir_all(root.join("home")).unwrap();
    std::fs::create_dir_all(root.join("tmp")).unwrap();
    let home = root.join("home").to_string_lossy().into_owned();
    let tmp = root.join("tmp").to_string_lossy().into_owned();
    let env = [("HOME", home.as_str()), ("TMPDIR", tmp.as_str())];
    let server = user_server().await;
    mount_incidents(&server).await;

    // Basic and bearer sign-ins.
    let basic = rig.run_with(
        &login_args(&rig, &server.uri(), "dpapi"),
        &format!("{BASIC}\n"),
        &env,
    );
    assert!(basic.status.success(), "{}", message(&basic));
    let bearer = rig.run_with(
        &[
            "auth",
            "login",
            "bearerprofile",
            "--instance",
            &server.uri(),
            "--method",
            "bearer",
            "--secret-stdin",
            "--credential-store",
            "dpapi",
        ],
        &format!("{BEARER}\n"),
        &env,
    );
    assert!(bearer.status.success(), "{}", message(&bearer));
    assert_eq!(canaries_found(&rig, &all), vec![], "after sign-in");

    // A legacy OAuth profile: the source's canary is found until it is
    // forgotten (positive control), and the refreshed bundle never lands.
    let oauth_rig = &rig;
    let mut config: toml::Table = oauth_rig.config().parse().unwrap();
    let legacy = format!(
        "[profiles.oauthprofile]\ninstance = \"{uri}\"\nauth_type = \"oauth\"\nclient_id = \"client-1\"\ncredential_store = \"file\"\n\n[profiles.oauthprofile.credential]\nkind = \"oauth\"\naccess_token = \"old-access\"\nexpires_at = 1\nrefresh_token = \"{OLD_REFRESH}\"\n\n[profiles.browserprofile]\ninstance = \"{uri}\"\nauth_type = \"browser\"\nusername = \"alice\"\ncredential_store = \"file\"\n\n[profiles.browserprofile.credential]\nkind = \"browser\"\ncookie = \"JSESSIONID={COOKIE}\"\nuser_token = \"synthetic-user-token\"\n",
        uri = server.uri()
    );
    let legacy: toml::Table = legacy.parse().unwrap();
    for (name, value) in legacy["profiles"].as_table().unwrap() {
        config["profiles"]
            .as_table_mut()
            .unwrap()
            .insert(name.clone(), value.clone());
    }
    std::fs::write(rig.config_path(), toml::to_string(&config).unwrap()).unwrap();
    let positive: Vec<String> = canaries_found(&rig, &[OLD_REFRESH, COOKIE])
        .into_iter()
        .map(|(canary, _)| canary)
        .collect();
    assert_eq!(
        positive,
        vec![OLD_REFRESH.to_string(), COOKIE.to_string()],
        "the legacy source is scanned"
    );

    // An interrupted write leaves a staged copy of the config that still
    // holds the legacy secret; forgetting the plaintext must remove it too.
    let staged = rig.run_with(
        &["profile", "use", &rig.profile],
        "",
        &[
            env[0],
            env[1],
            ("SERVICENOW_TEST_WRITE_FAULT", "config.toml:leave-staged"),
        ],
    );
    assert_eq!(
        staged.status.code(),
        Some(86),
        "the write stops after staging"
    );
    let staged_copies: Vec<_> = canaries_found(&rig, &[OLD_REFRESH])
        .into_iter()
        .filter(|(_, path)| path.extension().is_some_and(|ext| ext == "tmp"))
        .collect();
    assert_eq!(staged_copies.len(), 1, "the staged copy holds the secret");

    for name in ["oauthprofile", "browserprofile"] {
        let migrated = rig.run_with(&["auth", "migrate", "--profile", name], "", &env);
        assert!(migrated.status.success(), "{name}: {}", message(&migrated));
        let forgotten = rig.run_with(&["auth", "forget-plaintext", "--profile", name], "", &env);
        assert!(
            forgotten.status.success(),
            "{name}: {}",
            message(&forgotten)
        );
    }
    assert_eq!(canaries_found(&rig, &all), vec![], "after forget-plaintext");

    // The OAuth refresh and the cookie rotation write only into the store.
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/oauth_token.do"))
        .respond_with(
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": NEW_ACCESS,
                "refresh_token": NEW_REFRESH,
                "token_type": "Bearer",
                "expires_in": 3600
            })),
        )
        .mount(&server)
        .await;
    let refreshed = rig.run_with(&["auth", "status", "--profile", "oauthprofile"], "", &env);
    assert!(refreshed.status.success(), "{}", message(&refreshed));
    server.reset().await;
    wiremock::Mock::given(wiremock::matchers::method("GET"))
        .and(wiremock::matchers::path("/api/now/table/incident"))
        .respond_with(
            wiremock::ResponseTemplate::new(200)
                .insert_header(
                    "set-cookie",
                    format!("JSESSIONID={ROTATED}; Path=/; HttpOnly"),
                )
                .set_body_json(serde_json::json!({"result": []})),
        )
        .mount(&server)
        .await;
    let rotated = rig.run_with(
        &["--profile", "browserprofile", "incidents", "list"],
        "",
        &env,
    );
    assert!(rotated.status.success(), "{}", message(&rotated));
    assert_eq!(
        canaries_found(&rig, &all),
        vec![],
        "after refresh and rotation"
    );

    // A write killed after staging leaves a staged copy of the config.
    let killed = rig.run_with(
        &["profile", "use", &rig.profile],
        "",
        &[
            ("HOME", home.as_str()),
            ("TMPDIR", tmp.as_str()),
            ("SERVICENOW_TEST_WRITE_FAULT", "config.toml:leave-staged"),
        ],
    );
    assert!(!killed.status.success());
    let staged = dpapi_store::test_support::files_under(&rig.config_dir())
        .unwrap()
        .into_iter()
        .any(|file| file.extension().is_some_and(|ext| ext == "tmp"));
    assert!(staged, "a staged copy was left behind");
    assert_eq!(canaries_found(&rig, &all), vec![], "with a staged copy");

    // Logout leaves nothing either.
    for name in [
        rig.profile.as_str(),
        "bearerprofile",
        "oauthprofile",
        "browserprofile",
    ] {
        let out = rig.run_with(&["auth", "logout", "--profile", name], "", &env);
        assert!(out.status.success(), "{name}: {}", message(&out));
    }
    assert_eq!(canaries_found(&rig, &all), vec![], "after logout");

    // Positive control: a plaintext profile's canary is found.
    let fresh = user_server().await;
    let plain = rig.run_with(
        &[
            "auth",
            "login",
            "plainprofile",
            "--instance",
            &fresh.uri(),
            "--method",
            "basic",
            "--username",
            "alice",
            "--secret-stdin",
            "--credential-store",
            "plaintext",
        ],
        &format!("{PLAIN}\n"),
        &env,
    );
    assert!(plain.status.success(), "{}", message(&plain));
    assert_eq!(canaries_found(&rig, &[PLAIN]).len(), 1);
}

#[tokio::test]
async fn an_enrollment_record_outranks_a_legacy_top_level_password() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), "inline-pw");
    let edited = rig.config().replacen(
        "username = \"alice\"\n",
        "username = \"alice\"\npassword = \"legacy-pw\"\n",
        1,
    );
    std::fs::write(rig.config_path(), edited).unwrap();
    let output = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(output.status.success(), "{}", message(&output));

    let edited = rig.config().replace("legacy-pw", "edited-pw");
    std::fs::write(rig.config_path(), edited).unwrap();
    expect_auth(&server, &basic_header("alice", "legacy-pw"), 1).await;
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;
}

#[tokio::test]
async fn migrate_and_forget_plaintext_refuse_an_unknown_profile_as_not_found() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    for command in ["migrate", "forget-plaintext"] {
        let out = rig.run(&["auth", command, "--profile", "nosuch"], "");
        assert_eq!(out.status.code(), Some(4), "{command}: {}", message(&out));
        assert!(message(&out).contains("nosuch"), "{}", message(&out));
    }
    assert_eq!(rig.entries(), 0);
    assert!(rig.config().contains(SECRET));
}

#[tokio::test]
async fn forget_plaintext_reports_removal_only_when_a_copy_was_removed() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let first = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(first.status.success(), "{}", message(&first));
    assert_eq!(json(&first)["plaintextRemoved"], true);

    let again = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(again.status.success(), "{}", message(&again));
    assert_eq!(json(&again)["plaintextRemoved"], false);
    let text = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "--output",
            "text",
        ],
        "",
    );
    assert!(
        stdout(&text).contains("had no plaintext credential to remove"),
        "{}",
        stdout(&text)
    );
}

/// A migration whose record write is not confirmed on disk leaves a record a
/// second `auth migrate` finds, so that run changes nothing: the advice must
/// lead to `auth verify` and `auth forget-plaintext`, and every run must
/// report the plaintext copy that remains.
#[tokio::test]
async fn an_unconfirmed_migration_reports_the_remaining_copy_and_leads_to_forget_plaintext() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = ["auth", "migrate", "--profile", &rig.profile, "-o", "json"];
    let out = rig.run_with(
        &migrate,
        "",
        &[(
            "SERVICENOW_TEST_WRITE_FAULT",
            "enrollment.toml:not-confirmed",
        )],
    );
    assert!(out.status.success(), "{}", message(&out));
    let report = json(&out);
    assert_eq!(report["migrated"], true, "{report}");
    assert_eq!(report["confirmed"], false, "{report}");
    assert!(
        report["plaintextLocations"]
            .to_string()
            .contains("config.toml"),
        "{report}"
    );
    let advice = stderr(&out);
    assert!(advice.contains("not confirmed on disk"), "{advice}");
    // The config file holds the credential for certain: it is listed only
    // when its section does.
    assert!(
        advice.contains(&format!(
            "A plaintext copy remains in {};",
            rig.config_dir().join("config.toml").display()
        )),
        "{advice}"
    );
    assert!(
        advice.contains(&format!("auth forget-plaintext --profile {}", rig.profile)),
        "{advice}"
    );
    assert!(!advice.contains("auth migrate"), "{advice}");

    let again = rig.run(&migrate, "");
    assert!(again.status.success(), "{}", message(&again));
    let report = json(&again);
    assert_eq!(report["migrated"], false, "{report}");
    assert!(
        report["confirmed"].is_null(),
        "nothing was written: {report}"
    );
    assert!(
        report["plaintextLocations"]
            .to_string()
            .contains("config.toml"),
        "a run that moves nothing still reports the copy: {report}"
    );
    let text = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(text.status.success(), "{}", message(&text));
    assert!(
        stdout(&text).contains(&format!(
            "run `servicenow auth verify --profile {p}`, then run `servicenow auth forget-plaintext --profile {p}`",
            p = rig.profile
        )),
        "{}",
        stdout(&text)
    );
    assert!(!stdout(&text).contains("not enrolled"), "{}", stdout(&text));

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let forget = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(forget.status.success(), "{}", message(&forget));
    assert_eq!(json(&forget)["plaintextRemoved"], true);
    assert!(!rig.config().contains(SECRET));

    let after = rig.run(&migrate, "");
    assert!(after.status.success(), "{}", message(&after));
    let report = json(&after);
    assert!(report["confirmed"].is_null(), "{report}");
    assert_eq!(
        report["plaintextLocations"],
        serde_json::json!([]),
        "{report}"
    );
}

/// `auth forget-plaintext` reports whether its rewritten config is confirmed
/// on disk.
#[tokio::test]
async fn forget_plaintext_reports_an_unconfirmed_config_write() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    let forget = [
        "auth",
        "forget-plaintext",
        "--profile",
        &rig.profile,
        "-o",
        "json",
    ];
    let out = rig.run_with(
        &forget,
        "",
        &[("SERVICENOW_TEST_WRITE_FAULT", "config.toml:not-confirmed")],
    );
    assert!(out.status.success(), "{}", message(&out));
    let report = json(&out);
    assert_eq!(report["confirmed"], false, "{report}");
    assert_eq!(report["plaintextRemoved"], true, "{report}");
    assert!(
        stderr(&out).contains("not confirmed on disk"),
        "{}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains(&format!(
            "run `servicenow auth forget-plaintext --profile {}` again to confirm",
            rig.profile
        )),
        "{}",
        stderr(&out)
    );
    let again = rig.run(&forget, "");
    assert!(again.status.success(), "{}", message(&again));
    assert_eq!(json(&again)["confirmed"], true);
}

/// A profile kept in plaintext by choice is moved by signing in again, so
/// `forget-plaintext` must not send it to `auth migrate`, which leaves it
/// alone.
#[tokio::test]
async fn forget_plaintext_on_a_plaintext_by_choice_profile_advises_signing_in() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("plaintext"), SECRET);
    let before = std::fs::read(rig.config_path()).unwrap();
    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert_eq!(out.status.code(), Some(2), "{}", message(&out));
    let text = message(&out);
    assert!(text.contains("plaintext by choice"), "{text}");
    assert!(!text.contains("auth migrate"), "{text}");
    assert_not_enrolled_next_step(&rig, &text, true);
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);

    let migrate = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(migrate.status.success(), "{}", message(&migrate));
    assert!(
        stdout(&migrate).contains("--secret-stdin"),
        "{}",
        stdout(&migrate)
    );
}

/// A legacy inline password is not a stored sign-in, so `auth verify` names
/// the legacy source instead of saying the profile is not signed in.
#[tokio::test]
async fn verify_names_a_legacy_inline_password() {
    let rig = Rig::new();
    let server = user_server().await;
    std::fs::create_dir_all(rig.config_dir()).unwrap();
    std::fs::write(
        rig.config_path(),
        format!(
            "active_profile = \"{p}\"\n\n[profiles.{p}]\ninstance = \"{uri}\"\nauth_type = \"basic\"\nusername = \"alice\"\npassword = \"{SECRET}\"\n",
            p = rig.profile,
            uri = server.uri(),
        ),
    )
    .unwrap();
    let out = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert_eq!(out.status.code(), Some(2), "{}", message(&out));
    let text = message(&out);
    assert!(text.contains("legacy plaintext credential"), "{text}");
    assert!(!text.contains("Not signed in"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
}

/// A secret the user changed in the config after migrating is newer than the
/// store's copy, so forgetting the plaintext must keep it.
#[tokio::test]
async fn forget_plaintext_keeps_a_secret_rotated_in_the_config_after_migration() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    assert!(
        rig.run(&["auth", "migrate", "--profile", &rig.profile], "")
            .status
            .success()
    );
    std::fs::write(
        rig.config_path(),
        rig.config().replace(SECRET, "rotated-pw-2"),
    )
    .unwrap();
    let before = std::fs::read(rig.config_path()).unwrap();

    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert_eq!(out.status.code(), Some(2), "{}", message(&out));
    assert!(
        message(&out).contains("--credential-store dpapi"),
        "{}",
        message(&out)
    );
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
}

/// The tool rotates OAuth tokens into the store, so a refreshed sign-in's
/// older plaintext tokens are still forgotten.
#[tokio::test]
async fn forget_plaintext_removes_oauth_tokens_older_than_the_refreshed_store_copy() {
    let rig = Rig::new();
    let server = token_server("fresh-access", 1).await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    migrate_oauth(&rig);
    let status = rig.run(&["auth", "status", "--profile", &rig.profile], "");
    assert!(status.status.success(), "{}", message(&status));
    server.verify().await;

    let out = rig.run(
        &[
            "auth",
            "forget-plaintext",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(json(&out)["plaintextRemoved"], true);
    assert!(!rig.config().contains("old-refresh"), "{}", rig.config());
}

/// An expired access token is refreshed before the online probe, so a
/// working refresh token never reads as a failed sign-in.
#[tokio::test]
async fn verify_online_refreshes_an_expired_oauth_access_token_before_probing() {
    let rig = Rig::new();
    let server = token_server("fresh-access", 1).await;
    rig.seed_legacy_oauth(&server, Some("old-refresh"), "client-1");
    migrate_oauth(&rig);

    let out = rig.run(
        &[
            "auth",
            "verify",
            "--online",
            "--profile",
            &rig.profile,
            "-o",
            "json",
        ],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    assert_eq!(json(&out)["identity"], "alice");
    server.verify().await;
    let probes: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == "/api/now/table/sys_user")
        .map(|request| {
            request
                .headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_string())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(probes, vec!["Bearer fresh-access".to_string()]);
}

/// `auth verify --online` claims the instance returned the identity, so a
/// response without the current user fails like `auth status`, and a user
/// without a name is reported as null.
#[tokio::test]
async fn verify_online_never_reports_a_made_up_identity() {
    for (rows, identity) in [
        (serde_json::json!([]), None),
        (
            serde_json::json!([{"sys_id": "0123456789abcdef0123456789abcdef"}]),
            Some(serde_json::Value::Null),
        ),
    ] {
        let rig = Rig::new();
        let server = user_server().await;
        assert!(rig.init_basic(&server, "dpapi", SECRET).status.success());
        server.reset().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/now/table/sys_user"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "result": rows })),
            )
            .mount(&server)
            .await;
        let out = rig.run(
            &[
                "auth",
                "verify",
                "--online",
                "--profile",
                &rig.profile,
                "-o",
                "json",
            ],
            "",
        );
        match identity {
            None => {
                assert_eq!(out.status.code(), Some(1), "{}", message(&out));
                assert!(
                    message(&out).contains("the current user was not returned"),
                    "{}",
                    message(&out)
                );
            }
            Some(expected) => {
                assert!(out.status.success(), "{}", message(&out));
                assert_eq!(json(&out)["identity"], expected);
            }
        }
    }
}

/// The next step `forget-plaintext` gives a profile without a DPAPI record:
/// on a host with the DPAPI store, enrolling it (by signing in again when the
/// plaintext is kept by choice, which migration leaves alone); elsewhere,
/// signing in to the OS keychain, since the DPAPI store is not there.
fn assert_not_enrolled_next_step(rig: &Rig, text: &str, by_choice: bool) {
    let p = &rig.profile;
    if !dpapi_platform() {
        assert!(text.contains("only on Windows and WSL"), "{text}");
        assert!(
            text.contains(&format!(
                "`servicenow auth login --profile {p}` to store the credential in the OS keychain"
            )),
            "{text}"
        );
        assert!(!text.contains("auth migrate"), "{text}");
        assert!(!text.contains("--credential-store dpapi"), "{text}");
    } else if by_choice {
        assert!(
            text.contains(&format!(
                "auth login --profile {p} --credential-store dpapi"
            )),
            "{text}"
        );
        assert!(text.contains("--secret-stdin"), "{text}");
    } else {
        assert!(
            text.contains(&format!("auth migrate --profile {p}")),
            "{text}"
        );
    }
}

/// A legacy profile that was never migrated has no DPAPI record, so
/// `forget-plaintext` refuses and names the next step this host supports.
#[tokio::test]
async fn forget_plaintext_on_an_unmigrated_profile_names_a_step_this_host_supports() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let before = std::fs::read(rig.config_path()).unwrap();
    let out = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert_eq!(out.status.code(), Some(2), "{}", message(&out));
    let text = message(&out);
    assert!(
        text.contains("is not enrolled in the DPAPI store"),
        "{text}"
    );
    assert!(!text.contains("plaintext by choice"), "{text}");
    assert_not_enrolled_next_step(&rig, &text, false);
    assert_eq!(std::fs::read(rig.config_path()).unwrap(), before);
}

/// A plaintext copy left behind by an earlier writer does not make a profile
/// enrolled, and `forget-plaintext` refuses one that is not, so `auth
/// migrate` sends the user to enroll before `forget-plaintext`.
#[tokio::test]
async fn migrate_with_only_leftover_copies_of_an_unenrolled_profile_leads_to_enrolling_first() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let (holding, _) = seed_leftovers(&rig);
    assert!(rig.init_basic(&server, "keyring", SECRET).status.success());
    assert!(holding.exists());
    let out = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(out.status.success(), "{}", message(&out));
    let text = stdout(&out);
    assert!(
        text.contains(&format!(
            "a plaintext copy remains in {}, and the profile is not enrolled in the DPAPI \
             store; run `servicenow auth login --profile {p} --credential-store dpapi`",
            holding.display(),
            p = rig.profile
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "then run `servicenow auth forget-plaintext --profile {}`, which keeps and names",
            rig.profile
        )),
        "{text}"
    );
    assert!(!text.contains("by hand"), "{text}");
    let forget = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert_eq!(forget.status.code(), Some(2), "{}", message(&forget));
}

/// `auth status` names a record whose profile is gone, and the command it
/// gives removes the record when run as printed, without a terminal.
#[tokio::test]
async fn the_orphaned_record_advice_removes_the_record_as_printed() {
    let rig = Rig::new();
    let server = user_server().await;
    let other = format!("{}x", rig.profile);
    for name in [rig.profile.as_str(), other.as_str()] {
        let out = rig.run(
            &[
                "init",
                "--profile",
                name,
                "--instance",
                &server.uri(),
                "--method",
                "basic",
                "--username",
                "alice",
                "--secret-stdin",
                "--credential-store",
                "dpapi",
            ],
            &format!("{SECRET}\n"),
        );
        assert!(out.status.success(), "{}", message(&out));
    }
    let config = rig.config();
    let start = config.find(&format!("[profiles.{other}]")).unwrap();
    let end = config[start + 1..]
        .find("\n[profiles.")
        .map_or(config.len(), |at| start + 2 + at);
    std::fs::write(
        rig.config_path(),
        format!("{}{}", &config[..start], &config[end..]),
    )
    .unwrap();
    assert!(rig.records().contains(&other), "{}", rig.records());

    let status = rig.run(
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
    );
    let text = stdout(&status);
    let advice = text
        .lines()
        .find(|line| line.contains(&format!("removed profile {other};")))
        .unwrap_or_else(|| panic!("{text}{}", stderr(&status)));
    let prefix = "run `";
    let command = &advice[advice.find(prefix).unwrap() + prefix.len()..];
    let command = &command[..command.find('`').unwrap()];
    let args: Vec<&str> = command.split(' ').skip(1).collect();
    let removed = rig.run(&args, "");
    assert!(removed.status.success(), "{command}: {}", message(&removed));
    assert!(!rig.records().contains(&other), "{}", rig.records());
}

/// Asserts that `text`, a command's stderr, holds the notice for a profile
/// whose saved settings the stored sign-in was not made for, which leads to
/// `auth verify` and names no sign-in or cleanup of its own.
fn assert_leads_to_verify(rig: &Rig, text: &str) {
    assert!(
        text.contains(&format!(
            "profile {p} is in the DPAPI store and plaintext remains for it, but its saved settings differ from the ones its stored sign-in was made for; run `servicenow auth verify --profile {p}` for the details",
            p = rig.profile
        )),
        "{text}"
    );
    assert!(!text.contains("auth login"), "{text}");
    assert!(!text.contains("forget-plaintext"), "{text}");
    assert!(!text.contains("by hand"), "{text}");
}

/// A config edited to save another method than the stored sign-in, read
/// with `SERVICENOW_AUTH_TYPE` selecting the stored one: `verify` and
/// `forget-plaintext` check the saved method, so the notice leads to
/// `verify`, whose error names the stored sign-in, never to a field to delete
/// or a cleanup that cannot succeed.
#[tokio::test]
async fn the_notice_reports_a_saved_method_the_stored_sign_in_does_not_match() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forgotten.status.success(), "{}", message(&forgotten));
    let edited = rig.config().replacen(
        "auth_type = \"basic\"\n",
        "auth_type = \"bearer\"\ntoken = \"fixture-saved-token\"\n",
        1,
    );
    assert!(edited.contains("fixture-saved-token"), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();

    let out = rig.run_with(
        &["incident", "list", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_AUTH_TYPE", "basic")],
    );
    assert_leads_to_verify(&rig, &stderr(&out));
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(!verify.status.success(), "{}", message(&verify));
    assert!(
        message(&verify).contains(&format!("the saved sign-in for {} is for", rig.profile)),
        "{}",
        message(&verify)
    );

    let login = rig.run(
        &[
            "auth",
            "login",
            "--profile",
            &rig.profile,
            "--credential-store",
            "dpapi",
            "--secret-stdin",
        ],
        "fixture-saved-token\n",
    );
    assert!(login.status.success(), "{}", message(&login));
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    assert_eq!(
        json(&verify)["credentialStore"],
        "wsl-dpapi",
        "{}",
        stdout(&verify)
    );
    assert!(
        !stderr(&verify).contains("DPAPI store"),
        "{}",
        stderr(&verify)
    );
    let config = rig.config();
    assert!(!config.contains("fixture-saved-token"), "{config}");
}

/// Offline `doctor` text names the plaintext that remains as `auth status`
/// text does, in place of the notice it never prints.
#[tokio::test]
async fn offline_doctor_text_names_the_plaintext_that_remains() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let doctor = rig.run(
        &[
            "doctor",
            "--offline",
            "--profile",
            &rig.profile,
            "-o",
            "text",
        ],
        "",
    );
    assert!(doctor.status.success(), "{}", message(&doctor));
    let text = stdout(&doctor);
    assert!(
        text.contains(&format!(
            "A plaintext copy of the credential remains in {}",
            rig.config_path().display()
        )),
        "{text}"
    );
    assert!(!stderr(&doctor).contains("warning:"), "{}", stderr(&doctor));
}

/// `forget-plaintext` checks the saved settings against the ones the stored
/// sign-in was made for, as `auth verify` does, and refuses to rewrite the
/// config when they differ.
#[tokio::test]
async fn forget_plaintext_refuses_saved_settings_the_stored_sign_in_was_not_made_for() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let edited = rig
        .config()
        .replacen("auth_type = \"basic\"\n", "auth_type = \"bearer\"\n", 1);
    assert!(edited.contains("\"bearer\""), "{edited}");
    std::fs::write(rig.config_path(), &edited).unwrap();

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(!verify.status.success(), "{}", message(&verify));
    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(!forgotten.status.success(), "{}", message(&forgotten));
    assert_eq!(message(&forgotten), message(&verify));
    assert_eq!(rig.config(), edited, "the config is left as it was");
}

/// The notice of a command whose environment overrides a saved setting the
/// stored sign-in was not made for leads to `auth verify`, whose error names
/// the stored sign-in, and `auth migrate` reports that error in either format
/// instead of advising the cleanup.
#[tokio::test]
async fn the_notice_reports_any_saved_setting_the_stored_sign_in_was_not_made_for() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let edited = rig
        .config()
        .replacen("username = \"alice\"\n", "username = \"bob\"\n", 1);
    assert!(edited.contains("\"bob\""), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();
    let env = [("SERVICENOW_USERNAME", "alice")];

    let out = rig.run_with(&["incident", "list", "--profile", &rig.profile], "", &env);
    assert_leads_to_verify(&rig, &stderr(&out));
    let refusal = format!("the saved sign-in for {} is for", rig.profile);
    let verify = rig.run_with(&["auth", "verify", "--profile", &rig.profile], "", &env);
    assert!(!verify.status.success(), "{}", message(&verify));
    assert!(message(&verify).contains(&refusal), "{}", message(&verify));
    for format in ["text", "json"] {
        let migrate = rig.run_with(
            &["auth", "migrate", "--profile", &rig.profile, "-o", format],
            "",
            &env,
        );
        let verify = rig.run_with(
            &["auth", "verify", "--profile", &rig.profile, "-o", format],
            "",
            &env,
        );
        assert!(!migrate.status.success(), "{format}: {}", message(&migrate));
        assert_eq!(message(&migrate), message(&verify), "{format}");
        assert!(
            stdout(&migrate).is_empty(),
            "{format}: {}",
            stdout(&migrate)
        );
    }

    let login = rig.run(
        &[
            "auth",
            "login",
            "--profile",
            &rig.profile,
            "--credential-store",
            "dpapi",
            "--secret-stdin",
        ],
        "fixture-bob-password\n",
    );
    assert!(login.status.success(), "{}", message(&login));
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    assert_eq!(
        json(&verify)["credentialStore"],
        "wsl-dpapi",
        "{}",
        stdout(&verify)
    );
    assert!(
        !stderr(&verify).contains("DPAPI store"),
        "{}",
        stderr(&verify)
    );
}

/// A plaintext password changed after migration would lead to storing it
/// with the saved settings, but while those differ from the ones the stored
/// sign-in was made for, the notice leads to `auth verify` first.
#[tokio::test]
async fn the_notice_for_a_changed_password_leads_to_verify_on_a_saved_setting_mismatch() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let edited = rig
        .config()
        .replace(SECRET, "fixture-newer-password")
        .replacen("username = \"alice\"\n", "username = \"bob\"\n", 1);
    assert!(edited.contains("fixture-newer-password"), "{edited}");
    assert!(edited.contains("\"bob\""), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();

    let out = rig.run_with(
        &["incident", "list", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_USERNAME", "alice")],
    );
    assert_leads_to_verify(&rig, &stderr(&out));
}

/// The enrollment record, not a `plaintext` marker left beside it, decides
/// where an enrolled profile signs in from, so `auth migrate` treats the
/// marker's credential as a leftover copy, never as plaintext kept by choice,
/// and reports a failing `verify` in either format.
#[tokio::test]
async fn migrate_treats_a_plaintext_marker_beside_an_enrollment_as_a_leftover() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let marked = rig.config().replacen(
        "credential_store = \"file\"\n",
        "credential_store = \"plaintext\"\n",
        1,
    );
    assert!(marked.contains("\"plaintext\""), "{marked}");
    std::fs::write(rig.config_path(), &marked).unwrap();

    let json_out = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(json_out.status.success(), "{}", message(&json_out));
    assert_eq!(
        json(&json_out)["keptPlaintext"],
        false,
        "{}",
        stdout(&json_out)
    );
    let text = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(text.status.success(), "{}", message(&text));
    assert!(!stdout(&text).contains("by choice"), "{}", stdout(&text));
    assert!(
        stdout(&text).contains(&format!(
            "run `servicenow auth verify --profile {p}`, then run `servicenow auth forget-plaintext --profile {p}`",
            p = rig.profile
        )),
        "{}",
        stdout(&text)
    );

    let mismatched = marked.replacen("username = \"alice\"\n", "username = \"bob\"\n", 1);
    assert!(mismatched.contains("\"bob\""), "{mismatched}");
    std::fs::write(rig.config_path(), mismatched).unwrap();
    let env = [("SERVICENOW_USERNAME", "alice")];
    for format in ["text", "json"] {
        let migrate = rig.run_with(
            &["auth", "migrate", "--profile", &rig.profile, "-o", format],
            "",
            &env,
        );
        assert!(!migrate.status.success(), "{format}: {}", stdout(&migrate));
        assert!(
            message(&migrate).contains(&format!("the saved sign-in for {} is for", rig.profile)),
            "{format}: {}",
            message(&migrate)
        );
    }
    std::fs::write(rig.config_path(), &marked).unwrap();
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forgotten.status.success(), "{}", message(&forgotten));
    let config = rig.config();
    assert!(!config.contains(SECRET), "{config}");
    let after = rig.run(
        &["auth", "migrate", "--profile", &rig.profile, "-o", "text"],
        "",
    );
    assert!(after.status.success(), "{}", message(&after));
    assert!(
        stdout(&after).contains("has no plaintext credential to move"),
        "{}",
        stdout(&after)
    );
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
}

/// With no plaintext left there is nothing to clean up, so a command whose
/// environment overrides a saved setting the stored sign-in was not made for
/// prints no notice: the sign-in it uses is the one in use, not a fault.
#[tokio::test]
async fn the_notice_is_silent_on_a_saved_setting_mismatch_without_plaintext() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let forgotten = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forgotten.status.success(), "{}", message(&forgotten));
    let edited = rig
        .config()
        .replacen("username = \"alice\"\n", "username = \"carol\"\n", 1);
    assert!(edited.contains("\"carol\""), "{edited}");
    std::fs::write(rig.config_path(), &edited).unwrap();
    let env = [("SERVICENOW_USERNAME", "alice")];

    let out = rig.run_with(&["incident", "list", "--profile", &rig.profile], "", &env);
    assert!(!stderr(&out).contains("DPAPI store"), "{}", stderr(&out));
    // A staged copy that cannot be parsed only may hold plaintext.
    let staged = rig.config_dir().join("config.toml.0123456789abcdef.tmp");
    std::fs::write(&staged, "[").unwrap();
    let out = rig.run_with(&["incident", "list", "--profile", &rig.profile], "", &env);
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "profile {} is in the DPAPI store and plaintext may remain for it,",
            rig.profile
        )),
        "{text}"
    );
    std::fs::remove_file(&staged).unwrap();
    // The same run with plaintext left again prints the notice.
    std::fs::write(
        rig.config_path(),
        edited.replacen(
            "username = \"carol\"\n",
            "username = \"carol\"\ntoken = \"fixture-unused-token\"\n",
            1,
        ),
    )
    .unwrap();
    let out = rig.run_with(&["incident", "list", "--profile", &rig.profile], "", &env);
    assert_leads_to_verify(&rig, &stderr(&out));
}

#[tokio::test]
async fn the_notice_compares_the_saved_settings_as_verify_reads_them() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let padded = rig
        .config()
        .replacen("username = \"alice\"\n", "username = \" alice \"\n", 1);
    assert!(padded.contains("\" alice \""), "{padded}");
    std::fs::write(rig.config_path(), padded).unwrap();
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));

    let out = rig.run(&["incident", "list", "--profile", &rig.profile], "");
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "run `servicenow auth verify --profile {}`",
            rig.profile
        )),
        "{text}"
    );
    assert!(!text.contains("saved settings differ"), "{text}");

    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(verify.status.success(), "{}", message(&verify));
    let forget = rig.run(&["auth", "forget-plaintext", "--profile", &rig.profile], "");
    assert!(forget.status.success(), "{}", message(&forget));
    let after = rig.run(&["incident", "list", "--profile", &rig.profile], "");
    assert!(
        !stderr(&after).contains("DPAPI store"),
        "{}",
        stderr(&after)
    );
}

/// A saved method `auth login` does not know fails `verify`, so the notice
/// leads there, and its error names the method.
#[tokio::test]
async fn the_notice_leads_to_verify_when_the_saved_method_cannot_be_read() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let edited = rig
        .config()
        .replacen("auth_type = \"basic\"\n", "auth_type = \"basci\"\n", 1);
    assert!(edited.contains("\"basci\""), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();

    let out = rig.run_with(
        &["incident", "list", "--profile", &rig.profile],
        "",
        &[("SERVICENOW_AUTH_TYPE", "basic")],
    );
    assert_leads_to_verify(&rig, &stderr(&out));
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(!verify.status.success(), "{}", message(&verify));
    assert!(message(&verify).contains("basci"), "{}", message(&verify));
}

/// A saved instance that is not an origin fails `verify` whatever instance
/// the environment selects, so the notice leads there instead of to a sign-in
/// that would reject the saved instance.
#[tokio::test]
async fn the_notice_leads_to_verify_when_the_saved_instance_is_invalid() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let saved = format!("instance = \"{}\"\n", server.uri());
    let edited =
        rig.config()
            .replacen(&saved, &format!("instance = \"{}/now\"\n", server.uri()), 1);
    assert!(!edited.contains(&saved), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();
    let uri = server.uri();
    let env = [("SERVICENOW_INSTANCE", uri.as_str())];

    let out = rig.run_with(&["incident", "list", "--profile", &rig.profile], "", &env);
    assert_leads_to_verify(&rig, &stderr(&out));
    let verify = rig.run(&["auth", "verify", "--profile", &rig.profile], "");
    assert!(!verify.status.success(), "{}", message(&verify));
    assert!(
        message(&verify).contains("must be an HTTP(S) origin"),
        "{}",
        message(&verify)
    );
}

/// A profile that saves no instance fails `verify`, so the notice of a
/// command that takes its instance from the environment leads there, and
/// `auth migrate` reports that error instead of advising the cleanup.
#[tokio::test]
async fn the_notice_leads_to_verify_when_no_instance_is_saved() {
    let rig = Rig::new();
    let server = user_server().await;
    rig.seed_legacy(&server, Some("file"), SECRET);
    let migrate = rig.run(&["auth", "migrate", "--profile", &rig.profile], "");
    assert!(migrate.status.success(), "{}", message(&migrate));
    let saved = format!("instance = \"{}\"\n", server.uri());
    let edited = rig.config().replacen(&saved, "", 1);
    assert!(!edited.contains(&saved), "{edited}");
    std::fs::write(rig.config_path(), edited).unwrap();
    let uri = server.uri();
    let env = [("SERVICENOW_INSTANCE", uri.as_str())];

    let out = rig.run_with(&["incident", "list", "--profile", &rig.profile], "", &env);
    assert_leads_to_verify(&rig, &stderr(&out));
    let verify = rig.run_with(&["auth", "verify", "--profile", &rig.profile], "", &env);
    assert!(!verify.status.success(), "{}", message(&verify));
    assert!(
        message(&verify).contains("records no instance"),
        "{}",
        message(&verify)
    );
    for format in ["text", "json"] {
        let migrate = rig.run_with(
            &["auth", "migrate", "--profile", &rig.profile, "-o", format],
            "",
            &env,
        );
        let verify = rig.run_with(
            &["auth", "verify", "--profile", &rig.profile, "-o", format],
            "",
            &env,
        );
        assert!(!migrate.status.success(), "{format}: {}", message(&migrate));
        assert_eq!(message(&migrate), message(&verify), "{format}");
    }
}
