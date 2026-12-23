//! Runs the real binary against a fake instance that keeps state, and checks
//! what is stored after each command.

mod twin;

use std::process::Output;

use assert_cmd::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;
use twin::{CartLine, Instance, Record, text};
use wiremock::MockServer;

struct Cli {
    home: TempDir,
    server: MockServer,
    instance: Instance,
}

impl Cli {
    async fn start() -> Self {
        let (server, instance) = Instance::start().await;
        Self {
            home: TempDir::new().unwrap(),
            server,
            instance,
        }
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = std::process::Command::cargo_bin("servicenow").unwrap();
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("SERVICENOW_") {
                command.env_remove(name);
            }
        }
        let home = self.home.path();
        let output = command
            .current_dir(home)
            .env("HOME", home)
            .env("XDG_CONFIG_HOME", home)
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("SERVICENOW_CONFIG_DIR", home.join("config"))
            .env("SERVICENOW_CACHE_DIR", home.join("cache"))
            .env("SERVICENOW_INSTANCE", self.server.uri())
            .env("SERVICENOW_USERNAME", "admin")
            .env("SERVICENOW_PASSWORD", "secret")
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let unexpected = self.instance.state().unexpected.clone();
        assert!(unexpected.is_empty(), "{args:?}: {unexpected:?}");
        output
    }

    fn ok(&self, args: &[&str]) -> Value {
        let output = self.run(args);
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap_or(Value::Null)
    }

    /// The command must fail and leave `table` exactly as it was.
    fn refused(&self, args: &[&str], table: &str) {
        let before = self.instance.state().table(table);
        let output = self.run(args);
        assert!(!output.status.success(), "{args:?} succeeded");
        assert_eq!(self.instance.state().table(table), before, "{args:?}");
    }

    fn record(&self, table: &str, sys_id: &str) -> Record {
        let records = self.instance.state().table(table);
        records
            .into_iter()
            .find(|r| text(r, "sys_id") == sys_id)
            .unwrap()
    }
}

fn assert_fields(record: &Record, expected: &[(&str, &str)]) {
    for (field, value) in expected {
        assert_eq!(text(record, field), *value, "{field}");
    }
}

#[tokio::test]
async fn incident_writes_reach_only_the_record_named() {
    let cli = Cli::start().await;
    let (first, alex, sam) = {
        let mut state = cli.instance.state();
        for (value, label) in [("2", "In Progress"), ("6", "Resolved"), ("7", "Closed")] {
            state.insert(
                "sys_choice",
                json!({"name": "incident", "element": "state", "value": value,
                       "label": label, "inactive": "false"}),
            );
        }
        state.insert(
            "sys_choice",
            json!({"name": "incident", "element": "close_code",
                   "value": "solved_permanently", "label": "Solved (Permanently)",
                   "inactive": "false"}),
        );
        state.insert(
            "sys_dictionary",
            json!({"name": "incident", "element": "state", "column_label": "State",
                   "internal_type": "integer", "active": "true"}),
        );
        let alex = state.insert(
            "sys_user",
            json!({"user_name": "alex", "name": "Alex Example", "email": "alex@example.com"}),
        );
        state.insert(
            "sys_user",
            json!({"user_name": "sam.one", "name": "Sam Example", "email": "one@example.com"}),
        );
        let sam = state.insert(
            "sys_user",
            json!({"user_name": "sam.two", "name": "Sam Example", "email": "two@example.com"}),
        );
        let first = state.insert(
            "incident",
            json!({"number": "INC0010001", "short_description": "Printer", "state": "2",
                   "description": "On floor 2", "urgency": "3"}),
        );
        for _ in 0..2 {
            state.insert(
                "incident",
                json!({"number": "INC0010002", "short_description": "Twice", "state": "2"}),
            );
        }
        (first, alex, sam)
    };

    cli.ok(&[
        "incidents",
        "update",
        "INC0010001",
        "--short-description",
        "Plotter",
        "--assignee",
        "alex@example.com",
        "--work-notes",
        "Looking",
    ]);
    assert_fields(
        &cli.record("incident", &first),
        &[
            ("short_description", "Plotter"),
            ("assigned_to", &alex),
            ("work_notes", "Looking"),
            ("description", "On floor 2"),
            ("state", "2"),
        ],
    );

    // Two records share the number, and two users share the name.
    cli.refused(
        &["incidents", "update", "INC0010002", "--state", "7"],
        "incident",
    );
    cli.refused(
        &[
            "incidents",
            "update",
            "INC0010001",
            "--assignee",
            "Sam Example",
        ],
        "incident",
    );
    let create = [
        "incidents",
        "create",
        "--short-description",
        "New",
        "--assignee",
    ];
    cli.refused(&[&create[..], &["Sam Example"]].concat(), "incident");

    let created = cli.ok(&[&create[..], &["sam.two"]].concat());
    assert_fields(
        &cli.record("incident", created["result"]["sys_id"].as_str().unwrap()),
        &[("short_description", "New"), ("assigned_to", &sam)],
    );

    // An emptied line in the edited document clears the field.
    let edited = cli.home.path().join("edit.yaml");
    std::fs::write(&edited, "short_description: Edited\ndescription:\n").unwrap();
    cli.ok(&[
        "incidents",
        "edit",
        "INC0010001",
        "--file",
        edited.to_str().unwrap(),
        "--yes",
    ]);
    assert_fields(
        &cli.record("incident", &first),
        &[
            ("short_description", "Edited"),
            ("description", ""),
            ("urgency", "3"),
            ("assigned_to", &alex),
        ],
    );

    let resolve = [
        "incidents",
        "resolve",
        "INC0010001",
        "--code",
        "Solved (Permanently)",
        "--notes",
        "Fixed",
    ];
    cli.ok(&resolve);
    assert_fields(
        &cli.record("incident", &first),
        &[
            ("state", "6"),
            ("close_code", "solved_permanently"),
            ("close_notes", "Fixed"),
            ("short_description", "Edited"),
        ],
    );
    cli.refused(&resolve, "incident");
}

#[tokio::test]
async fn listing_everything_returns_every_record_from_the_offset() {
    let cli = Cli::start().await;
    let seeded: Vec<String> = (0..1003).map(|i| format!("INC{i:07}")).collect();
    for number in &seeded {
        cli.instance
            .state()
            .insert("incident", json!({ "number": number }));
    }

    let listed = cli.ok(&["incidents", "list", "--all", "--offset", "2"]);
    let numbers: Vec<&str> = listed["result"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| record["number"].as_str().unwrap())
        .collect();
    assert_eq!(numbers, seeded[2..]);
}

#[tokio::test]
async fn attachments_are_stored_listed_and_returned_intact() {
    let cli = Cli::start().await;
    let incident = {
        let mut state = cli.instance.state();
        let incident = state.insert("incident", json!({"number": "INC0010001"}));
        for i in 0..1002 {
            state.insert(
                "sys_attachment",
                json!({"table_name": "incident", "table_sys_id": incident,
                       "file_name": format!("{i}.log")}),
            );
        }
        incident
    };

    let listed = cli.ok(&["attachments", "list", "incident", "INC0010001", "--all"]);
    assert_eq!(listed["count"], 1002);

    let source = cli.home.path().join("source.bin");
    let contents: Vec<u8> = (0..=255).cycle().take(70_000).collect();
    std::fs::write(&source, &contents).unwrap();
    cli.ok(&[
        "attachments",
        "upload",
        "incident",
        "INC0010001",
        source.to_str().unwrap(),
        "--name",
        "evidence.bin",
    ]);
    let stored = cli.instance.state().table("sys_attachment").pop().unwrap();
    assert_fields(
        &stored,
        &[
            ("table_name", "incident"),
            ("table_sys_id", &incident),
            ("file_name", "evidence.bin"),
        ],
    );
    assert_eq!(
        cli.instance.state().files[text(&stored, "sys_id")],
        contents
    );

    let copy = cli.home.path().join("copy.bin");
    cli.ok(&[
        "attachments",
        "download",
        text(&stored, "sys_id"),
        copy.to_str().unwrap(),
    ]);
    assert_eq!(std::fs::read(copy).unwrap(), contents);
}

const AWS_ITEM: &str = "5a1efa5947520510f53d37d2846d439b";
const AWS_NAME: &str = "AWS account request";

fn seed_aws_item(cli: &Cli) {
    let fixture: Value =
        serde_json::from_str(include_str!("../fixtures/catalog/aws_account_request.json")).unwrap();
    cli.instance
        .state()
        .items
        .insert(AWS_ITEM.into(), fixture["result"].clone());
}

fn line(id: &str, frequency: &str) -> CartLine {
    CartLine {
        cart_item_id: id.repeat(32),
        catalog_item_id: AWS_ITEM.into(),
        name: format!("Line {id}"),
        quantity: "1".into(),
        frequency: frequency.into(),
    }
}

fn order(item: &str) -> Vec<&str> {
    vec![
        "catalog",
        "order",
        item,
        "--checkout",
        "--yes",
        "--quantity",
        "2",
        "--var",
        "division=IT",
        "--var",
        "environment=Dev",
        "--var",
        "describe_briefly_the_purpose_of_this_account=Sandbox",
    ]
}

#[tokio::test]
async fn an_order_is_placed_only_for_one_known_item_and_alone() {
    let cli = Cli::start().await;
    seed_aws_item(&cli);
    {
        // Two items hold the name, the second beyond the first page.
        let mut state = cli.instance.state();
        for i in 0..150 {
            let (name, id) = match i {
                0 => (AWS_NAME.to_string(), AWS_ITEM.to_string()),
                120 => (AWS_NAME.to_string(), "b".repeat(32)),
                _ => (format!("{AWS_NAME} {i}"), format!("{i:032x}")),
            };
            state
                .catalog
                .push(json!({"name": name, "sys_id": id, "sys_class_name": "sc_cat_item"}));
        }
    }
    cli.refused(&order(AWS_NAME), "sc_request");
    assert!(cli.instance.state().cart.is_empty());

    // A recurring-price item already in the cart would be ordered too.
    cli.instance.state().cart = vec![line("a", "monthly")];
    cli.refused(&order(AWS_ITEM), "sc_request");
    assert_eq!(cli.instance.state().cart, [line("a", "monthly")]);

    cli.instance.state().cart.clear();
    cli.ok(&order(AWS_ITEM));
    let state = cli.instance.state();
    assert!(state.cart.is_empty());
    assert_eq!(state.table("sc_request").len(), 1);
    let requested = state.table("sc_req_item");
    assert_eq!(requested.len(), 1);
    assert_fields(&requested[0], &[("cat_item", AWS_ITEM), ("quantity", "2")]);
}

#[tokio::test]
async fn the_cart_is_submitted_or_cleared_only_as_it_was_confirmed() {
    let cli = Cli::start().await;
    seed_aws_item(&cli);
    let lines = vec![line("a", "none"), line("b", "monthly")];
    {
        let mut state = cli.instance.state();
        state.cart = lines.clone();
        state.portal_edit = Some(Box::new(|cart| cart[1].quantity = "5".into()));
    }
    cli.refused(&["catalog", "cart", "submit", "--yes"], "sc_request");
    assert_eq!(cli.instance.state().cart.len(), 2);

    cli.ok(&["catalog", "cart", "submit", "--yes"]);
    let quantities: Vec<String> = cli
        .instance
        .state()
        .table("sc_req_item")
        .iter()
        .map(|record| text(record, "quantity").to_string())
        .collect();
    assert_eq!(quantities, ["1", "5"]);

    cli.instance.state().cart = lines;
    cli.ok(&["catalog", "cart", "clear", "--yes"]);
    assert!(cli.instance.state().cart.is_empty());
}
