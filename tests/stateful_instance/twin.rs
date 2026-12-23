//! A fake ServiceNow instance that keeps what it is sent: the Table,
//! Attachment and Service Catalog APIs over one in-memory store.
//!
//! Any route or query operator it does not model is recorded and fails the
//! test.
//!
//! Unverified against a real instance:
//! - `sysparm_text` on catalog items is modelled as a case-insensitive
//!   substring of the name; the instance runs a full-text search.
//! - `ORDERBY` terms are ignored: records come back in insertion order.
//! - Pages are always full until the last one. Real instances apply ACLs after
//!   `sysparm_limit`, so they may return short pages.
//! - Business rules, ACLs, mandatory fields and journal fields are absent:
//!   a written field is stored as sent.
//! - Display values differ from raw values only for `sys_choice` fields.
//! - Cart shapes follow the ones `tests/cli.rs` uses; submitting creates one
//!   `sc_request` and one `sc_req_item` per cart item.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{Map, Value, json};
use wiremock::matchers::any;
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

pub const CART_ID: &str = "cccccccccccccccccccccccccccccccc";

pub type Record = Map<String, Value>;

#[derive(Clone, Debug, PartialEq)]
pub struct CartLine {
    pub cart_item_id: String,
    pub catalog_item_id: String,
    pub name: String,
    pub quantity: String,
    /// `none` for a one-off price, otherwise a recurring frequency.
    pub frequency: String,
}

type PortalEdit = Box<dyn FnOnce(&mut Vec<CartLine>) + Send>;

#[derive(Default)]
pub struct State {
    pub tables: BTreeMap<String, Vec<Record>>,
    /// Attachment sys_id to file contents.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Catalog search results, in the order the instance lists them.
    pub catalog: Vec<Value>,
    /// Catalog item definitions by sys_id.
    pub items: BTreeMap<String, Value>,
    pub cart: Vec<CartLine>,
    /// A change made in the portal right after the next cart read.
    pub portal_edit: Option<PortalEdit>,
    pub unexpected: Vec<String>,
    created: u64,
}

impl State {
    fn new_id(&mut self) -> String {
        self.created += 1;
        format!("f{:031x}", self.created)
    }

    pub fn table(&self, table: &str) -> Vec<Record> {
        self.tables.get(table).cloned().unwrap_or_default()
    }

    pub fn insert(&mut self, table: &str, fields: Value) -> String {
        let mut record = fields.as_object().expect("record is an object").clone();
        let id = self.new_id();
        record.insert("sys_id".into(), id.clone().into());
        self.tables.entry(table.into()).or_default().push(record);
        id
    }

    fn display(&self, table: &str, field: &str, value: &str) -> String {
        self.tables
            .get("sys_choice")
            .into_iter()
            .flatten()
            .find(|choice| {
                text(choice, "name") == table
                    && text(choice, "element") == field
                    && text(choice, "value") == value
            })
            .map_or_else(|| value.to_string(), |c| text(c, "label").to_string())
    }

    fn render(&self, table: &str, record: &Record, params: &Params) -> Value {
        let mode = params.get("sysparm_display_value").map(String::as_str);
        let wanted: Option<Vec<&str>> =
            params.get("sysparm_fields").map(|f| f.split(',').collect());
        let mut out = Map::new();
        for (field, value) in record {
            if wanted
                .as_ref()
                .is_some_and(|w| !w.contains(&field.as_str()))
            {
                continue;
            }
            let shown = self.display(table, field, value.as_str().unwrap_or_default());
            out.insert(
                field.clone(),
                match mode {
                    Some("true") => shown.into(),
                    Some("all") => json!({"value": value, "display_value": shown}),
                    _ => value.clone(),
                },
            );
        }
        Value::Object(out)
    }
}

pub fn text<'a>(record: &'a Record, field: &str) -> &'a str {
    record
        .get(field)
        .and_then(Value::as_str)
        .unwrap_or_default()
}

type Params = BTreeMap<String, String>;

/// Whether `record` satisfies an encoded query (`^` joins, `^OR` alternates),
/// or `None` for an operator the fake does not model.
fn matches(record: &Record, query: &str) -> Option<bool> {
    let mut groups: Vec<bool> = Vec::new();
    for term in query.split('^') {
        if term.is_empty() || term.starts_with("ORDERBY") {
            continue;
        }
        let (alternative, term) = match term.strip_prefix("OR") {
            Some(rest) => (true, rest),
            None => (false, term),
        };
        let hit = if let Some(field) = term.strip_suffix("ISNOTEMPTY") {
            !text(record, field).is_empty()
        } else {
            let (field, value) = term.split_once('=')?;
            if field.ends_with(['!', '<', '>']) || value.starts_with("javascript:") {
                return None;
            }
            text(record, field).eq_ignore_ascii_case(value)
        };
        match groups.last_mut() {
            Some(last) if alternative => *last |= hit,
            _ => groups.push(hit),
        }
    }
    Some(groups.into_iter().all(|hit| hit))
}

fn result(status: u16, value: Value) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({ "result": value }))
}

fn refuse(status: u16, message: &str) -> ResponseTemplate {
    ResponseTemplate::new(status).set_body_json(json!({"error": {"message": message}}))
}

fn page(all: Vec<Value>, params: &Params) -> Value {
    let number = |name: &str| params.get(name).and_then(|v| v.parse::<usize>().ok());
    all.into_iter()
        .skip(number("sysparm_offset").unwrap_or(0))
        .take(number("sysparm_limit").unwrap_or(10_000))
        .collect::<Vec<_>>()
        .into()
}

#[derive(Clone)]
pub struct Instance(Arc<Mutex<State>>);

impl Instance {
    pub async fn start() -> (MockServer, Self) {
        let server = MockServer::start().await;
        let instance = Self(Arc::default());
        Mock::given(any())
            .respond_with(instance.clone())
            .mount(&server)
            .await;
        (server, instance)
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }
}

fn table_api(
    state: &mut State,
    method: &str,
    rest: &[&str],
    params: &Params,
    body: &[u8],
) -> Option<ResponseTemplate> {
    let fields = || serde_json::from_slice::<Record>(body).ok();
    match (method, rest) {
        ("GET", [table]) => {
            let query = params.get("sysparm_query").map_or("", String::as_str);
            let mut hits = Vec::new();
            for record in state.table(table) {
                if matches(&record, query)? {
                    hits.push(state.render(table, &record, params));
                }
            }
            Some(result(200, page(hits, params)))
        }
        ("GET", [table, id]) => Some(
            match state.table(table).iter().find(|r| text(r, "sys_id") == *id) {
                Some(record) => result(200, state.render(table, record, params)),
                None => refuse(404, "No Record found"),
            },
        ),
        ("POST", [table]) => {
            let id = state.insert(table, Value::Object(fields()?));
            let record = state
                .table(table)
                .into_iter()
                .find(|r| text(r, "sys_id") == id)?;
            Some(result(201, Value::Object(record)))
        }
        ("PATCH", [table, id]) => {
            let changes = fields()?;
            let record = state
                .tables
                .get_mut(*table)
                .and_then(|records| records.iter_mut().find(|r| text(r, "sys_id") == *id));
            Some(match record {
                Some(record) => {
                    record.extend(changes);
                    result(200, Value::Object(record.clone()))
                }
                None => refuse(404, "No Record found"),
            })
        }
        _ => None,
    }
}

fn attachment_api(
    state: &mut State,
    method: &str,
    rest: &[&str],
    params: &Params,
    request: &Request,
) -> Option<ResponseTemplate> {
    let find = |state: &State, id: &str| {
        state
            .table("sys_attachment")
            .into_iter()
            .find(|r| text(r, "sys_id") == id)
    };
    match (method, rest) {
        ("GET", []) => {
            let query = params.get("sysparm_query")?;
            let mut hits = Vec::new();
            for record in state.table("sys_attachment") {
                if matches(&record, query)? {
                    hits.push(Value::Object(record));
                }
            }
            Some(result(200, page(hits, params)))
        }
        ("GET", [id]) => Some(match find(state, id) {
            Some(record) => result(200, Value::Object(record)),
            None => refuse(404, "No Record found"),
        }),
        ("GET", [id, "file"]) => Some(match state.files.get(*id) {
            Some(bytes) => ResponseTemplate::new(200).set_body_bytes(bytes.clone()),
            None => refuse(404, "No Record found"),
        }),
        ("POST", ["file"]) => {
            let content_type = request.headers.get("content-type")?.to_str().ok()?;
            let id = state.insert(
                "sys_attachment",
                json!({
                    "table_name": params.get("table_name")?,
                    "table_sys_id": params.get("table_sys_id")?,
                    "file_name": params.get("file_name")?,
                    "content_type": content_type,
                    "size_bytes": request.body.len().to_string(),
                }),
            );
            state.files.insert(id.clone(), request.body.clone());
            Some(result(201, Value::Object(find(state, &id)?)))
        }
        _ => None,
    }
}

/// The cart as `add_to_cart` (`flat`) or `GET /cart` (grouped by price
/// frequency) describes it.
fn cart_answer(state: &State, flat: bool) -> Value {
    let mut cart = json!({"cart_id": CART_ID, "subtotal_price": "-"});
    for line in &state.cart {
        let list = if flat {
            &mut cart["items"]
        } else {
            &mut cart[line.frequency.as_str()]["items"]
        };
        if list.is_null() {
            *list = json!([]);
        }
        list.as_array_mut().unwrap().push(json!({
            "cart_item_id": line.cart_item_id,
            "catalog_item_id": line.catalog_item_id,
            "item_name": line.name,
            "quantity": line.quantity,
            "can_order": true,
        }));
    }
    cart
}

fn catalog_api(
    state: &mut State,
    method: &str,
    rest: &[&str],
    params: &Params,
    body: &[u8],
) -> Option<ResponseTemplate> {
    match (method, rest) {
        ("GET", ["items"]) => {
            let wanted = params
                .get("sysparm_text")
                .map_or(String::new(), |t| t.to_lowercase());
            let hits = state
                .catalog
                .iter()
                .filter(|item| {
                    item["name"]
                        .as_str()
                        .is_some_and(|name| name.to_lowercase().contains(&wanted))
                })
                .cloned()
                .collect();
            Some(result(200, page(hits, params)))
        }
        ("GET", ["items", id]) => Some(match state.items.get(*id) {
            Some(item) => result(200, item.clone()),
            None => refuse(400, "Invalid item"),
        }),
        ("POST", ["items", id, "add_to_cart"]) => {
            let order: Value = serde_json::from_slice(body).ok()?;
            let line = CartLine {
                cart_item_id: state.new_id(),
                catalog_item_id: (*id).to_string(),
                name: state.items.get(*id)?["name"].as_str()?.to_string(),
                quantity: order["sysparm_quantity"].as_str()?.to_string(),
                frequency: "none".into(),
            };
            state.cart.push(line);
            Some(result(200, cart_answer(state, true)))
        }
        ("GET", ["cart"]) => {
            let answer = cart_answer(state, false);
            if let Some(edit) = state.portal_edit.take() {
                edit(&mut state.cart);
            }
            Some(result(200, answer))
        }
        ("POST", ["cart", "submit_order"]) => {
            if state.cart.is_empty() {
                return Some(refuse(400, "Cart is empty"));
            }
            let number = format!("REQ{:07}", state.table("sc_request").len() + 1);
            let request = state.insert("sc_request", json!({ "number": number }));
            for line in std::mem::take(&mut state.cart) {
                let item_number = format!("RITM{:07}", state.table("sc_req_item").len() + 1);
                state.insert(
                    "sc_req_item",
                    json!({
                        "number": item_number,
                        "request": request,
                        "cat_item": line.catalog_item_id,
                        "quantity": line.quantity,
                    }),
                );
            }
            Some(result(
                200,
                json!({"request_id": request, "request_number": number, "table": "sc_request"}),
            ))
        }
        ("DELETE", ["cart", id, "empty"]) if *id == CART_ID => {
            state.cart.clear();
            Some(ResponseTemplate::new(204))
        }
        _ => None,
    }
}

impl Respond for Instance {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let method = request.method.as_str();
        let params: Params = request
            .url
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        let segments: Vec<&str> = request
            .url
            .path()
            .trim_start_matches('/')
            .split('/')
            .collect();
        let mut state = self.state();
        let state = &mut *state;
        let response = match segments.as_slice() {
            ["api", "now", "table", rest @ ..] => {
                table_api(state, method, rest, &params, &request.body)
            }
            ["api", "now", "attachment", rest @ ..] => {
                attachment_api(state, method, rest, &params, request)
            }
            ["api", "sn_sc", "servicecatalog", rest @ ..] => {
                catalog_api(state, method, rest, &params, &request.body)
            }
            _ => None,
        };
        response.unwrap_or_else(|| {
            state.unexpected.push(format!("{method} {}", request.url));
            refuse(501, "the fake instance does not model this request")
        })
    }
}
