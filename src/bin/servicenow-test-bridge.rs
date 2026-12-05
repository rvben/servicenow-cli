//! The fake PowerShell bridge for the integration tests: dpapi-store's fake
//! bridge, which `SERVICENOW_POWERSHELL` points at.

#[cfg(unix)]
fn main() {
    std::process::exit(dpapi_store::test_support::fake_bridge_main());
}

#[cfg(not(unix))]
fn main() {
    eprintln!("the fake bridge is unix only");
    std::process::exit(2);
}
