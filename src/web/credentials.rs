//! API handlers for the logins.

use serde_json::{json, Value};

use crate::credentials::api::Credentials;
use crate::stats::api::{EventKind, SharedState};

use super::respond::{command, json_ok};
use super::AdminResponse;

pub(super) fn credentials_json(credentials: &Credentials) -> Value {
    json!({ "logins": credentials.list() })
}

pub(super) fn edit_credentials(
    state: &SharedState,
    credentials: &Credentials,
    body: &[u8],
) -> AdminResponse {
    if let Err(resp) = command(credentials.edit(body)) {
        return resp;
    }
    state.log_event(EventKind::Info, "logins changed");
    json_ok(credentials_json(credentials))
}
