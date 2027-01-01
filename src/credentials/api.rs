//! Everything the rest of the program may use from Credentials.

pub use super::store::{Credentials, LoginView};

/// Where the dashboard posts a login. A request to this path carries a real
/// token in its body, so whoever logs requests must leave that body out.
pub const EDIT_PATH: &str = "/api/credentials";
