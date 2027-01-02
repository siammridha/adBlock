//! The HTTP/HTTPS proxy itself.

pub mod api;
pub(crate) mod blackhole;
pub(crate) mod body;
pub mod ca;
pub(crate) mod capture;
pub mod certs;
pub mod config;
pub mod control;
pub mod egress;
pub mod error;
pub mod exclusions;
mod handshake;
pub mod http_client;
pub(crate) mod persist;
pub(crate) mod pipeline;
mod pool;
pub mod server;
pub(crate) mod target;
mod upstream_tls;

pub use server::Proxy;
