//! Gateway security and secret handling.

#![forbid(unsafe_code)]

pub mod auth;
pub mod privacy;
pub mod ssrf;

pub use uuid::Uuid;
pub use zeroize::Zeroizing;
