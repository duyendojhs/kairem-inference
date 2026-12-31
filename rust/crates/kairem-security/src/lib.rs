//! Gateway security and secret handling.

#![forbid(unsafe_code)]

pub mod auth;
pub mod vault;

pub use uuid::Uuid;
pub use zeroize::Zeroizing;
