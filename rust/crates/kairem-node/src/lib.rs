//! Outbound-only local inference tunnel agent (`kairem-node`) for Kairem Gateway (ADR-007, I-01, I-02, I-08, I-11).

#![forbid(unsafe_code)]

pub mod config;
pub mod local_bridge;
pub mod tunnel_client;
