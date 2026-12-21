//! Store versioned boot entry manifests and hashed artifacts independently of
//! the installed Limine menu, then verify and deploy them to a bound volume.

pub use limine_config as config;
mod checksum;
pub mod deployment;
pub mod managed;
pub mod ownership;

mod serde_digest;

pub mod manifest;
