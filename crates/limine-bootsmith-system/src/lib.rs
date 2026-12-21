//! Host-side Bootsmith operations and distribution adapters.
//!
//! Use [`application::Request::new`] with a typed [`application::Operation`].
//! Select a [`application::Destination`] explicitly for a local deployment.
//! [`application::Request::run`] accepts transaction or manifest input and
//! returns [`application::ResultData`]. Build progress is opt-in via [`build::Observer`].

pub mod application;
pub mod arch;
pub mod build;
pub mod generators;
pub mod mkinitcpio;
