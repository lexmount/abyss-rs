//! File formats shared by the broker and CLI.

#![expect(
    clippy::multiple_crate_versions,
    reason = "The native TLS and hook policy types depend on the existing MITM TLS dependency graph."
)]

pub mod connectors;
pub mod ingress;
pub mod runtime;
pub mod startup;
