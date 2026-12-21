//! Harness identity, custom matching, detector registry,
//! and the declarations each built-in Agent makes about its requests.

pub mod declaration;
pub mod detection;
mod id;
mod lineage;
pub mod matcher;
pub mod registry;

pub use declaration::{AgentDeclaration, DeclarationSource, LaunchedSubagent};
pub use detection::HarnessDetection;
pub use id::{BuiltInHarness, HarnessId};
pub use lineage::SubagentLineage;
pub use registry::HarnessRegistry;
