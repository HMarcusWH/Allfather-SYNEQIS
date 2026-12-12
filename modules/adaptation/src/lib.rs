//! Tenant configuration and prompt selection for the owner-local product.
#![forbid(unsafe_code)]

mod model;
mod store;

pub use model::{Candidate, Content, Pins, SelectionPlan};
pub use store::{
    apply, assess, check_use, record_denial, resolve, stage, verify_recovery_history, ApprovalOrigin, Finding, Resolution,
    SelectedConfiguration, Selection, TABLES,
};
