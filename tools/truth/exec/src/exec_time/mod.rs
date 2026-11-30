//! Mysten's `ExecutionTimeObserver` (sui-core authority/execution_time_estimator.rs and
//! weighted_moving_average.rs, mainnet-v1.83.1), compiled from its own sources. The file names
//! `super::authority_per_epoch_store::AuthorityPerEpochStore`,
//! `crate::consensus_adapter::SubmitToConsensus` and `crate::epoch::epoch_metrics`: the first two
//! are shims here (sui-core's epoch store keeps `name` and `metrics` crate-private), the metrics
//! are sui-core's own. The driver (exec-time-obs) is a child module of the estimator, so it
//! builds the observer from its private fields as the file's `new_for_testing` does.
#![allow(dead_code, unused_imports)]
pub mod authority_per_epoch_store;
#[path = "../../../../sui/crates/sui-core/src/authority/weighted_moving_average.rs"]
pub mod weighted_moving_average;
pub mod execution_time_estimator;
