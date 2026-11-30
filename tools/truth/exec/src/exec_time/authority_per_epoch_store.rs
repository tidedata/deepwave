//! The parts of sui-core's `AuthorityPerEpochStore` the observer uses.
use std::{future::Future, sync::Arc, time::Duration};
use sui_core::epoch::epoch_metrics::EpochMetrics;
use sui_protocol_config::ProtocolConfig;
use sui_types::{
    base_types::{AuthorityName, ObjectID},
    error::SuiResult,
    execution::ExecutionTiming,
    messages_checkpoint::CheckpointSummary,
    transaction::ProgrammableTransaction,
};
use tokio::sync::mpsc;

pub struct AuthorityPerEpochStore {
    pub name: AuthorityName,
    pub metrics: Arc<EpochMetrics>,
    pub config: ProtocolConfig,
}

impl AuthorityPerEpochStore {
    pub fn protocol_config(&self) -> &ProtocolConfig {
        &self.config
    }

    pub fn set_local_execution_time_channels(
        &self,
        _tx_local_execution_time: mpsc::Sender<(ProgrammableTransaction, Vec<ExecutionTiming>, Duration, u64)>,
        _tx_object_debts: mpsc::Sender<Vec<ObjectID>>,
    ) {
    }

    #[allow(clippy::result_unit_err)]
    pub async fn within_alive_epoch<F: Future + Send>(&self, f: F) -> Result<F::Output, ()> {
        Ok(f.await)
    }

    pub fn get_lowest_non_genesis_checkpoint_summary(&self) -> SuiResult<Option<CheckpointSummary>> {
        Ok(None)
    }
}
