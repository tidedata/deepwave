// StateService truth: runs Mysten's cursor, filter and key-range code over a list of inputs and
// prints one tab-separated line per answer (read by src/index/statesvc_test.zig).
#![allow(dead_code, unused_imports)]

pub use sui_rpc_api::ErrorReason;
pub use sui_rpc_api::RpcError;
mod ledger_history {
    pub use sui_rpc_api::ledger_history::*;
    #[path = "../../../../sui/crates/sui-rpc-api/src/ledger_history/cursor/mod.rs"]
    pub mod cursor;
}
pub type Result<T, E = RpcError> = std::result::Result<T, E>;

mod schema {
    pub use sui_rpc_store::schema::*;
}

mod state_service {
    pub mod checkpoint {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum PinSource {
            AtCheckpoint(u64),
            Cursor(u64),
            Latest,
        }
    }
    #[path = "../../../../sui/crates/sui-rpc-api/src/grpc/v2/state_service/cursor.rs"]
    pub mod cursor;
    #[path = "../../../../sui/crates/sui-rpc-api/src/grpc/v2/state_service/filter.rs"]
    pub mod filter;
    #[path = "../../../../sui/crates/sui-rpc-store/src/reader/key_ranges.rs"]
    pub mod key_ranges;

    include!("state_service/cases.rs");
}

fn main() {
    state_service::run();
}
