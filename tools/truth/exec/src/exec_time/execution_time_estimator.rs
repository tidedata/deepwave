// sui-core authority/execution_time_estimator.rs, unmodified, plus the vector driver as a child
// module (private field access, as the file's own tests have).
include!("../../../../sui/crates/sui-core/src/authority/execution_time_estimator.rs");

#[path = "driver.rs"]
pub mod driver;
