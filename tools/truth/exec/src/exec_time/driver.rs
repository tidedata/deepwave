//! exec-time-obs: scripted runs of Mysten's `ExecutionTimeObserver` under tokio's paused clock.
//!
//! Each scenario builds the observer the way the file's `new_for_testing` does (fields set
//! directly, the config's accessors supplying everything not set), with a SubmitToConsensus that
//! captures the shared `ExecutionTimeObservation`s, then plays a list of operations:
//!   advance    `tokio::time::advance` (the observer's `Instant`s follow it)
//!   debts      `update_indebted_objects(ids)` (the consensus handler's per-commit debts)
//!   record     `record_local_observations_timing(ptb, timings, total, gas_price)`
//! and writes one JSON line per scenario with every input and, after each record, the observation
//! it shared (generation relative to the starting one, keys as BCS hex, durations in ns) or null.
//!
//! The rate limiter's clock is governor's MonotonicClock (real time, not tokio's), so the
//! scenarios run unlimited (`per_second(u32::MAX)`: a zero replenish interval) except `burst`,
//! which shares with rate 1/s and burst 3 and no clock advance: the first 3 pass and the rest are
//! dropped as long as the run takes under a second of real time (the tool checks it).
use super::*;
use serde_json::{Value, json};
use std::sync::Mutex;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::base_types::SequenceNumber;
use sui_types::messages_consensus::ConsensusTransactionKind;
use sui_types::transaction::{Argument, CallArg, ObjectArg, ProgrammableMoveCall, SharedObjectMutability};

const GEN0: u64 = 1_000_000;

struct Capture(Arc<Mutex<Vec<ConsensusTransaction>>>);

impl SubmitToConsensus for Capture {
    fn submit_best_effort(
        &self,
        transaction: &ConsensusTransaction,
        _epoch_store: &Arc<AuthorityPerEpochStore>,
        _timeout: Duration,
    ) -> sui_types::error::SuiResult {
        self.0.lock().unwrap().push(transaction.clone());
        Ok(())
    }
}

#[derive(Clone)]
struct Cfg {
    threshold: Duration,
    diff: f64,
    min_interval: Duration,
    weighting: bool,
    window: usize,
    rate: u32,
    burst: u32,
    obs_cache: usize,
    util_cache: usize,
    target_utilization: Option<u64>,
}

impl Default for Cfg {
    fn default() -> Self {
        let d = ExecutionTimeObserverConfig::default();
        Cfg {
            threshold: d.observation_sharing_object_utilization_threshold(),
            diff: d.observation_sharing_diff_threshold(),
            min_interval: d.observation_sharing_min_interval(),
            weighting: d.enable_gas_price_weighting(),
            window: d.weighted_moving_average_window_size(),
            rate: u32::MAX,
            burst: d.observation_sharing_burst_limit().get(),
            obs_cache: d.observation_cache_size().get(),
            util_cache: d.object_utilization_cache_size().get(),
            target_utilization: None,
        }
    }
}

enum Op {
    Advance(Duration),
    Debts(Vec<ObjectID>),
    Record { ptb: ProgrammableTransaction, timings: Vec<ExecutionTiming>, total: Duration, gas_price: u64 },
}

/// xorshift64*: the scenario generator (its outputs are written to the vectors).
struct Rng64(u64);
impl Rng64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn oid(n: u8) -> ObjectID {
    let mut b = [0u8; 32];
    b[0] = 0x5e;
    b[31] = n;
    ObjectID::new(b)
}

fn shared(n: u8, m: SharedObjectMutability) -> CallArg {
    CallArg::Object(ObjectArg::SharedObject { id: oid(n), initial_shared_version: SequenceNumber::from_u64(1), mutability: m })
}

fn args(n: u16) -> Vec<Argument> {
    (0..n).map(Argument::Input).collect()
}

fn call(pkg: u8, module: &str, function: &str) -> Command {
    let mut p = [0u8; 32];
    p[31] = pkg;
    Command::MoveCall(Box::new(ProgrammableMoveCall {
        package: ObjectID::new(p),
        module: module.to_string(),
        function: function.to_string(),
        type_arguments: vec![],
        arguments: args(1),
    }))
}

/// A pool of PTBs: shared inputs of every mutability (objects 1..=6), commands of every kind.
fn ptb_pool() -> Vec<ProgrammableTransaction> {
    use SharedObjectMutability::*;
    let pt = |inputs: Vec<CallArg>, commands: Vec<Command>| ProgrammableTransaction { inputs, commands };
    vec![
        pt(vec![shared(1, Mutable)], vec![call(0xa, "pool", "swap")]),
        pt(vec![shared(1, Mutable), shared(2, Immutable)], vec![call(0xa, "pool", "swap"), Command::TransferObjects(args(2), Argument::Input(0))]),
        pt(vec![shared(2, Mutable), CallArg::Pure(vec![1])], vec![Command::SplitCoins(Argument::GasCoin, args(3)), call(0xa, "pool", "deposit"), Command::MergeCoins(Argument::GasCoin, args(2))]),
        pt(vec![shared(3, Immutable)], vec![call(0xb, "oracle", "read")]),
        pt(vec![shared(4, NonExclusiveWrite), shared(1, Mutable)], vec![call(0xb, "oracle", "read"), call(0xa, "pool", "swap")]),
        pt(vec![shared(5, Mutable), shared(6, Mutable)], vec![Command::MakeMoveVec(None, args(4)), call(0xc, "book", "place"), Command::Publish(vec![vec![0]], vec![])]),
        pt(vec![shared(6, Mutable)], vec![call(0xc, "book", "place"), call(0xc, "book", "cancel"), Command::TransferObjects(args(1), Argument::Input(0))]),
        pt(vec![shared(5, Mutable)], vec![Command::Publish(vec![vec![0]], vec![])]),
    ]
}

/// Random operations over the pool: clock advances, debt updates, and records whose timings
/// cover all commands, stop at an abort, are longer than the PTB (the trailing ones count),
/// or are all zero.
fn random_ops(seed: u64, n: usize, max_cmd_us: u64, max_advance_ms: u64) -> Vec<Op> {
    let pool = ptb_pool();
    let mut r = Rng64(seed | 1);
    let mut ops = Vec::new();
    for _ in 0..n {
        match r.below(10) {
            0..=2 => ops.push(Op::Advance(Duration::from_micros(r.below(max_advance_ms * 1000 + 1)))),
            3 => {
                let k = r.below(4) as usize;
                ops.push(Op::Debts((0..k).map(|_| oid(1 + r.below(8) as u8)).collect()));
            }
            _ => {
                let ptb = pool[r.below(pool.len() as u64) as usize].clone();
                let n = ptb.commands.len();
                let shape = r.below(8);
                let len = match shape {
                    0 => 1 + r.below(n as u64) as usize, // an abort somewhere
                    1 => n + 1 + r.below(2) as usize,    // more timings than commands
                    _ => n,
                };
                let zero = shape == 2;
                let mut timings: Vec<ExecutionTiming> = (0..len)
                    .map(|_| ExecutionTiming::Success(if zero { Duration::ZERO } else { Duration::from_nanos(1 + r.below(max_cmd_us * 1000)) }))
                    .collect();
                if shape == 0 {
                    let d = timings[len - 1].duration();
                    timings[len - 1] = ExecutionTiming::Abort(d);
                }
                let sum: Duration = timings.iter().map(|t| t.duration()).sum();
                let total = sum + Duration::from_nanos(r.below(50_000_000));
                let gas_price = [1000u64, 750, 5000, 1000, 20_000][r.below(5) as usize];
                ops.push(Op::Record { ptb, timings, total, gas_price });
            }
        }
    }
    ops
}

fn key_hex(k: &ExecutionTimeObservationKey) -> String {
    hex::encode(bcs::to_bytes(k).unwrap())
}

async fn run(name: &str, cfg: &Cfg, ops: Vec<Op>) -> Value {
    let pc = ProtocolConfig::get_for_version(ProtocolVersion::new(141), Chain::Mainnet);
    let PerObjectCongestionControlMode::ExecutionTimeEstimate(mut params) = pc.per_object_congestion_control_mode() else {
        panic!("protocol 141 is not ExecutionTimeEstimate")
    };
    if let Some(t) = cfg.target_utilization {
        params.target_utilization = t;
    }
    let target_utilization = params.target_utilization;
    let registry = prometheus::Registry::new();
    let store = Arc::new(AuthorityPerEpochStore {
        name: sui_types::base_types::AuthorityName::ZERO,
        metrics: crate::epoch::epoch_metrics::EpochMetrics::new(&registry),
        config: pc,
    });
    let captured = Arc::new(Mutex::new(Vec::new()));
    let config = ExecutionTimeObserverConfig {
        observation_sharing_object_utilization_threshold: Some(cfg.threshold),
        observation_sharing_diff_threshold: Some(cfg.diff),
        observation_sharing_min_interval: Some(cfg.min_interval),
        enable_gas_price_weighting: Some(cfg.weighting),
        weighted_moving_average_window_size: Some(cfg.window),
        ..ExecutionTimeObserverConfig::default()
    };
    let mut obs = ExecutionTimeObserver {
        epoch_store: Arc::downgrade(&store),
        consensus_adapter: Box::new(Capture(captured.clone())),
        protocol_params: params,
        config,
        local_observations: LruCache::new(NonZeroUsize::new(cfg.obs_cache).unwrap()),
        object_utilization_tracker: LruCache::new(NonZeroUsize::new(cfg.util_cache).unwrap()),
        tracked_object_counters: HashMap::new(),
        indebted_objects: Vec::new(),
        sharing_rate_limiter: RateLimiter::direct_with_clock(
            Quota::per_second(std::num::NonZeroU32::new(cfg.rate).unwrap())
                .allow_burst(std::num::NonZeroU32::new(cfg.burst).unwrap()),
            &MonotonicClock,
        ),
        next_generation_number: GEN0,
    };
    let started = std::time::Instant::now();
    let mut out = Vec::new();
    for op in ops {
        match op {
            Op::Advance(d) => {
                tokio::time::advance(d).await;
                out.push(json!({"advance_ns": d.as_nanos() as u64}));
            }
            Op::Debts(ids) => {
                let hexes: Vec<String> = ids.iter().map(|i| hex::encode(i.as_ref())).collect();
                obs.update_indebted_objects(ids);
                out.push(json!({"debts": hexes}));
            }
            Op::Record { ptb, timings, total, gas_price } => {
                obs.record_local_observations_timing(&ptb, &timings, total, gas_price);
                let mut got = std::mem::take(&mut *captured.lock().unwrap());
                assert!(got.len() <= 1);
                let shared = got.pop().map(|t| match t.kind {
                    ConsensusTransactionKind::ExecutionTimeObservation(o) => json!({
                        "gen": o.generation - GEN0,
                        "estimates": o.estimates.iter().map(|(k, d)| json!([key_hex(k), d.as_nanos() as u64])).collect::<Vec<_>>(),
                    }),
                    _ => panic!("not an observation"),
                });
                out.push(json!({
                    "ptb": hex::encode(bcs::to_bytes(&ptb).unwrap()),
                    "timings": timings.iter().map(|t| json!([t.duration().as_nanos() as u64, t.is_abort()])).collect::<Vec<_>>(),
                    "total_ns": total.as_nanos() as u64,
                    "gas_price": gas_price,
                    "shared": shared,
                }));
            }
        }
    }
    if cfg.rate != u32::MAX {
        assert!(started.elapsed() < Duration::from_millis(900), "{name}: the rate-limited run took too long to be deterministic");
    }
    json!({
        "name": name,
        "cfg": {
            "threshold_ns": cfg.threshold.as_nanos() as u64,
            "diff": cfg.diff,
            "min_interval_ns": cfg.min_interval.as_nanos() as u64,
            "gas_weighting": cfg.weighting,
            "window": cfg.window,
            "rate": cfg.rate,
            "burst": cfg.burst,
            "obs_cache": cfg.obs_cache,
            "util_cache": cfg.util_cache,
            "target_utilization": target_utilization,
        },
        "ops": out,
    })
}

/// The burst case: every record shares a new key over an overutilized object, no clock advance.
fn burst_ops() -> Vec<Op> {
    (0..8)
        .map(|i| Op::Record {
            ptb: ProgrammableTransaction {
                inputs: vec![shared(1, SharedObjectMutability::Mutable)],
                commands: vec![call(0xd, "burst", &format!("f{i}"))],
            },
            timings: vec![ExecutionTiming::Success(Duration::from_millis(10))],
            total: Duration::from_millis(12),
            gas_price: 1000,
        })
        .collect()
}

pub fn main(out_path: &str) -> anyhow::Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().start_paused(true).build()?;
    let d = Cfg::default();
    let ms = Duration::from_millis;
    let mut scenarios: Vec<(String, Cfg, Vec<Op>)> = vec![];
    let variants: Vec<(&str, Cfg, u64, u64)> = vec![
        // (name, config, max command time us, max clock advance ms)
        ("default", d.clone(), 400_000, 3_000),
        ("default-fast-clock", d.clone(), 400_000, 20_000),
        ("threshold-0", Cfg { threshold: Duration::ZERO, ..d.clone() }, 50_000, 2_000),
        ("threshold-100ms", Cfg { threshold: ms(100), ..d.clone() }, 100_000, 1_000),
        ("diff-0", Cfg { diff: 0.0, threshold: ms(50), ..d.clone() }, 50_000, 6_000),
        ("diff-0.5-no-interval", Cfg { diff: 0.5, min_interval: Duration::ZERO, threshold: ms(50), ..d.clone() }, 80_000, 500),
        ("interval-1s", Cfg { min_interval: ms(1000), threshold: ms(20), ..d.clone() }, 30_000, 800),
        ("gas-weighting", Cfg { weighting: true, threshold: ms(50), ..d.clone() }, 100_000, 6_000),
        ("gas-weighting-window-3", Cfg { weighting: true, window: 3, threshold: ms(50), min_interval: ms(500), ..d.clone() }, 100_000, 1_000),
        ("target-10", Cfg { target_utilization: Some(10), threshold: ms(50), ..d.clone() }, 20_000, 2_000),
        ("target-100", Cfg { target_utilization: Some(100), threshold: ms(10), ..d.clone() }, 400_000, 300),
        ("small-caches", Cfg { obs_cache: 2, util_cache: 2, threshold: ms(30), min_interval: ms(200), ..d.clone() }, 50_000, 500),
    ];
    for (i, (name, cfg, cmd_us, adv_ms)) in variants.into_iter().enumerate() {
        scenarios.push((name.to_string(), cfg, random_ops(0x9e37_79b9_7f4a_7c15 ^ (i as u64 * 7919), 160, cmd_us, adv_ms)));
    }
    scenarios.push(("burst".to_string(), Cfg { threshold: Duration::ZERO, rate: 1, burst: 3, ..d.clone() }, burst_ops()));

    let mut lines = String::new();
    let mut n_shared = 0usize;
    for (name, cfg, ops) in scenarios {
        let v = rt.block_on(run(&name, &cfg, ops));
        n_shared += v["ops"].as_array().unwrap().iter().filter(|o| o.get("shared").is_some_and(|s| !s.is_null())).count();
        lines.push_str(&serde_json::to_string(&v)?);
        lines.push('\n');
    }
    std::fs::write(out_path, lines)?;
    eprintln!("exec-time-obs: wrote {out_path} ({n_shared} shared observations)");
    Ok(())
}
