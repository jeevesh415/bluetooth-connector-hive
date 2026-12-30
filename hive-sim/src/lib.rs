//! Messy real-world multi-link wireless + Android OS simulator aligned to `coordinator-abi-v1`.
//!
//! Uses `hive_core::photon::compute_link_budget` for RF physics, 3-state Gilbert-Elliott
//! bursty Markov loss, AR(1) shadow fading, 2.4 GHz coexistence/microwave storms,
//! silent black holes (`reported_up = true` while physically dead), Doze/screen-off,
//! thermal throttling, bufferbloat, clock skew, and 10-65% missing/delayed/stale telemetry.
//!
//! Zero external dependencies; completely deterministic for fixed seeds.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;

use hive_core::photon::{compute_link_budget, Band};
use hive_core::policy::{
    encode_features, CoordinationAction, GlobalObservation, LinkObservation, SafetyShield,
    TelemetryFrame, INPUT_DIM, NUM_LINKS, OUTPUT_DIM,
};
use hive_core::scheduler::{HiveScheduler, LinkKind};

pub const TICK_MS: f32 = 500.0;

/// Deterministic SplitMix64 PRNG (no external crates required).
#[derive(Debug, Clone)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self {
            state: seed.wrapping_add(0x9E37_79B9_7F4A_7C15),
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_f32(&mut self) -> f32 {
        // Uniform in [0.0, 1.0)
        ((self.next_u64() >> 40) as f32) / ((1u64 << 24) as f32)
    }

    pub fn next_f64(&mut self) -> f64 {
        ((self.next_u64() >> 11) as f64) / ((1u64 << 53) as f64)
    }

    pub fn range_f32(&mut self, lo: f32, hi: f32) -> f32 {
        lo + (hi - lo) * self.next_f32()
    }

    pub fn gaussian(&mut self) -> f64 {
        let u1 = self.next_f64().max(1e-12);
        let u2 = self.next_f64();
        (-2.0 * u1.ln()).sqrt() * (2.0 * core::f64::consts::PI * u2).cos()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScenarioKind {
    Mixed,
    OodBlackhole,
    OodTelemetryDrop,
    OodThermalStorm,
    AdvHandoverFlap,
    AdvFalseOptimisticRssi,
    AdvClockJumpDrop,
}

impl ScenarioKind {
    pub fn name(self) -> &'static str {
        match self {
            ScenarioKind::Mixed => "mixed",
            ScenarioKind::OodBlackhole => "ood_blackhole",
            ScenarioKind::OodTelemetryDrop => "ood_telemetry_drop",
            ScenarioKind::OodThermalStorm => "ood_thermal_storm",
            ScenarioKind::AdvHandoverFlap => "adv_handover_flap",
            ScenarioKind::AdvFalseOptimisticRssi => "adv_false_rssi",
            ScenarioKind::AdvClockJumpDrop => "adv_clock_jump",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChannelState {
    Good,
    Congested,
    DeepFade,
}

#[derive(Debug, Clone)]
struct TrueLink {
    band: Band,
    channel: ChannelState,
    fade_db: f64,
    reported_up: bool,
    physically_alive: bool,
    blackhole_ticks_left: u32,
    outage_ticks_left: u32,
    queue_util: f32,
    failure_ewma: f32,
    time_since_ack_ms: f32,
    true_rtt_ms: f32,
    true_jitter_ms: f32,
    true_loss: f32,
    true_bw_bps: f32,
    true_rssi_dbm: f32,
    delayed_obs: VecDeque<LinkObservation>,
    last_seen_obs: LinkObservation,
}

impl TrueLink {
    fn new(idx: usize) -> Self {
        let band = match idx {
            0 => Band::BtClassic2400,
            1 => Band::Ble2400,
            2 => Band::Wifi5000,
            _ => Band::Wifi5000,
        };
        let init_obs = LinkObservation::unknown(idx != 3);
        Self {
            band,
            channel: ChannelState::Good,
            fade_db: 0.0,
            reported_up: idx != 3,
            physically_alive: idx != 3,
            blackhole_ticks_left: 0,
            outage_ticks_left: 0,
            queue_util: 0.1,
            failure_ewma: 0.0,
            time_since_ack_ms: 0.0,
            true_rtt_ms: 25.0,
            true_jitter_ms: 5.0,
            true_loss: 0.01,
            true_bw_bps: 1_000_000.0,
            true_rssi_dbm: -60.0,
            delayed_obs: VecDeque::new(),
            last_seen_obs: init_obs,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GroundTruthTick {
    pub alive: [bool; NUM_LINKS],
    pub bw_bps: [f32; NUM_LINKS],
    pub rtt_ms: [f32; NUM_LINKS],
    pub jitter_ms: [f32; NUM_LINKS],
    pub loss: [f32; NUM_LINKS],
    pub queue_util: [f32; NUM_LINKS],
    pub thermal_level: f32,
    pub video_active: bool,
    pub storm_active: bool,
}

pub struct WorldSim {
    pub scenario: ScenarioKind,
    rng: Rng,
    links: [TrueLink; NUM_LINKS],
    distance_m: f64,
    distance_vel: f64,
    storm_ticks_left: u32,
    screen_on: bool,
    battery_frac: f32,
    thermal_level: f32,
    video_active: bool,
    bulk_backlog: f32,
    control_urgency: f32,
    clock_skew_ms: f32,
    telemetry_drop_prob: f32,
    obs_delay_ticks: usize,
    tick: usize,
}

impl WorldSim {
    pub fn new(scenario: ScenarioKind, seed: u64) -> Self {
        let mut rng = Rng::new(seed);
        let (drop_lo, drop_hi, delay_max) = match scenario {
            ScenarioKind::Mixed => (0.10, 0.38, 2usize),
            ScenarioKind::OodBlackhole => (0.18, 0.42, 2usize),
            ScenarioKind::OodTelemetryDrop => (0.45, 0.65, 3usize),
            ScenarioKind::OodThermalStorm => (0.20, 0.45, 3usize),
            ScenarioKind::AdvHandoverFlap => (0.25, 0.50, 2usize),
            ScenarioKind::AdvFalseOptimisticRssi => (0.05, 0.25, 3usize),
            ScenarioKind::AdvClockJumpDrop => (0.65, 0.85, 4usize),
        };
        let obs_delay_ticks = (rng.next_u64() as usize) % (delay_max + 1);
        let mut sim = Self {
            scenario,
            rng,
            links: [
                TrueLink::new(0),
                TrueLink::new(1),
                TrueLink::new(2),
                TrueLink::new(3),
            ],
            distance_m: 1.5,
            distance_vel: 0.0,
            storm_ticks_left: 0,
            screen_on: true,
            battery_frac: 0.85,
            thermal_level: 0.15,
            video_active: true,
            bulk_backlog: 0.5,
            control_urgency: 0.5,
            clock_skew_ms: 0.0,
            telemetry_drop_prob: 0.2,
            obs_delay_ticks,
            tick: 0,
        };
        sim.telemetry_drop_prob = sim.rng.range_f32(drop_lo, drop_hi);
        sim.distance_m = sim.rng.range_f32(1.0, 6.0) as f64;
        sim.battery_frac = sim.rng.range_f32(0.25, 0.98);
        sim.thermal_level = match scenario {
            ScenarioKind::OodThermalStorm => sim.rng.range_f32(0.45, 0.80),
            _ => sim.rng.range_f32(0.05, 0.40),
        };
        sim.clock_skew_ms = match scenario {
            ScenarioKind::AdvClockJumpDrop => sim.rng.range_f32(-420.0, 420.0),
            _ => sim.rng.range_f32(-180.0, 180.0),
        };
        sim.links[3].reported_up = sim.rng.next_f32() < 0.7;
        sim.links[3].physically_alive = sim.links[3].reported_up;
        // Prime initial RF physics.
        sim.advance_physics();
        sim
    }

    fn advance_physics(&mut self) {
        // Random walk distance (indoor walking between 0.8 m and 24 m).
        self.distance_vel = 0.75 * self.distance_vel + 0.35 * self.rng.gaussian();
        let max_dist = match self.scenario {
            ScenarioKind::OodThermalStorm => 26.0,
            _ => 18.0,
        };
        self.distance_m = (self.distance_m + self.distance_vel).clamp(0.8, max_dist);

        // 2.4 GHz microwave / coexistence interference storm.
        if self.storm_ticks_left > 0 {
            self.storm_ticks_left -= 1;
        } else {
            let p_storm = match self.scenario {
                ScenarioKind::OodThermalStorm => 0.14,
                ScenarioKind::AdvClockJumpDrop => 0.18,
                _ => 0.04,
            };
            if self.rng.next_f32() < p_storm {
                self.storm_ticks_left = 6 + (self.rng.next_u64() as u32 % 12);
            }
        }
        let storm_active = self.storm_ticks_left > 0;

        // OS state transitions (screen Doze, battery drain, thermal build-up, workload bursts).
        if self.rng.next_f32() < 0.03 {
            self.screen_on = !self.screen_on;
        }
        if self.rng.next_f32() < 0.05 {
            self.video_active = !self.video_active;
        }
        self.bulk_backlog = (self.bulk_backlog + self.rng.range_f32(-0.18, 0.22)).clamp(0.0, 1.0);
        self.control_urgency = (0.65 * self.control_urgency + 0.35 * self.rng.next_f32()).clamp(0.0, 1.0);
        self.battery_frac = (self.battery_frac - if self.video_active { 0.0018 } else { 0.0005 }).max(0.05);
        let thermal_drift = match self.scenario {
            ScenarioKind::OodThermalStorm => 0.025 + if self.video_active { 0.025 } else { 0.0 },
            _ => if self.video_active && self.bulk_backlog > 0.5 { 0.015 } else { -0.010 },
        };
        self.thermal_level = (self.thermal_level + thermal_drift + self.rng.range_f32(-0.02, 0.02)).clamp(0.0, 1.0);
        let skew_step = match self.scenario {
            ScenarioKind::OodTelemetryDrop => 45.0,
            ScenarioKind::AdvClockJumpDrop => 220.0,
            _ => 12.0,
        };
        self.clock_skew_ms = (self.clock_skew_ms + self.rng.range_f32(-skew_step, skew_step)).clamp(-490.0, 490.0);

        let p_blackhole = match self.scenario {
            ScenarioKind::OodBlackhole => 0.09,
            ScenarioKind::OodThermalStorm => 0.05,
            ScenarioKind::AdvHandoverFlap => 0.22,
            ScenarioKind::AdvFalseOptimisticRssi => 0.16,
            ScenarioKind::AdvClockJumpDrop => 0.10,
            _ => 0.03,
        };

        for idx in 0..NUM_LINKS {
            let link = &mut self.links[idx];

            // Advance explicit outages and silent black holes.
            if link.outage_ticks_left > 0 {
                link.outage_ticks_left -= 1;
                link.reported_up = false;
                link.physically_alive = false;
                continue;
            }
            if link.blackhole_ticks_left > 0 {
                link.blackhole_ticks_left -= 1;
                link.reported_up = true; // Lies to OS! Still looks "connected".
                link.physically_alive = false;
                if link.blackhole_ticks_left == 0 {
                    // Recover or drop cleanly afterwards.
                    if self.rng.next_f32() < 0.35 {
                        link.outage_ticks_left = 2 + (self.rng.next_u64() as u32 % 4);
                        link.reported_up = false;
                    } else {
                        link.physically_alive = true;
                    }
                }
                continue;
            }

            // Trigger new silent black hole (more common on Wi-Fi Direct / Aware handovers).
            let bh_mult = match idx {
                0 => 0.35, // BT Classic tends to stay alive as control fallback.
                1 => 0.65,
                2 => 1.25,
                _ => 1.40,
            };
            if self.rng.next_f32() < p_blackhole * bh_mult {
                link.blackhole_ticks_left = match self.scenario {
                    ScenarioKind::AdvHandoverFlap => 2 + (self.rng.next_u64() as u32 % 4),
                    _ => 5 + (self.rng.next_u64() as u32 % 10),
                };
                link.reported_up = true;
                link.physically_alive = false;
                continue;
            }

            // Occasional explicit disconnect (OS reports up = false).
            if self.rng.next_f32() < if idx == 3 { 0.04 } else { 0.015 } {
                link.outage_ticks_left = 2 + (self.rng.next_u64() as u32 % 5);
                link.reported_up = false;
                link.physically_alive = false;
                continue;
            }

            link.reported_up = true;
            link.physically_alive = true;

            // 3-state Gilbert-Elliott Markov transition.
            let u = self.rng.next_f32();
            link.channel = match link.channel {
                ChannelState::Good => {
                    if u < 0.06 {
                        ChannelState::Congested
                    } else if u < 0.08 {
                        ChannelState::DeepFade
                    } else {
                        ChannelState::Good
                    }
                }
                ChannelState::Congested => {
                    if u < 0.25 {
                        ChannelState::Good
                    } else if u < 0.33 {
                        ChannelState::DeepFade
                    } else {
                        ChannelState::Congested
                    }
                }
                ChannelState::DeepFade => {
                    if u < 0.30 {
                        ChannelState::Congested
                    } else if u < 0.45 {
                        ChannelState::Good
                    } else {
                        ChannelState::DeepFade
                    }
                }
            };

            // AR(1) shadow fading (dB) correlated over time.
            link.fade_db = (0.78 * link.fade_db + 3.2 * self.rng.gaussian()).clamp(-4.0, 26.0);

            let storm_penalty_db = if storm_active && idx <= 1 {
                14.0
            } else if storm_active {
                3.5
            } else {
                0.0
            };
            let state_loss_db = match link.channel {
                ChannelState::Good => 0.0,
                ChannelState::Congested => 5.5,
                ChannelState::DeepFade => 15.0,
            };
            let excess_loss = (link.band.default_excess_loss_db()
                + link.fade_db.max(0.0)
                + storm_penalty_db
                + state_loss_db)
                .max(0.0);
            let lb = compute_link_budget(link.band, self.distance_m, Some(excess_loss));

            // Thermal + Doze screen-off scaling.
            let thermal_scale = 1.0 - 0.55 * (self.thermal_level - 0.45).max(0.0) / 0.55;
            let doze_scale = if self.screen_on || idx == 0 { 1.0 } else { 0.65 };

            // Realistic MAC-level caps & bufferbloat.
            let base_rtt = match idx {
                0 => 32.0,
                1 => 24.0,
                2 => 9.0,
                _ => 13.0,
            };
            let state_rtt = match link.channel {
                ChannelState::Good => 0.0,
                ChannelState::Congested => 55.0 + 45.0 * self.bulk_backlog,
                ChannelState::DeepFade => 165.0 + 80.0 * self.bulk_backlog,
            };
            let storm_rtt = if storm_active && idx <= 1 { 70.0 } else { 0.0 };
            link.true_rtt_ms = (base_rtt + state_rtt + storm_rtt + self.rng.range_f32(0.0, 14.0))
                .clamp(2.0, 490.0);
            link.true_jitter_ms = match link.channel {
                ChannelState::Good => self.rng.range_f32(1.5, 12.0),
                ChannelState::Congested => self.rng.range_f32(18.0, 65.0),
                ChannelState::DeepFade => self.rng.range_f32(45.0, 140.0),
            };
            let base_loss = match link.channel {
                ChannelState::Good => 0.008,
                ChannelState::Congested => 0.08,
                ChannelState::DeepFade => 0.28,
            };
            let storm_loss = if storm_active && idx <= 1 { 0.16 } else { 0.0 };
            let snr_loss = if lb.snr_db < 8.0 { 0.20 } else { 0.0 };
            link.true_loss = (base_loss + storm_loss + snr_loss + self.rng.range_f32(0.0, 0.03))
                .clamp(0.0, 0.65);

            // Convert link budget bits/sec -> bytes/sec for ABI consistency.
            let raw_bytes_per_sec = (lb.practical_goodput_bps / 8.0) as f32;
            let state_bw_scale = match link.channel {
                ChannelState::Good => 0.90,
                ChannelState::Congested => 0.45,
                ChannelState::DeepFade => 0.18,
            };
            link.true_bw_bps = (raw_bytes_per_sec * state_bw_scale * thermal_scale * doze_scale)
                .max(if lb.viable { 12_000.0 } else { 0.0 });
            link.true_rssi_dbm = (lb.rx_power_dbm as f32).clamp(-105.0, -30.0);
            link.queue_util = (0.15
                + 0.55 * self.bulk_backlog
                + match link.channel {
                    ChannelState::Good => 0.0,
                    ChannelState::Congested => 0.25,
                    ChannelState::DeepFade => 0.40,
                }
                + self.rng.range_f32(-0.08, 0.08))
                .clamp(0.0, 1.0);
        }
    }

    pub fn ground_truth(&self) -> GroundTruthTick {
        let mut alive = [false; NUM_LINKS];
        let mut bw_bps = [0.0; NUM_LINKS];
        let mut rtt_ms = [0.0; NUM_LINKS];
        let mut jitter_ms = [0.0; NUM_LINKS];
        let mut loss = [0.0; NUM_LINKS];
        let mut queue_util = [0.0; NUM_LINKS];
        for i in 0..NUM_LINKS {
            let l = &self.links[i];
            alive[i] = l.physically_alive;
            bw_bps[i] = if l.physically_alive { l.true_bw_bps } else { 0.0 };
            rtt_ms[i] = if l.physically_alive { l.true_rtt_ms } else { 1500.0 };
            jitter_ms[i] = if l.physically_alive { l.true_jitter_ms } else { 200.0 };
            loss[i] = if l.physically_alive { l.true_loss } else { 1.0 };
            queue_util[i] = if l.physically_alive { l.queue_util } else { 1.0 };
        }
        GroundTruthTick {
            alive,
            bw_bps,
            rtt_ms,
            jitter_ms,
            loss,
            queue_util,
            thermal_level: self.thermal_level,
            video_active: self.video_active,
            storm_active: self.storm_ticks_left > 0,
        }
    }

    /// Build the messy, partially missing, possibly delayed observation visible to a coordinator.
    pub fn observe(&mut self) -> TelemetryFrame {
        let mut obs_links = [LinkObservation::unknown(false); NUM_LINKS];
        let mut missing_slots = 0usize;
        let total_slots = NUM_LINKS * 6;

        for idx in 0..NUM_LINKS {
            let link = &mut self.links[idx];
            let p_drop = self.telemetry_drop_prob;
            let opt = |val: f32, rng: &mut Rng, p: f32| -> Option<f32> {
                if !link.reported_up || rng.next_f32() < p {
                    None
                } else {
                    Some(val)
                }
            };
            // On silent black holes, OS may still cache stale optimistic RTT/RSSI while ACKs stop!
            let raw_obs = if link.reported_up && !link.physically_alive {
                if self.scenario == ScenarioKind::AdvFalseOptimisticRssi {
                    LinkObservation {
                        reported_up: true,
                        rtt_ms: Some(9.0),
                        jitter_ms: Some(2.0),
                        loss_rate: Some(0.005),
                        throughput_bps: Some(30_000_000.0),
                        rssi_dbm: Some(-42.0),
                        queue_util: Some(0.05),
                        failure_ewma: link.failure_ewma,
                        time_since_ack_ms: link.time_since_ack_ms,
                    }
                } else {
                    LinkObservation {
                        reported_up: true,
                        rtt_ms: opt(link.true_rtt_ms, &mut self.rng, p_drop.max(0.35)),
                        jitter_ms: opt(link.true_jitter_ms, &mut self.rng, p_drop.max(0.4)),
                        loss_rate: opt(0.05, &mut self.rng, p_drop.max(0.55)), // Stale optimistic cache
                        throughput_bps: opt(link.true_bw_bps * 0.6, &mut self.rng, p_drop.max(0.45)),
                        rssi_dbm: opt(link.true_rssi_dbm, &mut self.rng, p_drop),
                        queue_util: opt(link.queue_util, &mut self.rng, p_drop),
                        failure_ewma: link.failure_ewma,
                        time_since_ack_ms: link.time_since_ack_ms,
                    }
                }
            } else {
                LinkObservation {
                    reported_up: link.reported_up,
                    rtt_ms: opt(link.true_rtt_ms + self.rng.range_f32(-4.0, 4.0), &mut self.rng, p_drop),
                    jitter_ms: opt(link.true_jitter_ms, &mut self.rng, p_drop),
                    loss_rate: opt(link.true_loss, &mut self.rng, p_drop),
                    throughput_bps: opt(link.true_bw_bps * self.rng.range_f32(0.88, 1.12), &mut self.rng, p_drop),
                    rssi_dbm: opt(link.true_rssi_dbm + self.rng.range_f32(-3.0, 3.0), &mut self.rng, p_drop),
                    queue_util: opt(link.queue_util, &mut self.rng, p_drop),
                    failure_ewma: link.failure_ewma,
                    time_since_ack_ms: link.time_since_ack_ms,
                }
            };

            link.delayed_obs.push_back(raw_obs);
            let mut emitted = if link.delayed_obs.len() > self.obs_delay_ticks {
                link.delayed_obs.pop_front().unwrap()
            } else {
                link.last_seen_obs
            };
            // Current health/ACK timers reflect live socket timers, not delayed radio telemetry.
            emitted.reported_up = link.reported_up;
            emitted.failure_ewma = link.failure_ewma;
            emitted.time_since_ack_ms = link.time_since_ack_ms;
            link.last_seen_obs = emitted;

            if emitted.rtt_ms.is_none() { missing_slots += 1; }
            if emitted.jitter_ms.is_none() { missing_slots += 1; }
            if emitted.loss_rate.is_none() { missing_slots += 1; }
            if emitted.throughput_bps.is_none() { missing_slots += 1; }
            if emitted.rssi_dbm.is_none() { missing_slots += 1; }
            if emitted.queue_util.is_none() { missing_slots += 1; }
            obs_links[idx] = emitted;
        }

        TelemetryFrame {
            links: obs_links,
            global: GlobalObservation {
                screen_on: self.screen_on,
                battery_frac: self.battery_frac,
                thermal_level: self.thermal_level,
                video_active: self.video_active,
                bulk_backlog_norm: self.bulk_backlog,
                control_urgency: self.control_urgency,
                missing_telemetry_frac: missing_slots as f32 / total_slots as f32,
                clock_skew_ms: self.clock_skew_ms,
            },
        }
    }

    /// Apply `action`, score real closed-loop outcome, update socket ACK/failure feedback, and step physics.
    pub fn step_env(&mut self, action: &CoordinationAction) -> StepOutcome {
        let mut delivered_bytes_per_sec = 0.0f64;
        let mut blackhole_stall = false;

        for i in 0..NUM_LINKS {
            let link = &mut self.links[i];
            let w = action.bulk_weights[i];
            let used_bulk = w > 0.20;
            let used_ctrl = action.control_path == i;

            if link.physically_alive {
                // Model windowing gain and loss overhead (FEC boost rescues bursty loss).
                let effective_loss = (link.true_loss * (1.0 - 0.85 * action.fec_boost)).clamp(0.0, 0.9);
                let bdp_factor = (0.65 + 0.35 * (action.window_multiplier / 1.5).clamp(0.3, 1.3))
                    .clamp(0.5, 1.15);
                let queue_penalty = 1.0 - 0.25 * link.queue_util * (action.window_multiplier - 1.0).max(0.0);
                let rate = (link.true_bw_bps as f64)
                    * (1.0 - effective_loss as f64)
                    * (bdp_factor * queue_penalty) as f64;
                delivered_bytes_per_sec += (w as f64) * rate.max(0.0);

                if used_bulk || used_ctrl || action.probe_rate > 0.35 {
                    let pkt_loss = link.true_loss * (1.0 - 0.6 * action.fec_boost);
                    if self.rng.next_f32() < pkt_loss {
                        link.failure_ewma = (0.25 + 0.75 * link.failure_ewma).clamp(0.0, 1.0);
                        link.time_since_ack_ms += TICK_MS * 0.5;
                    } else {
                        link.failure_ewma *= 0.65;
                        link.time_since_ack_ms = 0.0;
                    }
                } else {
                    link.failure_ewma *= 0.85;
                }
            } else {
                // Silently dead or disconnected link: ACKs stop, failure EWMA climbs if traffic or probes hit it.
                if used_bulk || used_ctrl {
                    blackhole_stall = true;
                    link.failure_ewma = (0.35 + 0.65 * link.failure_ewma).clamp(0.0, 1.0);
                } else if action.probe_rate > 0.4 {
                    link.failure_ewma = (0.20 + 0.80 * link.failure_ewma).clamp(0.0, 1.0);
                }
                link.time_since_ack_ms += TICK_MS;
            }
        }

        let ctrl = &self.links[action.control_path.min(NUM_LINKS - 1)];
        let ctrl_effective_loss = (ctrl.true_loss * (1.0 - 0.7 * action.fec_boost)).clamp(0.0, 0.95);
        let ctrl_success = ctrl.physically_alive && self.rng.next_f32() >= ctrl_effective_loss;
        let ctrl_latency_ms = if ctrl_success {
            ctrl.true_rtt_ms + 0.5 * ctrl.true_jitter_ms + 25.0 * ctrl.queue_util
        } else {
            1500.0
        };
        let thermal_violation =
            self.thermal_level >= 0.70 && self.video_active && action.video_bitrate_scale > 0.65;

        let outcome = StepOutcome {
            delivered_mbps: delivered_bytes_per_sec * 8.0 / 1_000_000.0,
            ctrl_success,
            ctrl_latency_ms,
            blackhole_stall,
            thermal_violation,
            shield_intervened: action.shield_intervened,
        };

        self.tick += 1;
        self.advance_physics();
        outcome
    }

    pub fn link_kind(idx: usize) -> LinkKind {
        match idx {
            0 => LinkKind::BluetoothControl,
            1 => LinkKind::BluetoothL2cap,
            2 => LinkKind::WifiDirect,
            _ => LinkKind::WifiAware,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StepOutcome {
    pub delivered_mbps: f64,
    pub ctrl_success: bool,
    pub ctrl_latency_ms: f32,
    pub blackhole_stall: bool,
    pub thermal_violation: bool,
    pub shield_intervened: bool,
}

#[derive(Debug, Clone)]
pub struct PolicyMetrics {
    pub policy: &'static str,
    pub suite: &'static str,
    pub steps: usize,
    pub mean_goodput_mbps: f64,
    pub ctrl_success_pct: f64,
    pub p95_ctrl_latency_ms: f32,
    pub blackhole_stall_pct: f64,
    pub thermal_violation_pct: f64,
    pub shield_interventions: usize,
}

pub trait SimPolicy {
    fn name(&self) -> &'static str;
    fn reset(&mut self);
    fn act(&mut self, frame: &TelemetryFrame, gt: &GroundTruthTick) -> CoordinationAction;
    fn observe_feedback(&mut self, _gt: &GroundTruthTick, _action: &CoordinationAction, _outcome: &StepOutcome) {}
}

/// Baseline 1: Naive policy always picks Wi-Fi Direct when `reported_up` (no SafetyShield).
pub struct StaticWifiFirst;

impl SimPolicy for StaticWifiFirst {
    fn name(&self) -> &'static str { "StaticWifiFirst" }
    fn reset(&mut self) {}
    fn act(&mut self, frame: &TelemetryFrame, _gt: &GroundTruthTick) -> CoordinationAction {
        let pick = if frame.links[2].reported_up {
            2
        } else if frame.links[3].reported_up {
            3
        } else {
            0
        };
        let mut w = [0.0f32; NUM_LINKS];
        w[pick] = 1.0;
        CoordinationAction {
            bulk_weights: w,
            control_path: pick,
            control_probs: w,
            window_multiplier: 1.0,
            fec_boost: 0.0,
            video_bitrate_scale: 1.0,
            probe_rate: 0.1,
            shield_intervened: false,
        }
    }
}

/// Baseline 2: Exact Rust mirror of `HeuristicCoordinatorPolicy.java` behind `SafetyShield`.
pub struct HeuristicV1;

impl SimPolicy for HeuristicV1 {
    fn name(&self) -> &'static str { "HeuristicV1" }
    fn reset(&mut self) {}
    fn act(&mut self, frame: &TelemetryFrame, _gt: &GroundTruthTick) -> CoordinationAction {
        const PRIOR_BULK: [f32; NUM_LINKS] = [-1.0, 0.2, 2.2, 1.8];
        const PRIOR_CTRL: [f32; NUM_LINKS] = [1.5, 0.8, 1.2, 0.5];
        let mut raw = [0.0f32; OUTPUT_DIM];
        let mut max_loss = 0.0f32;
        let mut any_high_risk = false;

        for i in 0..NUM_LINKS {
            let obs = &frame.links[i];
            if !obs.reported_up || obs.failure_ewma >= 0.98 || obs.time_since_ack_ms >= 3500.0 {
                any_high_risk = true;
                raw[i] = -12.0;
                raw[4 + i] = -12.0;
                continue;
            }
            let rate_score = obs
                .throughput_bps
                .filter(|v| v.is_finite() && *v > 0.0)
                .map(|v| (v + 1.0).ln() * 0.65)
                .unwrap_or(PRIOR_BULK[i]);
            let rtt_ms = obs.rtt_ms.unwrap_or(50.0);
            let loss = obs.loss_rate.unwrap_or(0.02);
            max_loss = max_loss.max(loss);
            let q_util = obs.queue_util.unwrap_or(0.0);
            let fail_penalty = 3.5 * obs.failure_ewma + if obs.time_since_ack_ms >= 1000.0 { 6.0 } else { 0.0 };
            if obs.failure_ewma > 0.35 || obs.time_since_ack_ms >= 1000.0 {
                any_high_risk = true;
            }
            raw[i] = rate_score - 0.01 * rtt_ms - 3.5 * loss - fail_penalty;
            raw[4 + i] = PRIOR_CTRL[i] - 0.03 * rtt_ms - 2.0 * q_util - 4.0 * loss - fail_penalty;
        }
        raw[8] = if any_high_risk { -0.8 } else { 0.0 };
        raw[9] = if max_loss > 0.08 { 1.5 } else { -2.2 };
        raw[10] = if frame.global.thermal_level > 0.6 { 0.0 } else { 2.5 };
        raw[11] = if any_high_risk { 2.0 } else { -2.0 };
        SafetyShield::apply(&raw, frame)
    }
}

/// Exact Rust mirror of `HeuristicCoordinatorPolicy.java` v2 (aligned scale, fast blackhole demotion, hysteresis).
pub struct HeuristicV2 {
    last_ctrl: usize,
}

impl HeuristicV2 {
    pub fn new() -> Self {
        Self { last_ctrl: 0 }
    }
}

impl Default for HeuristicV2 {
    fn default() -> Self {
        Self::new()
    }
}

impl SimPolicy for HeuristicV2 {
    fn name(&self) -> &'static str { "HeuristicV2" }
    fn reset(&mut self) {
        self.last_ctrl = 0;
    }
    fn act(&mut self, frame: &TelemetryFrame, _gt: &GroundTruthTick) -> CoordinationAction {
        const PRIOR_BULK: [f32; NUM_LINKS] = [2.6, 3.1, 7.2, 6.8];
        const PRIOR_CTRL: [f32; NUM_LINKS] = [1.5, 0.8, 1.3, 0.7];
        let mut raw = [0.0f32; OUTPUT_DIM];
        let mut max_loss = 0.0f32;
        let mut any_high_risk = false;

        for i in 0..NUM_LINKS {
            let obs = &frame.links[i];
            if !obs.reported_up
                || !obs.failure_ewma.is_finite()
                || obs.failure_ewma >= 0.98
                || !obs.time_since_ack_ms.is_finite()
                || obs.time_since_ack_ms >= 3500.0
            {
                any_high_risk = true;
                raw[i] = -12.0;
                raw[4 + i] = -12.0;
                continue;
            }
            let fast_bh = obs.time_since_ack_ms >= 500.0 && obs.failure_ewma >= 0.35;
            let fresh = obs.time_since_ack_ms < 1000.0 && obs.failure_ewma < 0.55 && !fast_bh;
            let loss = obs.loss_rate.filter(|v| v.is_finite()).map(|v| v.clamp(0.0, 1.0)).unwrap_or(0.02);
            max_loss = max_loss.max(loss);

            if !fresh {
                any_high_risk = true;
                let demote = -10.5 - 2.0 * obs.failure_ewma - 0.001 * obs.time_since_ack_ms.clamp(0.0, 3500.0);
                raw[i] = demote;
                raw[4 + i] = demote;
                continue;
            }

            let rate_score = obs
                .throughput_bps
                .filter(|v| v.is_finite() && *v > 0.0)
                .map(|v| ((v.max(1.0).log10() - 4.0) * 2.2).clamp(0.0, 11.0))
                .unwrap_or(PRIOR_BULK[i]);
            let rtt_ms = obs.rtt_ms.filter(|v| v.is_finite()).map(|v| v.clamp(0.0, 1000.0)).unwrap_or(50.0);
            let q_util = obs.queue_util.filter(|v| v.is_finite()).map(|v| v.clamp(0.0, 1.0)).unwrap_or(0.0);
            if obs.failure_ewma > 0.35 {
                any_high_risk = true;
            }
            let fail_pen = 4.5 * obs.failure_ewma;
            let hyst = if i == self.last_ctrl && obs.time_since_ack_ms < 500.0 && obs.failure_ewma <= 0.25 {
                0.85
            } else {
                0.0
            };
            raw[i] = rate_score - 0.008 * rtt_ms - 3.5 * loss - fail_pen;
            raw[4 + i] = PRIOR_CTRL[i] - 0.03 * rtt_ms - 2.0 * q_util - 4.0 * loss - fail_pen + hyst;
        }
        let therm = if frame.global.thermal_level.is_finite() { frame.global.thermal_level } else { 0.0 };
        raw[8] = if any_high_risk { -0.8 } else { 0.6 };
        raw[9] = if max_loss > 0.08 { 1.6 } else { -2.2 };
        raw[10] = if therm >= 0.62 { -0.5 } else { 2.5 };
        raw[11] = if any_high_risk { 2.0 } else { -2.0 };
        let act = SafetyShield::apply(&raw, frame);
        self.last_ctrl = act.control_path;
        act
    }
}

/// Baseline 3: Production `hive_core::scheduler::HiveScheduler` behind `SafetyShield`.
pub struct HiveSchedulerPolicy {
    sched: HiveScheduler,
}

impl HiveSchedulerPolicy {
    pub fn new() -> Self {
        Self { sched: HiveScheduler::new() }
    }
}

impl Default for HiveSchedulerPolicy {
    fn default() -> Self {
        Self::new()
    }
}

impl SimPolicy for HiveSchedulerPolicy {
    fn name(&self) -> &'static str { "HiveScheduler" }
    fn reset(&mut self) {
        self.sched = HiveScheduler::new();
    }
    fn act(&mut self, frame: &TelemetryFrame, _gt: &GroundTruthTick) -> CoordinationAction {
        let ids = ["bt0", "l2cap1", "wfd2", "aware3"];
        for i in 0..NUM_LINKS {
            let obs = &frame.links[i];
            let kind = WorldSim::link_kind(i);
            let live = obs.reported_up && obs.failure_ewma < 0.98 && obs.time_since_ack_ms < 3500.0;
            self.sched.upsert_path(ids[i], kind);
            self.sched.set_active(ids[i], live);
            if live {
                let fresh = obs.time_since_ack_ms < 500.0 && obs.failure_ewma <= 0.35;
                if fresh {
                    if let (Some(bps), Some(rtt)) = (obs.throughput_bps, obs.rtt_ms) {
                        self.sched.observe(ids[i], kind, bps as f64, rtt as f64);
                    } else if let Some(rtt) = obs.rtt_ms {
                        self.sched.observe(ids[i], kind, f64::NAN, rtt as f64);
                    }
                } else {
                    self.sched.observe_failure(ids[i]);
                }
                if obs.time_since_ack_ms >= 1000.0 || obs.failure_ewma > 0.35 {
                    self.sched.set_active(ids[i], false);
                }
            } else {
                self.sched.observe_failure(ids[i]);
            }
        }
        let alloc = self.sched.allocate(1_048_576, 1, 8);
        let best_ctrl = self.sched.best_control_path().map(|p| p.id.as_str());
        let mut raw = [-10.0f32; OUTPUT_DIM];
        for a in alloc {
            if let Some(idx) = ids.iter().position(|&id| id == a.path_id) {
                raw[idx] = (a.fraction as f32).max(1e-4).ln();
                raw[4 + idx] = if best_ctrl == Some(a.path_id.as_str()) { 4.0 } else { -2.0 };
            }
        }
        raw[8] = 0.2;
        raw[9] = if frame.links.iter().any(|l| l.loss_rate.unwrap_or(0.0) > 0.08) { 1.4 } else { -2.0 };
        raw[10] = if frame.global.thermal_level > 0.65 { -0.5 } else { 2.0 };
        raw[11] = 0.8;
        SafetyShield::apply(&raw, frame)
    }
}

/// Privileged ground-truth teacher ceiling (used ONLY for benchmarking ceiling and generating training targets).
pub struct OracleTeacher;

impl OracleTeacher {
    pub fn raw_logits(gt: &GroundTruthTick) -> [f32; OUTPUT_DIM] {
        let mut raw = [-12.0f32; OUTPUT_DIM];
        let mut max_loss = 0.0f32;
        let mut best_bulk_idx = 0usize;
        let mut best_bulk_score = -1.0f32;
        let mut best_ctrl_idx = 0usize;
        let mut best_ctrl_score = f32::NEG_INFINITY;
        for i in 0..NUM_LINKS {
            if !gt.alive[i] {
                continue;
            }
            max_loss = max_loss.max(gt.loss[i]);
            let eff_bw = gt.bw_bps[i] * (1.0 - gt.loss[i]).max(0.05);
            if eff_bw > best_bulk_score {
                best_bulk_score = eff_bw;
                best_bulk_idx = i;
            }
            let ctrl_score = -(0.04 * gt.rtt_ms[i] + 0.02 * gt.jitter_ms[i] + 6.0 * gt.loss[i] + 2.0 * gt.queue_util[i]);
            if ctrl_score > best_ctrl_score {
                best_ctrl_score = ctrl_score;
                best_ctrl_idx = i;
            }
            raw[i] = ((eff_bw / 1_000_000.0) + 0.01).ln() * 2.5 - 0.004 * gt.rtt_ms[i];
            raw[4 + i] = 8.0 + ctrl_score;
        }
        if gt.alive[best_bulk_idx] {
            raw[best_bulk_idx] = 8.0;
        }
        if gt.alive[best_ctrl_idx] {
            raw[4 + best_ctrl_idx] = 10.0;
        }
        raw[8] = if max_loss > 0.15 { -0.6 } else { 1.6 };
        raw[9] = if max_loss > 0.05 { 2.4 } else { -2.4 };
        raw[10] = if gt.thermal_level >= 0.65 { -1.5 } else { 2.6 };
        raw[11] = if gt.alive.iter().any(|&a| !a) { 1.8 } else { -1.5 };
        raw
    }
}

impl SimPolicy for OracleTeacher {
    fn name(&self) -> &'static str { "OracleTeacher*" }
    fn reset(&mut self) {}
    fn act(&mut self, _frame: &TelemetryFrame, gt: &GroundTruthTick) -> CoordinationAction {
        let raw = Self::raw_logits(gt);
        // Oracle respects true physical liveness directly.
        let mut fake_live = [LinkObservation::unknown(false); NUM_LINKS];
        for i in 0..NUM_LINKS {
            fake_live[i].reported_up = gt.alive[i];
        }
        let oracle_frame = TelemetryFrame {
            links: fake_live,
            global: GlobalObservation {
                screen_on: true,
                battery_frac: 1.0,
                thermal_level: gt.thermal_level,
                video_active: gt.video_active,
                bulk_backlog_norm: 0.5,
                control_urgency: 0.5,
                missing_telemetry_frac: 0.0,
                clock_skew_ms: 0.0,
            },
        };
        SafetyShield::apply(&raw, &oracle_frame)
    }
}

pub fn evaluate_suite<P: SimPolicy>(
    suite_name: &'static str,
    scenario: ScenarioKind,
    episodes: usize,
    ticks_per_episode: usize,
    base_seed: u64,
    policy: &mut P,
) -> PolicyMetrics {
    let mut goodput_sum = 0.0;
    let mut ctrl_ok = 0usize;
    let mut stalls = 0usize;
    let mut therm_viol = 0usize;
    let mut shield_hits = 0usize;
    let mut latencies = Vec::with_capacity(episodes * ticks_per_episode);

    for ep in 0..episodes {
        let mut sim = WorldSim::new(scenario, base_seed.wrapping_add((ep as u64) * 7919));
        policy.reset();
        for _ in 0..ticks_per_episode {
            let gt = sim.ground_truth();
            let obs = sim.observe();
            let action = policy.act(&obs, &gt);
            let outcome = sim.step_env(&action);
            policy.observe_feedback(&gt, &action, &outcome);

            goodput_sum += outcome.delivered_mbps;
            if outcome.ctrl_success { ctrl_ok += 1; }
            if outcome.blackhole_stall { stalls += 1; }
            if outcome.thermal_violation { therm_viol += 1; }
            if outcome.shield_intervened { shield_hits += 1; }
            latencies.push(outcome.ctrl_latency_ms);
        }
    }

    let steps = (episodes * ticks_per_episode).max(1);
    latencies.sort_by(|a, b| a.total_cmp(b));
    let p95_idx = ((latencies.len() * 95) / 100).min(latencies.len().saturating_sub(1));

    PolicyMetrics {
        policy: policy.name(),
        suite: suite_name,
        steps,
        mean_goodput_mbps: goodput_sum / steps as f64,
        ctrl_success_pct: (ctrl_ok as f64 * 100.0) / steps as f64,
        p95_ctrl_latency_ms: latencies.get(p95_idx).copied().unwrap_or(0.0),
        blackhole_stall_pct: (stalls as f64 * 100.0) / steps as f64,
        thermal_violation_pct: (therm_viol as f64 * 100.0) / steps as f64,
        shield_interventions: shield_hits,
    }
}

/// Export disjoint JSONL dataset shard matching `coordinator-abi-v1` (44 features -> 12 oracle target logits).
pub fn export_shard_jsonl(
    path: &Path,
    suite_name: &str,
    scenario: ScenarioKind,
    episodes: usize,
    ticks_per_episode: usize,
    base_seed: u64,
) -> io::Result<usize> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut writer = BufWriter::new(File::create(path)?);
    let mut rows = 0usize;
    let mut behavior = HeuristicV1;

    for ep in 0..episodes {
        let mut sim = WorldSim::new(scenario, base_seed.wrapping_add((ep as u64) * 7919));
        behavior.reset();
        for t in 0..ticks_per_episode {
            let gt = sim.ground_truth();
            let obs = sim.observe();
            let x: [f32; INPUT_DIM] = encode_features(&obs);
            let y: [f32; OUTPUT_DIM] = OracleTeacher::raw_logits(&gt);
            let action = behavior.act(&obs, &gt);
            let out = sim.step_env(&action);

            let escaped_suite = suite_name
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
                .replace('\t', "\\t");
            write!(
                writer,
                "{{\"suite\":\"{escaped_suite}\",\"ep\":{ep},\"t\":{t},\"alive\":[{},{},{},{}],\"x\":[",
                gt.alive[0], gt.alive[1], gt.alive[2], gt.alive[3]
            )?;
            for (i, v) in x.iter().enumerate() {
                if i > 0 { write!(writer, ",")?; }
                write!(writer, "{v:.5}")?;
            }
            write!(writer, "],\"y\":[")?;
            for (i, v) in y.iter().enumerate() {
                if i > 0 { write!(writer, ",")?; }
                write!(writer, "{v:.5}")?;
            }
            writeln!(
                writer,
                "],\"mbps\":{:.3},\"stall\":{},\"therm_viol\":{}}}",
                out.delivered_mbps, out.blackhole_stall, out.thermal_violation
            )?;
            rows += 1;
        }
    }
    writer.flush()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simulator_is_deterministic_for_fixed_seed() {
        let mut a = HeuristicV1;
        let mut b = HeuristicV1;
        let ma = evaluate_suite("test", ScenarioKind::Mixed, 8, 60, 42, &mut a);
        let mb = evaluate_suite("test", ScenarioKind::Mixed, 8, 60, 42, &mut b);
        assert!((ma.mean_goodput_mbps - mb.mean_goodput_mbps).abs() < 1e-9);
        assert_eq!(ma.shield_interventions, mb.shield_interventions);
    }

    #[test]
    fn ood_telemetry_drop_has_high_missingness_and_blackholes_occur() {
        let mut sim = WorldSim::new(ScenarioKind::OodBlackhole, 12345);
        let mut saw_blackhole = false;
        let mut max_missing = 0.0f32;
        let mut p = HeuristicV1;
        for _ in 0..300 {
            let gt = sim.ground_truth();
            let obs = sim.observe();
            max_missing = max_missing.max(obs.global.missing_telemetry_frac);
            for i in 0..NUM_LINKS {
                if obs.links[i].reported_up && !gt.alive[i] {
                    saw_blackhole = true;
                }
            }
            let act = p.act(&obs, &gt);
            let _ = sim.step_env(&act);
        }
        assert!(saw_blackhole, "expected at least one silent black hole");
        assert!(max_missing > 0.25, "expected missing telemetry, got {max_missing}");
    }

    #[test]
    fn heuristic_and_scheduler_beat_static_on_blackhole_suite() {
        let mut naive = StaticWifiFirst;
        let mut heur = HeuristicV1;
        let mut sched = HiveSchedulerPolicy::new();
        let mn = evaluate_suite("ood_blackhole", ScenarioKind::OodBlackhole, 20, 80, 9001, &mut naive);
        let mh = evaluate_suite("ood_blackhole", ScenarioKind::OodBlackhole, 20, 80, 9001, &mut heur);
        let ms = evaluate_suite("ood_blackhole", ScenarioKind::OodBlackhole, 20, 80, 9001, &mut sched);
        assert!(
            mh.blackhole_stall_pct < mn.blackhole_stall_pct,
            "HeuristicV1 stall {} should beat StaticWifiFirst {}",
            mh.blackhole_stall_pct, mn.blackhole_stall_pct
        );
        assert!(
            ms.blackhole_stall_pct < mn.blackhole_stall_pct,
            "HiveScheduler stall {} should beat StaticWifiFirst {}",
            ms.blackhole_stall_pct, mn.blackhole_stall_pct
        );
        assert!(mh.ctrl_success_pct > mn.ctrl_success_pct);
    }

    #[test]
    fn adversarial_suites_verify_safety_and_beat_static_control() {
        let cases = [
            ("adv_handover_flap", ScenarioKind::AdvHandoverFlap, 500_000u64),
            ("adv_false_rssi", ScenarioKind::AdvFalseOptimisticRssi, 600_000u64),
            ("adv_clock_jump", ScenarioKind::AdvClockJumpDrop, 700_000u64),
        ];
        for (name, kind, seed) in cases {
            let mut naive = StaticWifiFirst;
            let mut heur = HeuristicV1;
            let mut sched = HiveSchedulerPolicy::new();
            let mn = evaluate_suite(name, kind, 20, 80, seed, &mut naive);
            let mh = evaluate_suite(name, kind, 20, 80, seed, &mut heur);
            let ms = evaluate_suite(name, kind, 20, 80, seed, &mut sched);
            assert!(
                mh.ctrl_success_pct > mn.ctrl_success_pct,
                "{name}: HeuristicV1 ctrl {} should beat StaticWifiFirst {}",
                mh.ctrl_success_pct, mn.ctrl_success_pct
            );
            assert!(
                ms.ctrl_success_pct > mn.ctrl_success_pct,
                "{name}: HiveScheduler ctrl {} should beat StaticWifiFirst {}",
                ms.ctrl_success_pct, mn.ctrl_success_pct
            );
            assert!(
                ms.blackhole_stall_pct < mn.blackhole_stall_pct,
                "{name}: HiveScheduler stall {} should beat StaticWifiFirst {}",
                ms.blackhole_stall_pct, mn.blackhole_stall_pct
            );
            assert_eq!(mh.thermal_violation_pct, 0.0, "{name}: HeuristicV1 thermal violation");
            assert_eq!(ms.thermal_violation_pct, 0.0, "{name}: HiveScheduler thermal violation");
        }
    }

    #[test]
    fn heuristic_v2_dominates_v1_on_goodput_ctrl_and_stalls() {
        let cases = [
            ("id_val", ScenarioKind::Mixed, 100_000u64),
            ("ood_blackhole", ScenarioKind::OodBlackhole, 200_000u64),
            ("ood_telemetry_drop", ScenarioKind::OodTelemetryDrop, 300_000u64),
            ("ood_thermal_storm", ScenarioKind::OodThermalStorm, 400_000u64),
            ("adv_handover_flap", ScenarioKind::AdvHandoverFlap, 500_000u64),
            ("adv_false_rssi", ScenarioKind::AdvFalseOptimisticRssi, 600_000u64),
            ("adv_clock_jump", ScenarioKind::AdvClockJumpDrop, 700_000u64),
        ];
        for (name, kind, seed) in cases {
            let mut v1 = HeuristicV1;
            let mut v2 = HeuristicV2::new();
            let m1 = evaluate_suite(name, kind, 25, 100, seed, &mut v1);
            let m2 = evaluate_suite(name, kind, 25, 100, seed, &mut v2);
            assert!(
                m2.mean_goodput_mbps > m1.mean_goodput_mbps,
                "{name}: HeuristicV2 goodput {} should beat V1 {}",
                m2.mean_goodput_mbps, m1.mean_goodput_mbps
            );
            assert!(
                m2.ctrl_success_pct >= m1.ctrl_success_pct,
                "{name}: HeuristicV2 ctrl {} should beat V1 {}",
                m2.ctrl_success_pct, m1.ctrl_success_pct
            );
            assert!(
                m2.blackhole_stall_pct < m1.blackhole_stall_pct,
                "{name}: HeuristicV2 stall {} should beat V1 {}",
                m2.blackhole_stall_pct, m1.blackhole_stall_pct
            );
            assert_eq!(m2.thermal_violation_pct, 0.0, "{name}: HeuristicV2 thermal violation");
        }
    }
}
