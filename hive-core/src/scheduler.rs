//! Adaptive multi-path Hive scheduler (bounded paths, total_cmp sorting, safe observations).

use std::collections::{BTreeMap, VecDeque};

use crate::math::{optimal_inflight_window, spectral_high_freq_ratio, RttEstimator};
use crate::photon::{compute_link_budget, Band, LinkBudget};

const HISTORY_LEN: usize = 32;
pub const MAX_TRACKED_PATHS: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkKind {
    BluetoothControl,
    BluetoothL2cap,
    WifiDirect,
    LocalHotspot,
    WifiAware,
    LanTcp,
    Unknown,
}

impl LinkKind {
    pub fn carrier_band(self) -> Band {
        match self {
            LinkKind::BluetoothControl => Band::BtClassic2400,
            LinkKind::BluetoothL2cap => Band::Ble2400,
            LinkKind::WifiDirect | LinkKind::WifiAware | LinkKind::LocalHotspot => Band::Wifi5000,
            LinkKind::LanTcp => Band::Wifi6000,
            LinkKind::Unknown => Band::Wifi2400,
        }
    }

    pub fn prior_rate_bps(self) -> f64 {
        match self {
            LinkKind::BluetoothControl => 150_000.0,
            LinkKind::BluetoothL2cap => 500_000.0,
            LinkKind::WifiAware => 40_000_000.0,
            LinkKind::WifiDirect => 60_000_000.0,
            LinkKind::LocalHotspot => 50_000_000.0,
            LinkKind::LanTcp => 50_000_000.0,
            LinkKind::Unknown => 1_000_000.0,
        }
    }

    pub fn link_budget(self, distance_m: f64) -> LinkBudget {
        compute_link_budget(self.carrier_band(), distance_m, None)
    }
}

#[derive(Debug, Clone)]
pub struct PathState {
    pub id: String,
    pub kind: LinkKind,
    rate_history: VecDeque<f64>,
    rtt_history: VecDeque<f64>,
    ewma_rate_bps: f64,
    rtt: RttEstimator,
    failure_ewma: f64,
    observations: u64,
    active: bool,
}

impl PathState {
    pub fn new(id: String, kind: LinkKind) -> Self {
        Self {
            id,
            kind,
            rate_history: VecDeque::with_capacity(HISTORY_LEN),
            rtt_history: VecDeque::with_capacity(HISTORY_LEN),
            ewma_rate_bps: 0.0,
            rtt: RttEstimator::default(),
            failure_ewma: 0.0,
            observations: 0,
            active: true,
        }
    }

    pub fn observe(&mut self, bytes_per_sec: f64, rtt_ms: f64) -> bool {
        let valid_rate = bytes_per_sec.is_finite() && bytes_per_sec > 0.0;
        let valid_rtt = rtt_ms.is_finite() && rtt_ms >= 0.0;
        if !valid_rate && !valid_rtt {
            return false;
        }
        if valid_rate {
            self.ewma_rate_bps = if self.ewma_rate_bps == 0.0 {
                bytes_per_sec
            } else {
                0.2 * bytes_per_sec + 0.8 * self.ewma_rate_bps
            };
            push_bounded(&mut self.rate_history, bytes_per_sec);
        }
        if valid_rtt {
            self.rtt.observe(rtt_ms);
            push_bounded(&mut self.rtt_history, rtt_ms);
        }
        self.failure_ewma *= 0.70;
        self.observations = self.observations.saturating_add(1);
        self.active = true;
        true
    }

    pub fn observe_failure(&mut self) {
        self.failure_ewma = (0.35 + 0.65 * self.failure_ewma).clamp(0.0, 1.0);
        if self.ewma_rate_bps > 0.0 && self.ewma_rate_bps.is_finite() {
            self.ewma_rate_bps *= 0.8;
        }
        self.rtt.on_timeout();
        self.observations = self.observations.saturating_add(1);
    }

    pub fn set_active(&mut self, active: bool) {
        self.active = active;
    }

    pub fn effective_rate_bps(&self) -> f64 {
        if self.ewma_rate_bps > 0.0 && self.ewma_rate_bps.is_finite() {
            self.ewma_rate_bps
        } else {
            self.kind.prior_rate_bps()
        }
    }

    pub fn instability(&self) -> f64 {
        let rate_vec: Vec<f64> = self.rate_history.iter().copied().collect();
        let rtt_vec: Vec<f64> = self.rtt_history.iter().copied().collect();
        spectral_high_freq_ratio(&rate_vec) + 0.25 * spectral_high_freq_ratio(&rtt_vec)
    }

    pub fn utility(&self, total_observations: u64) -> f64 {
        let rate_score = self.effective_rate_bps().max(0.0).ln_1p();
        let latency_penalty = (self.rtt.srtt_ms() + 0.5 * self.rtt.rttvar_ms()).max(0.0).ln_1p();
        let instability_penalty = 0.8 * self.instability();
        let failure_penalty = 12.0 * self.failure_ewma;

        let exploration = if self.observations == 0 {
            0.5
        } else {
            let total = total_observations.max(self.observations).max(2) as f64;
            0.25 * (total.ln() / self.observations as f64).sqrt()
        };

        let u = rate_score - 0.35 * latency_penalty - instability_penalty - failure_penalty + exploration;
        if u.is_finite() { u } else { 0.0 }
    }

    pub fn recommended_window(&self, chunk_bytes: usize, min_w: usize, max_w: usize) -> usize {
        optimal_inflight_window(
            self.effective_rate_bps(),
            self.rtt.srtt_ms(),
            chunk_bytes,
            min_w,
            max_w,
        )
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Allocation {
    pub path_id: String,
    pub kind: LinkKind,
    pub fraction: f64,
    pub recommended_window: usize,
}

#[derive(Debug, Default)]
pub struct HiveScheduler {
    paths: BTreeMap<String, PathState>,
    total_observations: u64,
}

impl HiveScheduler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn upsert_path(&mut self, id: &str, kind: LinkKind) -> Option<&mut PathState> {
        if id.is_empty() {
            return None;
        }
        if !self.paths.contains_key(id) && self.paths.len() >= MAX_TRACKED_PATHS {
            return None;
        }
        let state = self
            .paths
            .entry(id.to_string())
            .or_insert_with(|| PathState::new(id.to_string(), kind));
        state.kind = kind;
        Some(state)
    }

    pub fn observe(&mut self, id: &str, kind: LinkKind, bytes_per_sec: f64, rtt_ms: f64) {
        if let Some(p) = self.upsert_path(id, kind) {
            if p.observe(bytes_per_sec, rtt_ms) {
                self.total_observations = self.total_observations.saturating_add(1);
            }
        }
    }

    pub fn observe_failure(&mut self, id: &str) {
        if let Some(p) = self.paths.get_mut(id) {
            self.total_observations = self.total_observations.saturating_add(1);
            p.observe_failure();
        }
    }

    pub fn set_active(&mut self, id: &str, active: bool) {
        if let Some(p) = self.paths.get_mut(id) {
            p.set_active(active);
        }
    }

    pub fn best_control_path(&self) -> Option<&PathState> {
        self.paths
            .values()
            .filter(|p| p.active && p.failure_ewma < 0.85)
            .min_by(|a, b| {
                let sa = a.rtt.srtt_ms() + a.rtt.rttvar_ms() + 100.0 * a.failure_ewma;
                let sb = b.rtt.srtt_ms() + b.rtt.rttvar_ms() + 100.0 * b.failure_ewma;
                sa.total_cmp(&sb)
            })
    }

    pub fn allocate(&self, chunk_bytes: usize, min_window: usize, max_window: usize) -> Vec<Allocation> {
        let healthy: Vec<&PathState> = self
            .paths
            .values()
            .filter(|p| p.active && p.failure_ewma < 0.85)
            .collect();
        let active: Vec<&PathState> = if !healthy.is_empty() {
            healthy
        } else {
            self.paths.values().filter(|p| p.active).collect()
        };
        if active.is_empty() {
            return Vec::new();
        }

        let mut scored: Vec<(&PathState, f64)> = active
            .into_iter()
            .map(|p| (p, p.utility(self.total_observations)))
            .collect();
        scored.sort_by(|a, b| b.1.total_cmp(&a.1));

        let max_u = scored[0].1;
        let weights: Vec<f64> = scored
            .iter()
            .map(|(_, u)| (u - max_u).clamp(-20.0, 20.0).exp())
            .collect();
        let sum: f64 = weights.iter().sum();

        scored
            .into_iter()
            .zip(weights)
            .map(|((p, _), w)| Allocation {
                path_id: p.id.clone(),
                kind: p.kind,
                fraction: if sum > 0.0 && sum.is_finite() { w / sum } else { 0.0 },
                recommended_window: p.recommended_window(chunk_bytes, min_window, max_window),
            })
            .collect()
    }
}

fn push_bounded(q: &mut VecDeque<f64>, val: f64) {
    q.push_back(val);
    while q.len() > HISTORY_LEN {
        q.pop_front();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_wifi_direct_over_bluetooth_for_bulk_and_normalizes_fractions() {
        let mut sched = HiveScheduler::new();
        sched.observe("bt0", LinkKind::BluetoothControl, 200_000.0, 45.0);
        sched.observe("wfd0", LinkKind::WifiDirect, 50_000_000.0, 12.0);
        let alloc = sched.allocate(1_048_576, 1, 32);
        assert_eq!(alloc.len(), 2);
        assert_eq!(alloc[0].path_id, "wfd0");
        assert!(alloc[0].fraction > 0.95);
        let sum: f64 = alloc.iter().map(|a| a.fraction).sum();
        assert!((sum - 1.0).abs() < 1e-9);
    }

    #[test]
    fn invalid_observation_does_not_decay_failures_or_hide_path_kind_update() {
        let mut sched = HiveScheduler::new();
        sched.observe("p0", LinkKind::BluetoothControl, 200_000.0, 30.0);
        sched.observe_failure("p0");
        let before = sched.paths.get("p0").unwrap().failure_ewma;
        sched.observe("p0", LinkKind::WifiDirect, f64::NAN, -1.0);
        let p = sched.paths.get("p0").unwrap();
        assert_eq!(p.kind, LinkKind::WifiDirect);
        assert!((p.failure_ewma - before).abs() < 1e-12);
    }

    #[test]
    fn demotes_failing_path_and_falls_back_cleanly() {
        let mut sched = HiveScheduler::new();
        sched.observe("bt0", LinkKind::BluetoothControl, 200_000.0, 30.0);
        sched.observe("wfd0", LinkKind::WifiDirect, 50_000_000.0, 10.0);
        for _ in 0..8 {
            sched.observe_failure("wfd0");
        }
        let best = sched.best_control_path().unwrap();
        assert_eq!(best.id, "bt0");
    }

    #[test]
    fn allocation_and_control_selection_are_insertion_order_deterministic() {
        let mut a = HiveScheduler::new();
        a.observe("bt0", LinkKind::BluetoothControl, 200_000.0, 20.0);
        a.observe("l2cap1", LinkKind::BluetoothL2cap, 200_000.0, 20.0);
        a.observe("wfd2", LinkKind::WifiDirect, 50_000_000.0, 20.0);
        a.observe("aware3", LinkKind::WifiAware, 50_000_000.0, 20.0);

        let mut b = HiveScheduler::new();
        b.observe("aware3", LinkKind::WifiAware, 50_000_000.0, 20.0);
        b.observe("wfd2", LinkKind::WifiDirect, 50_000_000.0, 20.0);
        b.observe("l2cap1", LinkKind::BluetoothL2cap, 200_000.0, 20.0);
        b.observe("bt0", LinkKind::BluetoothControl, 200_000.0, 20.0);

        assert_eq!(a.best_control_path().unwrap().id, b.best_control_path().unwrap().id);
        let aa = a.allocate(1_048_576, 1, 8);
        let ab = b.allocate(1_048_576, 1, 8);
        assert_eq!(aa.len(), ab.len());
        for (x, y) in aa.iter().zip(ab.iter()) {
            assert_eq!(x.path_id, y.path_id);
            assert_eq!(x.fraction.to_bits(), y.fraction.to_bits());
        }
    }
}
