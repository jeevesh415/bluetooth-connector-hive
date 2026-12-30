//! Electromagnetic / photon-channel link physics and Shannon-Hartley capacity engine.
//!
//! Models both radio-frequency photon carriers (BLE 2.4 GHz, Bluetooth Classic 2.4 GHz,
//! Wi-Fi Direct/Aware 2.4/5/6 GHz) and visible optical photon links (550 nm camera/torch)
//! using exact SI 2019 physical constants. Zero heap allocation, finite-safe math.

pub const PLANCK_H: f64 = 6.626_070_15e-34; // J·s (exact, SI 2019)
pub const SPEED_OF_LIGHT: f64 = 299_792_458.0; // m/s (exact, SI 2019)
pub const BOLTZMANN_K: f64 = 1.380_649e-23; // J/K (exact, SI 2019)
pub const ELEMENTARY_CHARGE: f64 = 1.602_176_634e-19; // C (exact, SI 2019)
pub const DEFAULT_TEMP_K: f64 = 290.0; // IEEE standard reference noise temperature (K)

/// Supported physical electromagnetic photon carrier bands in the Hive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Band {
    Ble2400,
    BtClassic2400,
    Wifi2400,
    Wifi5000,
    Wifi6000,
    OpticalTorch550nm,
}

impl Band {
    pub const ALL: [Band; 6] = [
        Band::Ble2400,
        Band::BtClassic2400,
        Band::Wifi2400,
        Band::Wifi5000,
        Band::Wifi6000,
        Band::OpticalTorch550nm,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Band::Ble2400 => "ble-2.4ghz",
            Band::BtClassic2400 => "bt-classic-2.4ghz",
            Band::Wifi2400 => "wifi-2.4ghz",
            Band::Wifi5000 => "wifi-5ghz",
            Band::Wifi6000 => "wifi-6ghz",
            Band::OpticalTorch550nm => "optical-550nm-torch",
        }
    }

    pub fn carrier_hz(self) -> f64 {
        match self {
            Band::Ble2400 | Band::BtClassic2400 | Band::Wifi2400 => 2.44e9,
            Band::Wifi5000 => 5.5e9,
            Band::Wifi6000 => 6.2e9,
            // Visible green-peak wavelength (~550 nm) for camera/LED optical signaling.
            Band::OpticalTorch550nm => SPEED_OF_LIGHT / 550e-9,
        }
    }

    pub fn bandwidth_hz(self) -> f64 {
        match self {
            Band::Ble2400 => 2.0e6,
            Band::BtClassic2400 => 1.0e6,
            Band::Wifi2400 => 20.0e6,
            Band::Wifi5000 => 80.0e6,
            Band::Wifi6000 => 160.0e6,
            // Rolling-shutter / camera-rate limited visible-light channel (~15 Hz symbol BW)
            // when using an unmodified smartphone torch + Camera2 sensor.
            Band::OpticalTorch550nm => 15.0,
        }
    }

    pub fn default_tx_power_dbm(self) -> f64 {
        match self {
            Band::Ble2400 => 0.0,
            Band::BtClassic2400 => 4.0,
            Band::Wifi2400 => 18.0,
            Band::Wifi5000 => 20.0,
            Band::Wifi6000 => 18.0,
            // Smartphone LED torch (~300 mW optical radiated power ≈ 24.8 dBm).
            Band::OpticalTorch550nm => 24.8,
        }
    }

    pub fn default_noise_figure_db(self) -> f64 {
        match self {
            Band::Ble2400 => 6.0,
            Band::BtClassic2400 => 7.0,
            Band::Wifi2400 => 5.0,
            Band::Wifi5000 => 5.5,
            Band::Wifi6000 => 6.0,
            Band::OpticalTorch550nm => 12.0,
        }
    }

    pub fn default_excess_loss_db(self) -> f64 {
        match self {
            Band::Ble2400 | Band::BtClassic2400 => 4.0,
            Band::Wifi2400 => 5.0,
            Band::Wifi5000 => 8.0,
            Band::Wifi6000 => 10.0,
            // Aperture / ambient-light / non-collimated LED loss penalty for phone cameras.
            Band::OpticalTorch550nm => 35.0,
        }
    }

    pub fn is_optical(self) -> bool {
        matches!(self, Band::OpticalTorch550nm)
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "ble" | "ble-2.4ghz" | "bt-le" => Some(Band::Ble2400),
            "bt" | "bt-classic" | "bt-classic-2.4ghz" | "bluetooth" => Some(Band::BtClassic2400),
            "wifi24" | "wifi-2.4ghz" | "2.4ghz" => Some(Band::Wifi2400),
            "wifi5" | "wifi-5ghz" | "5ghz" | "wifi-direct" | "wifi-aware" => Some(Band::Wifi5000),
            "wifi6" | "wifi-6ghz" | "6ghz" => Some(Band::Wifi6000),
            "optical" | "torch" | "optical-550nm-torch" | "visible" => Some(Band::OpticalTorch550nm),
            _ => None,
        }
    }
}

/// Photon energy in Joules: `E = h * f`.
pub fn photon_energy_j(freq_hz: f64) -> f64 {
    if !freq_hz.is_finite() || freq_hz <= 0.0 {
        return 0.0;
    }
    let e = PLANCK_H * freq_hz;
    if e.is_finite() { e } else { 0.0 }
}

/// Photon energy in electron-volts: `E_eV = h * f / e`.
pub fn photon_energy_ev(freq_hz: f64) -> f64 {
    let e_j = photon_energy_j(freq_hz);
    let ev = e_j / ELEMENTARY_CHARGE;
    if ev.is_finite() { ev } else { 0.0 }
}

/// Vacuum wavelength in meters: `λ = c / f`.
pub fn wavelength_m(freq_hz: f64) -> f64 {
    if !freq_hz.is_finite() || freq_hz <= 0.0 {
        return 0.0;
    }
    let w = SPEED_OF_LIGHT / freq_hz;
    if w.is_finite() { w } else { 0.0 }
}

/// Friis free-space path loss in decibels: `FSPL = 20 * log10(4π d f / c)`.
/// Returns `0.0` for invalid inputs (`<= 0`, non-finite) and `f64::INFINITY` on overflow.
/// Clamps lower bound at `0.0 dB` in the reactive near field (`4πdf/c < 1`).
pub fn fspl_db(distance_m: f64, freq_hz: f64) -> f64 {
    if !distance_m.is_finite() || !freq_hz.is_finite() || distance_m <= 0.0 || freq_hz <= 0.0 {
        return 0.0;
    }
    let log_ratio = (4.0 * core::f64::consts::PI / SPEED_OF_LIGHT).log10()
        + distance_m.log10()
        + freq_hz.log10();
    if !log_ratio.is_finite() {
        return if log_ratio > 0.0 { f64::INFINITY } else { 0.0 };
    }
    if log_ratio <= 0.0 {
        return 0.0;
    }
    let loss = 20.0 * log_ratio;
    if loss.is_finite() { loss.max(0.0) } else { f64::INFINITY }
}

/// Received isotropic power in dBm: `Pr = Pt + Gt + Gr - FSPL(d, f) - L_excess`.
pub fn received_power_dbm(
    tx_power_dbm: f64,
    tx_gain_dbi: f64,
    rx_gain_dbi: f64,
    distance_m: f64,
    freq_hz: f64,
    excess_loss_db: f64,
) -> f64 {
    if !tx_power_dbm.is_finite()
        || !tx_gain_dbi.is_finite()
        || !rx_gain_dbi.is_finite()
        || !excess_loss_db.is_finite()
    {
        return f64::NEG_INFINITY;
    }
    tx_power_dbm + tx_gain_dbi + rx_gain_dbi
        - fspl_db(distance_m, freq_hz)
        - excess_loss_db.max(0.0)
}

/// Thermal noise floor in dBm: `N = 10 * log10(k_B * T * B / 1e-3) + NF`.
pub fn thermal_noise_floor_dbm(bandwidth_hz: f64, temp_k: f64, noise_figure_db: f64) -> f64 {
    if !bandwidth_hz.is_finite()
        || !temp_k.is_finite()
        || !noise_figure_db.is_finite()
        || bandwidth_hz <= 0.0
        || temp_k <= 0.0
    {
        return f64::NEG_INFINITY;
    }
    let noise_mw = (BOLTZMANN_K * temp_k * bandwidth_hz) * 1000.0;
    if !noise_mw.is_finite() || noise_mw <= 0.0 {
        return f64::NEG_INFINITY;
    }
    10.0 * noise_mw.log10() + noise_figure_db.max(0.0)
}

/// Shannon-Hartley theoretical upper-bound channel capacity in bits per second:
/// `C = B * log2(1 + SNR_linear)`, using `ln_1p` for high precision at low SNR.
pub fn shannon_capacity_bps(bandwidth_hz: f64, snr_db: f64) -> f64 {
    if !bandwidth_hz.is_finite() || bandwidth_hz <= 0.0 || !snr_db.is_finite() {
        return 0.0;
    }
    // Clamp extreme dB inputs so 10^(snr_db/10) never overflows to +inf or produces NaN.
    let clamped_db = snr_db.clamp(-120.0, 120.0);
    let snr_linear = 10.0_f64.powf(clamped_db / 10.0);
    if !snr_linear.is_finite() || snr_linear <= 0.0 {
        return 0.0;
    }
    let cap = bandwidth_hz * (snr_linear.ln_1p() / core::f64::consts::LN_2);
    if cap.is_finite() && cap >= 0.0 { cap } else { 0.0 }
}

/// Complete physical link budget snapshot for a given carrier band and distance.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LinkBudget {
    pub band: Band,
    pub distance_m: f64,
    pub carrier_hz: f64,
    pub wavelength_m: f64,
    pub photon_energy_ev: f64,
    pub fspl_db: f64,
    pub rx_power_dbm: f64,
    pub noise_floor_dbm: f64,
    pub snr_db: f64,
    pub shannon_capacity_bps: f64,
    pub practical_goodput_bps: f64,
    pub viable: bool,
}

/// Compute a conservative link budget for `band` at `distance_m` with `excess_loss_db`
/// (pass `None` to use the band's default propagation penalty).
/// `practical_goodput_bps` applies realistic MAC/framing/coding overhead derating.
pub fn compute_link_budget(band: Band, distance_m: f64, excess_loss_db: Option<f64>) -> LinkBudget {
    let freq = band.carrier_hz();
    let bw = band.bandwidth_hz();
    let tx_p = band.default_tx_power_dbm();
    let nf = band.default_noise_figure_db();
    let extra_loss = excess_loss_db
        .filter(|v| v.is_finite())
        .map(|v| v.max(0.0))
        .unwrap_or_else(|| band.default_excess_loss_db());

    let fspl = fspl_db(distance_m, freq);
    let rx = received_power_dbm(tx_p, 0.0, 0.0, distance_m, freq, extra_loss);
    let noise = thermal_noise_floor_dbm(bw, DEFAULT_TEMP_K, nf);
    let snr = if rx.is_finite() && noise.is_finite() {
        rx - noise
    } else {
        f64::NEG_INFINITY
    };
    let cap_bps = shannon_capacity_bps(bw, snr);
    // Conservative MAC/coding efficiency factor (cannot exceed Shannon bound).
    let mac_eff = if band.is_optical() {
        0.25
    } else {
        match band {
            Band::Ble2400 => 0.35,
            Band::BtClassic2400 => 0.45,
            Band::Wifi2400 | Band::Wifi5000 | Band::Wifi6000 => 0.40,
            Band::OpticalTorch550nm => 0.25,
        }
    };
    let practical_cap = if band.is_optical() {
        // Smartphone camera/torch OOK channel cannot exceed frame-rate Nyquist bound.
        cap_bps.min(bw * 1.0) * mac_eff
    } else {
        (cap_bps * mac_eff).min(match band {
            Band::Ble2400 => 1.4e6,
            Band::BtClassic2400 => 2.1e6,
            Band::Wifi2400 => 140.0e6,
            Band::Wifi5000 => 866.0e6,
            Band::Wifi6000 => 1.6e9,
            Band::OpticalTorch550nm => 15.0,
        })
    };
    let viable = snr.is_finite() && snr >= 3.0 && practical_cap > 0.0;

    LinkBudget {
        band,
        distance_m: if distance_m.is_finite() && distance_m > 0.0 { distance_m } else { 0.0 },
        carrier_hz: freq,
        wavelength_m: wavelength_m(freq),
        photon_energy_ev: photon_energy_ev(freq),
        fspl_db: fspl,
        rx_power_dbm: rx,
        noise_floor_dbm: noise,
        snr_db: snr,
        shannon_capacity_bps: cap_bps,
        practical_goodput_bps: practical_cap,
        viable,
    }
}

/// Rank all available bands at `distance_m` with optional custom `excess_loss_db`.
pub fn select_best_band_with_loss(
    distance_m: f64,
    candidates: &[Band],
    excess_loss_db: Option<f64>,
) -> Option<LinkBudget> {
    candidates
        .iter()
        .map(|&b| compute_link_budget(b, distance_m, excess_loss_db))
        .filter(|lb| lb.viable)
        .max_by(|a, b| a.practical_goodput_bps.total_cmp(&b.practical_goodput_bps))
}

/// Rank all available bands at `distance_m` from highest practical goodput to lowest.
pub fn select_best_band(distance_m: f64, candidates: &[Band]) -> Option<LinkBudget> {
    select_best_band_with_loss(distance_m, candidates, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn photon_energy_and_wavelength_match_physics() {
        // 550 nm visible green photon ≈ 2.254 eV
        let e_vis = photon_energy_ev(Band::OpticalTorch550nm.carrier_hz());
        assert!((e_vis - 2.254).abs() < 0.01, "expected ~2.254 eV, got {e_vis}");
        // 2.44 GHz RF photon ≈ 10.09 µeV
        let e_rf = photon_energy_ev(Band::Wifi2400.carrier_hz());
        assert!((e_rf - 1.009e-5).abs() < 1e-7, "expected ~10.09 µeV, got {e_rf}");
        assert!((wavelength_m(3e8) - 0.999308).abs() < 1e-3);
        assert_eq!(photon_energy_ev(0.0), 0.0);
        assert_eq!(photon_energy_ev(f64::NAN), 0.0);
    }

    #[test]
    fn fspl_matches_friis_at_1m_and_doubles_by_6db() {
        let fspl_1m = fspl_db(1.0, 2.44e9);
        let fspl_2m = fspl_db(2.0, 2.44e9);
        assert!((fspl_1m - 40.19).abs() < 0.1, "expected ~40.19 dB, got {fspl_1m}");
        assert!(((fspl_2m - fspl_1m) - 6.02).abs() < 0.05);
        assert_eq!(fspl_db(-1.0, 2.44e9), 0.0);
    }

    #[test]
    fn shannon_capacity_is_monotonic_and_finite() {
        let low = shannon_capacity_bps(20e6, 0.0);
        let high = shannon_capacity_bps(20e6, 20.0);
        assert!((low - 20e6).abs() < 1.0, "at 0 dB SNR, C = B * log2(2) = B");
        assert!(high > low);
        assert!(shannon_capacity_bps(160e6, 500.0).is_finite());
        assert_eq!(shannon_capacity_bps(20e6, f64::NAN), 0.0);
        assert_eq!(shannon_capacity_bps(0.0, 10.0), 0.0);
    }

    #[test]
    fn best_band_prefers_wide_wifi_nearby_and_never_exceeds_shannon() {
        for &band in &Band::ALL {
            let lb = compute_link_budget(band, 5.0, None);
            assert!(lb.practical_goodput_bps <= lb.shannon_capacity_bps + 1e-6);
        }
        let best = select_best_band(3.0, &Band::ALL).unwrap();
        assert_eq!(best.band, Band::Wifi6000);
        assert!(best.viable);
    }
}
