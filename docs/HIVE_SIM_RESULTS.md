# `hive-sim` Stage 1 Simulation Benchmark Results

Generated in the Linux VM using `cargo run --release -p hive-sim -- --export-dir target/sim_data` (deterministic `SplitMix64` PRNG, zero external dependencies).

## Simulator Physics & Fault Model (`coordinator-abi-v1`)
- **RF Physics:** `hive_core::photon::compute_link_budget` (Friis FSPL, thermal noise floor, Shannon-Hartley capacity) across BT Classic 2.4 GHz, BLE 2.4 GHz, Wi-Fi Direct 5 GHz, and Wi-Fi Aware 5 GHz.
- **Messy Real-World Conditions:** 3-state Gilbert-Elliott bursty Markov loss (`Good`/`Congested`/`DeepFade`), AR(1) shadow fading, walking distance drift (`0.8–26 m`), 2.4 GHz coexistence/microwave storms, **silent black holes** (`reported_up = true` while physically dead), Doze/screen-off scaling, thermal throttling, bufferbloat, clock skew (`±450 ms`), **10–65% missing telemetry (`None`)**, and `0–3` tick delayed observations.
- **Disjoint Dataset Shards Exported:** `train` (`24,000` rows), `id_val` (`6,000`), `ood_blackhole` (`3,600`), `ood_telemetry_drop` (`3,600`), `ood_thermal_storm` (`3,600`) — `40,800` total ticks.

## Key Engineering Bug Caught by Simulation
On Run #1, `HiveSchedulerPolicy` suffered **55.39%** stall rate on `ood_blackhole` (worse than naive `StaticWifiFirst` at `54.42%`) because feeding **stale cached OS telemetry** into `HiveScheduler.observe()` executed `failure_ewma *= 0.70` and erased its own failure detection. Gating `observe()` on fresh ACKs (`time_since_ack_ms < 500 && failure_ewma <= 0.35`) slashed stalls to **20.89%** and lifted `Ctrl OK` from `64.89%` → `79.94%`.

## Closed-Loop Benchmark Results (After Fresh-ACK Fix & Sharp Oracle)

| Suite | Policy | Mean Goodput | Ctrl OK | P95 Ctrl | Stall | ThermV | Shield |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `id_val` | `StaticWifiFirst` | 152.27 Mbps | 71.37% | 1500.0 ms | 24.52% | 10.38% | 0 |
| `id_val` | `HeuristicV1` | 129.56 Mbps | 90.93% | 1500.0 ms | 9.52% | 0.00% | 7 |
| `id_val` | `HiveScheduler` | 157.29 Mbps | 91.23% | 1500.0 ms | 6.15% | 0.00% | 0 |
| `id_val` | `OracleTeacher*` | 204.10 Mbps | 95.93% | 184.1 ms | 0.82% | 0.00% | 49 |
| `ood_blackhole` | `StaticWifiFirst` | 95.94 Mbps | 43.19% | 1500.0 ms | 54.42% | 3.28% | 0 |
| `ood_blackhole` | `HeuristicV1` | 75.43 Mbps | 78.94% | 1500.0 ms | 25.06% | 0.00% | 42 |
| `ood_blackhole` | `HiveScheduler` | 100.41 Mbps | 79.94% | 1500.0 ms | 20.89% | 0.00% | 10 |
| `ood_blackhole` | `OracleTeacher*` | 141.11 Mbps | 91.14% | 1500.0 ms | 4.44% | 0.00% | 160 |
| `ood_telemetry_drop` | `StaticWifiFirst` | 144.27 Mbps | 74.31% | 1500.0 ms | 21.53% | 16.50% | 0 |
| `ood_telemetry_drop` | `HeuristicV1` | 97.61 Mbps | 91.11% | 1500.0 ms | 9.94% | 0.00% | 0 |
| `ood_telemetry_drop` | `HiveScheduler` | 148.78 Mbps | 91.47% | 1500.0 ms | 6.67% | 0.00% | 0 |
| `ood_telemetry_drop` | `OracleTeacher*` | 199.51 Mbps | 96.39% | 174.7 ms | 0.25% | 0.00% | 9 |
| `ood_thermal_storm` | `StaticWifiFirst` | 61.86 Mbps | 59.64% | 1500.0 ms | 36.67% | 50.64% | 0 |
| `ood_thermal_storm` | `HeuristicV1` | 51.71 Mbps | 85.33% | 1500.0 ms | 14.81% | 0.00% | 15 |
| `ood_thermal_storm` | `HiveScheduler` | 64.01 Mbps | 85.89% | 1500.0 ms | 10.69% | 0.00% | 6 |
| `ood_thermal_storm` | `OracleTeacher*` | 84.75 Mbps | 94.11% | 1500.0 ms | 1.36% | 0.00% | 49 |

*\*`OracleTeacher` uses privileged ground truth strictly as a theoretical ceiling and training target source (never deployed).*

## Remaining Headroom for Stage 2 Tiny GRU (Colab / Kaggle)
- Goodput gap (`HiveScheduler` → `OracleTeacher*`): `+46.8 Mbps` (`id_val`), `+40.7 Mbps` (`ood_blackhole`), `+50.7 Mbps` (`ood_telemetry_drop`), `+20.7 Mbps` (`ood_thermal_storm`).
- P95 control latency gap on `id_val` / `ood_telemetry_drop`: `1500 ms` → `~175–184 ms`.
- Note: These numbers come from simulation in the VM, not physical Android hardware measurements. Always re-validate against real phone captures before promoting any neural policy past Stage 3.
