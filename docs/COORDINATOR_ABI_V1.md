# Coordinator ABI v1 (`coordinator-abi-v1`)

Single frozen interface shared between:
- **Rust core:** [`hive-core/src/policy.rs`](../hive-core/src/policy.rs)
- **Android runtime:** `app/src/main/java/com/jeevesh415/blutoothconnector/coordinator/`
- **Future simulator & Colab/Kaggle trainer:** `hive-sim` / `ml/`

Once frozen, swapping between `HeuristicCoordinatorPolicy`, shadow mode, and a trained neural model requires **zero** transport or UI changes.

## 1. Canonical Link Slots (`NUM_LINKS = 4`)
| Index | ID | Transport |
| :---: | :--- | :--- |
| `0` | `bt-rfcomm` | Bluetooth Classic RFCOMM control/fallback lane |
| `1` | `bt-l2cap` | Bluetooth LE L2CAP CoC bulk lane |
| `2` | `wifi-direct` | Wi-Fi Direct P2P high-speed lane |
| `3` | `wifi-aware` | Wi-Fi Aware (NAN) high-speed lane |

## 2. Input Vector (`INPUT_DIM = 44`)
Every value is clamped to `[0.0, 1.0]`. Missing (`None` / `null` / non-finite) values **must** use the fallback below and lower the explicit `obs_mask` completeness score.

### Per-Link Features (`4 × 9 = 36`, offset `linkIndex * 9`)
| Offset | Feature | Range / Normalization | Missing Fallback |
| :---: | :--- | :--- | :---: |
| `+0` | `reported_up` | `1.0` if up else `0.0` | `0.0` |
| `+1` | `rtt_ms` | `[0, 500]` ms | `0.5` |
| `+2` | `jitter_ms` | `[0, 200]` ms | `0.5` |
| `+3` | `loss_rate` | `[0.0, 0.6]` | `0.2` |
| `+4` | `log10(throughput_bps + 1)` | `[4.0, 9.0]` | `0.2` |
| `+5` | `rssi_dbm` | `[-100, -35]` dBm | `0.5` |
| `+6` | `queue_util` | `[0.0, 1.0]` | `0.3` |
| `+7` | `health_risk` | `max(failure_ewma, 0.9 * clamp(time_since_ack_ms / 4000, 0, 1))` | `0.5` |
| `+8` | `obs_mask` | fraction of `{rtt, jitter, loss, rate, rssi, queue}` observed | `0.0` |

### Global OS / Workload Features (`8`, offset `36`)
| Index | Feature | Range / Normalization |
| :---: | :--- | :--- |
| `36` | `screen_on` | `1.0` if interactive else `0.0` |
| `37` | `battery_frac` | `[0.0, 1.0]` |
| `38` | `thermal_level` | `[0.0, 1.0]` (`PowerManager` status / 4.0) |
| `39` | `video_active` | `1.0` if WebRTC stream active else `0.0` |
| `40` | `bulk_backlog_norm` | `[0.0, 1.0]` |
| `41` | `control_urgency` | `[0.0, 1.0]` |
| `42` | `missing_telemetry_frac` | `[0.0, 1.0]` |
| `43` | `abs(clock_skew_ms)` | `[0, 500]` ms |

## 3. Output Action Vector (`OUTPUT_DIM = 12` → `SafetyShield`)
| Output Index | Meaning | Safe Clamped Range |
| :---: | :--- | :--- |
| `0..3` | `bulk_weights` logits | Masked softmax over live links (`sum = 1.0`, dead = `0.0`) |
| `4..7` | `control_probs` logits | Masked softmax over live links; `control_path = argmax` |
| `8` | `window_multiplier` | `0.5 + 1.5 * sigmoid(x)` → `[0.5, 2.0]` |
| `9` | `fec_boost` | `0.35 * sigmoid(x)` → `[0.0, 0.35]` |
| `10` | `video_bitrate_scale` | `0.2 + 0.8 * sigmoid(x)` → `[0.2, 1.0]` |
| `11` | `probe_rate` | `sigmoid(x)` → `[0.0, 1.0]` |

## 4. Safety Shield Invariants
1. A link is **suspected dead** if `!reported_up || failure_ewma >= 0.98 || time_since_ack_ms >= 3500.0`.
2. Suspected dead links receive strictly `0.0` bulk weight and cannot be chosen as `control_path`.
3. If **all** links are suspected dead, degraded mode forces `bt-rfcomm` (`index = 0`), `bulk_weights = [1,0,0,0]`, `window_multiplier = 0.5`, `fec_boost = 0.25`, `video_bitrate_scale = 0.2`, `probe_rate = 1.0`, and `shield_intervened = true`.
4. Non-finite (`NaN`/`Inf`) logits are replaced with `0.0` and set `shield_intervened = true`.
5. The coordinator **never** touches security, authentication, access codes, OS permissions, or foreground-service privacy notifications.
