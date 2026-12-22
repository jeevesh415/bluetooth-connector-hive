# bluetooth-connector-hive

**Local-first, zero-bloat Rust core & desktop node agent for the Bluetooth Connector Hive.**

Companion repository to [`jeevesh415/blutooth-connector`](https://github.com/jeevesh415/blutooth-connector) (the Android app).

## Vision

One controller (**Phone A**) seamlessly coordinates multiple devices — Android phones, laptops, and desktops — connected like a hive with **no external Wi-Fi router required**:

```text
          [ Phone A — Hive Controller ]
             │
             ├── Discovery / Auth / Fallback ── Bluetooth
             ├── Auto High-Speed Upgrade     ── Wi-Fi Direct / Local Hotspot / Aware
             └── Unified Binary Protocol     ── hive-core (Rust)
             │
       ┌─────┴───────────────┬──────────────────┐
       ▼                     ▼                  ▼
  [ Phone B ]           [ Phone C ]      [ PC / Laptop ]
  (Android app)         (Android app)    (hive-agent, Rust)
```

## Workspace Layout

| Crate | Purpose |
| :--- | :--- |
| **`hive-core`** | Zero-dependency, memory-safe Rust library (`lib`, `cdylib`, `staticlib`) ready for Android JNI and desktop binaries. |
| **`hive-agent`** | Lightweight native TCP node agent speaking the exact `hive-core` framed protocol. |

### Mathematical Core (`hive-core/src/math.rs`, `scheduler.rs`)

- **RFC 6298 RTT Estimator (`RttEstimator`)** — Jacobson/Karels `SRTT`, `RTTVAR`, and exponential-backoff `RTO`.
- **1€ Adaptive Filter (`OneEuroFilter` / `OneEuroFilter2D`)** — jitter-free steady touch with instant swipe response (Casiez et al., CHI 2012).
- **Aspect-Fit Homography (`ViewportMapper`)** — exact touch coordinate mapping across letterboxed/pillarboxed video frames.
- **Hann-Windowed DFT Instability Estimator** — suppresses spectral leakage on short throughput/RTT windows.
- **Little's Law / BDP Window Sizer** — computes optimal in-flight chunk count per link without bufferbloat.
- **UCB1 + Softmax Multipath Scheduler (`HiveScheduler`)** — automatically prefers fast stable links (Wi-Fi Direct / Hotspot / Aware) and demotes failing links back to Bluetooth.

### Wire Protocol & Transfer (`hive-core/src/protocol.rs`, `transfer.rs`)

- 20-byte binary frame: `MAGIC ("HV") + VERSION (1) + KIND + SEQ (u64) + LEN (u32) + IEEE 802.3 CRC32 (u32) + PAYLOAD`.
- **64-wide sliding-window replay guard** (RFC 6479-style) — rejects sequence `0`, duplicates, and stale frames while allowing bounded multipath reordering.
- Overflow-safe **`ChunkTracker`** with compact 64-bit word bitset for resumable bulk transfers.

## Quickstart

```bash
# Run all unit and loopback integration tests
cargo test --workspace --all-targets

# Build optimized release binaries & libraries (LTO, stripped)
cargo build --release --workspace

# Start the desktop node agent (default: 127.0.0.1:47821)
cargo run --release -p hive-agent
```

## Security Boundary

`hive-agent` currently binds to `127.0.0.1:47821` by default and acknowledges `Control` frames in dry-run mode (`ack:...`) until authenticated session encryption and explicit owner-approved capability grants are wired in.
