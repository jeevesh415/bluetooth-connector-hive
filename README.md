# bluetooth-connector-hive

<p align="left">
  <a href="https://github.com/jeevesh415/bluetooth-connector-hive/releases/latest/download/blutooth-connector.apk"><strong>⬇️ DOWNLOAD ANDROID APK (Persistently Signed Release)</strong></a>
</p>

> **Direct APK link (Android 10+):** https://github.com/jeevesh415/bluetooth-connector-hive/releases/latest/download/blutooth-connector.apk
> **Releases page (SHA-256 & release notes):** https://github.com/jeevesh415/bluetooth-connector-hive/releases/latest
>
> *First-time migration:* If you previously installed an older **debug** APK, **uninstall it once** before installing this signed release. Every future release uses the exact same persistent signing key, so updates install cleanly in-place with **zero package conflicts** and preserve your fixed **Device ID (`XXXX-XXXX-XXXX`)** (Android keeps `ANDROID_ID` per signing key across reinstalls on the same device).

**Unified monorepo for the Bluetooth Connector Hive — Android controller/receiver app, memory-safe Rust `hive-core` engine, desktop `hive-agent`, and zero-dependency `hive-mcp` AI bridge.**

## Vision

One controller (**Phone A**, unlocked via the local **🔑 Access Code** gate) coordinates multiple devices — Android phones, laptops, and desktops — connected like a hive with **no external Wi-Fi router required**:

```text
          [ Phone A — Hive Controller (Android App) ]
             │
             ├── Discovery / Auth / Fallback ── Bluetooth RFCOMM / L2CAP
             ├── Auto High-Speed Upgrade     ── Wi-Fi Direct / Aware / LAN
             └── Unified Binary Protocol     ── hive-core (Rust)
             │
       ┌─────┴───────────────┬──────────────────┐
       ▼                     ▼                  ▼
  [ Phone B ]           [ Phone C ]      [ PC / Laptop ]
  (Android app)         (Android app)    (hive-agent, Rust)
```

## Monorepo Layout

| Path | Purpose |
| :--- | :--- |
| **`app/`** | Android application (`minSdk 29`, `compileSdk 36`, `targetSdk 36`, Java 17) — AirDroid-style icon-tile UI, Bluetooth RFCOMM control & BLE L2CAP bulk, Wi-Fi Direct/Aware, WebRTC screen/mic, Accessibility automation, flashlight (`device.torch`), sensors, and encrypted resumable multipath transfer (`BCL2` magic, version 3). |
| **`hive-core/`** | Zero-dependency, memory-safe Rust library (`lib`, `cdylib`, `staticlib`) with streaming SHA-256/HMAC-SHA256, `HV` binary framing, replay guard, 1€ & Joseph-form Kalman filters, Hann DFT instability estimator, BDP windowing, FEC sizing, and scheduler. Note: Android currently executes a mirrored pure-Java bridge (`HiveCoreBridge.java`), not JNI-loaded `libhive_core.so`. |
| **`hive-agent/`** | Lightweight native desktop TCP node agent speaking the `hive-core` framed protocol (pre-alloc header validation, fatal auth/header disconnect, 32-client cap, 10 s timeouts, per-connection replay guard, optional HMAC-SHA256 auth, and UDP `HIVE1` beacon broadcaster). |
| **`hive-mcp/`** | Zero-dependency **Model Context Protocol (MCP 2025-03-26)** JSON-RPC 2.0 server with strict RFC 8259 parser, loopback-only default SSRF policy (`HIVE_MCP_ALLOWED_HOSTS` opt-in for LAN), and bearer-token auth on live agent tools (`hive_ping_agent`, `hive_send_control`). |
| **`docs/`** | Architecture, protocol, multi-device, validation matrix, and engineering notes. |
| **`formal/`** | Lean 4 formal protocol proof (`BlutoothConnectorFormalProof.lean`, `BlutoothConnectorRefinement.lean` historical snapshot) and `HiveCoreFormalProof.lean` (verified in CI with Lean 4). |
| **`web/`** | Static Hive overview page (`app/src/main/assets/web/index.html` is the in-app WebView dashboard). |

## Mathematical & Protocol Core

- **RFC 6298 RTT Estimator (`RttEstimator`)** — Jacobson/Karels `SRTT`, `RTTVAR`, and exponential-backoff `RTO`.
- **1€ Adaptive Filter (`OneEuroFilter` / `OneEuroFilter2D`)** — jitter-free steady touch with instant swipe response (ignores out-of-order timestamps & non-finite inputs).
- **Kalman Motion Predictor (`KalmanMotion1D`)** — 2-state constant-velocity filter with Joseph-form symmetric covariance update.
- **Aspect-Fit Homography (`ViewportMapper`)** — touch coordinate mapping across letterboxed/pillarboxed video frames.
- **Hann-Windowed DFT Instability Estimator** — in both Rust (`hive-core`) and Android (`SpectralPathScheduler`), max-abs normalized and capped at 256 samples with `0.5` Nyquist weighting.
- **Little's Law / BDP Window Sizer** — saturates `+inf` overflow cleanly to `max_window`.
- **Adaptive FEC Parity Estimator (`recommended_fec_parity`)** — solves tail-bound parity shards over total block size `n = k + m`.
- **UCB1 + Softmax Multipath Scheduler (`HiveScheduler`)** — prefers fast stable links (Wi-Fi Direct / Aware) and demotes failing paths back to Bluetooth; capped at 128 tracked paths.
- **Controller Access Gate (`access.rs` / `ControllerAccessGate.java`)** — length-prefixed salted SHA-256 + 10,000-round `hive-ctrl-v2` session key KDF, monotonic lockout, and 5-attempt cap.
- **Wire Protocol (`hive-core/src/protocol.rs`)** — 20-byte binary frame (`HV`, version 1, kind, seq, length, table-driven IEEE 802.3 CRC32), `64 KiB` pre-auth payload cap, strict trailing-byte rejection, optional HMAC-SHA256 tag, and 64-wide per-connection replay guard.
- **Bulk Transfer Crypto (`MultipathCrypto.java`)** — uses **deterministic** SHA-256-derived AES-GCM IVs (`BCL3-GCM-IV\0 || transferId || \0 || chunkIndex`) with domain-separated `BCL3-AES-256` & `BCL3-HMAC-256` subkeys; transfers abort immediately if the source file changes size/mtime mid-transfer to avoid nonce reuse.

## Build & Test

### Rust Workspace (`hive-core` + `hive-agent` + `hive-mcp`)

```bash
# Run unit, loopback integration, and doc tests
cargo test --workspace --all-targets
cargo test --workspace --doc

# Build optimized release binaries & libraries (LTO, stripped)
cargo build --release --workspace

# Run desktop node agent on LAN with beacon (defaults to loopback 127.0.0.1:47821 without addr)
HIVE_SESSION_KEY="replace-with-random-secret" \
  cargo run --release -p hive-agent -- 0.0.0.0:47821 --beacon --name my-pc

# Run MCP server for AI agents (stdio JSON-RPC 2.0)
HIVE_MCP_BEARER_TOKEN="replace-with-random-token" \
HIVE_MCP_ALLOWED_HOSTS="192.168.1.50:47821" \
  cargo run --release -p hive-mcp
```

### Connect Any AI Agent (MCP Config Example)

```json
{
  "mcpServers": {
    "bluetooth-connector-hive": {
      "command": "/path/to/bluetooth-connector-hive/target/release/hive-mcp",
      "env": {
        "HIVE_MCP_BEARER_TOKEN": "replace-with-random-token",
        "HIVE_SESSION_KEY": "optional-hmac-session-key"
      }
    }
  }
}
```

### Honest Status: Verified vs. Hardware Required

- **Verified in VM / CI:**
  - Rust workspace (`hive-core`, `hive-agent`, `hive-mcp`): unit, loopback TCP/UDP, error-handling, and release builds.
  - Android: Gradle unit tests, Android Lint, debug APK, and persistently signed release APK (`compileSdk 36`, `targetSdk 36`, `minSdk 29`).
  - Lean 4 (`v4.34.1`): formal invariant checks (zero `sorry` / axioms).
- **Requires two physical Android phones to verify end-to-end:**
  - Bluetooth Classic RFCOMM pairing, discoverability, auto-reconnect across sleep/OEM battery killers, and BLE L2CAP CoC throughput.
  - Wi-Fi Direct / Wi-Fi Aware hardware negotiation, WebRTC live screen/audio streaming, Accessibility gesture dispatch, and flashlight/sensor HAL rates.
- **Engine ready / not yet wired end-to-end:**
  - WebRTC `Camera2` capture (`startCamera` / `switchCamera`) exists in `LowLatencyRtcEngine`, but Phone A → Phone B remote camera signaling trigger is not wired in UI yet.
  - Full OAuth 2.0 PKCE gateway for remote AI agents is planned (local bearer token is implemented today).
  - Android currently uses the mirrored Java `HiveCoreBridge` (no packaged NDK `libhive_core.so`).
  - Desktop `hive-agent` replay guard is per-connection (no persistent cross-reconnect server nonce handshake yet).

### Android App (`app/`)

```bash
./gradlew testDebugUnitTest lintDebug assembleDebug
```

## Continuous Integration

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Rust workspace unit, doc, and release builds
- [`.github/workflows/android-ci.yml`](.github/workflows/android-ci.yml) — Android unit tests, lint, debug & release variant validation
- [`.github/workflows/apk-artifact.yml`](.github/workflows/apk-artifact.yml) — Persistently signed release APK publication (publishes debug APK to `latest` only when no signed APK exists and signing secrets are absent)
- [`.github/workflows/lean-formal.yml`](.github/workflows/lean-formal.yml) — Lean 4 proof verification

## Origin & Backup

This monorepo consolidates the Android app and engineering history from [`jeevesh415/blutooth-connector`](https://github.com/jeevesh415/blutooth-connector) together with the Rust `hive-core` engine, `hive-agent`, and `hive-mcp`. The original repository remains intact as an archive/reference.
