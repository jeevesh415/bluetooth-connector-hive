# bluetooth-connector-hive

<p align="left">
  <a href="https://github.com/jeevesh415/bluetooth-connector-hive/releases/latest/download/blutooth-connector.apk"><strong>⬇️ DOWNLOAD ANDROID APK (Persistently Signed Release)</strong></a>
</p>

> **Direct APK link (Android 10+):** https://github.com/jeevesh415/bluetooth-connector-hive/releases/latest/download/blutooth-connector.apk
> **Releases page (SHA-256 & release notes):** https://github.com/jeevesh415/bluetooth-connector-hive/releases/latest
>
> *First-time migration:* If you previously installed an older **debug** APK, **uninstall it once** before installing this signed release. Every future release uses the exact same persistent signing key, so updates install cleanly in-place with **zero package conflicts** and keep your fixed **Device ID (`XXXX-XXXX-XXXX`)**.

**Unified monorepo for the Bluetooth Connector Hive — Android controller/receiver app, memory-safe Rust `hive-core` engine, and lightweight desktop `hive-agent`.**

## Vision

One controller (**Phone A**) seamlessly coordinates multiple devices — Android phones, laptops, and desktops — connected like a hive with **no external Wi-Fi router required**:

```text
          [ Phone A — Hive Controller (Android App) ]
             │
             ├── Discovery / Auth / Fallback ── Bluetooth (always available)
             ├── Auto High-Speed Upgrade     ── Wi-Fi Direct / Local Hotspot / Aware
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
| **`app/`** | Android application (`minSdk 29`, `targetSdk 36`, Java 17) — Hive Readiness & Permissions Wizard, Live Connected Hive Devices dashboard, Bluetooth RFCOMM/L2CAP control, Wi-Fi Direct/Aware, WebRTC screen/mic, Accessibility automation, encrypted multipath bulk transfer. |
| **`hive-core/`** | Zero-dependency, memory-safe Rust library (`lib`, `cdylib`, `staticlib`) ready for Android JNI and desktop binaries. |
| **`hive-agent/`** | Lightweight native desktop TCP node agent speaking the exact `hive-core` framed protocol (with optional HMAC-SHA256 auth and UDP auto-discovery beacon). |
| **`hive-mcp/`** | Zero-dependency **Model Context Protocol (MCP 2025-03-26)** JSON-RPC 2.0 server connecting any AI agent (Antigravity, Claude, Gemini CLI, Codex) to the Hive with bearer-token auth. |
| **`docs/`** | Architecture, protocol, multi-device, validation matrix, and engineering audit docs. |
| **`formal/`** | Lean 4 formal protocol proof and concrete refinement modules. |
| **`web/`** | Lightweight static Hive overview page (`app/src/main/assets/web/index.html` is the in-app WebView dashboard). |

## Mathematical & Protocol Core

- **RFC 6298 RTT Estimator (`RttEstimator`)** — Jacobson/Karels `SRTT`, `RTTVAR`, and exponential-backoff `RTO`.
- **1€ Adaptive Filter (`OneEuroFilter` / `OneEuroFilter2D`)** — jitter-free steady touch with instant swipe response (Casiez et al., CHI 2012).
- **Kalman Motion Predictor (`KalmanMotion1D`)** — 2-state constant-velocity `(position, velocity)` filter predicting pointer position up to 120 ms ahead to compensate wireless latency without overshoot.
- **Aspect-Fit Homography (`ViewportMapper`)** — exact touch coordinate mapping across letterboxed/pillarboxed video frames.
- **Hann-Windowed DFT Instability Estimator** — implemented in both Rust (`hive-core`) and Android (`SpectralPathScheduler`), suppressing spectral leakage on short sample windows.
- **Little's Law / BDP Window Sizer** — computes optimal in-flight chunk count per link without bufferbloat.
- **Adaptive FEC Parity Estimator (`recommended_fec_parity`)** — normal tail-bound parity shard sizing targeting ~99% block recovery on bursty wireless links.
- **UCB1 + Softmax Multipath Scheduler (`HiveScheduler`)** — automatically prefers fast stable links (Wi-Fi Direct / Hotspot / Aware) and demotes failing links back to Bluetooth.
- **Controller Access Gate (`access.rs` / `ControllerAccessGate.java`)** — salted SHA-256 role gating (`Node` vs `Controller` / Phone A) with constant-time compare and 5-attempt lockout.
- **Wire Protocol (`hive-core/src/protocol.rs`)** — 20-byte binary frame (`HV` magic, version 1, kind, seq, length, IEEE 802.3 CRC32) + optional HMAC-SHA256 tag + 64-wide sliding-window replay guard.
- **Resumable Transfers (`hive-core/src/transfer.rs`)** — overflow-safe `ChunkTracker` with compact 64-bit word bitset.

## Build & Test

### Rust Workspace (`hive-core` + `hive-agent` + `hive-mcp`)

```bash
# Run unit and loopback integration tests
cargo test --workspace --all-targets

# Build optimized release binaries & libraries (LTO, stripped)
cargo build --release --workspace

# Run desktop node agent (default: 127.0.0.1:47821)
cargo run --release -p hive-agent -- --beacon --name my-pc

# Run MCP server for AI agents (stdio JSON-RPC 2.0)
HIVE_MCP_BEARER_TOKEN="replace-with-random-token" cargo run --release -p hive-mcp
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

### Current Capability Status (Honest)

- **Ready now:** Bluetooth RFCOMM/L2CAP control, Wi-Fi Direct / Aware fast links, WebRTC screen share + mic + Accessibility remote touch control, device state & app launch, encrypted resumable file transfer, **🔑 Access Code** role gate, `hive-agent` desktop node (auth + UDP beacon), and `hive-mcp` AI agent bridge (bearer-token auth).
- **Engine ready / next to wire:** WebRTC `Camera2` capture (`startCamera` / `switchCamera`) and `CAMERA` permission are implemented in `LowLatencyRtcEngine`; remote signaling trigger from Phone A → Phone B camera is next. Full OAuth 2.0 PKCE remote gateway is planned on top of the current bearer-token check.

### Android App (`app/`)

```bash
./gradlew testDebugUnitTest lintDebug assembleDebug
```

> **Android 13+ note:** The app declares and requests `POST_NOTIFICATIONS` alongside Bluetooth and Wi-Fi permissions inside the **Setup & Permissions** wizard on the main Hive screen. Declining notifications does not block Bluetooth service startup.

## Continuous Integration

- [`.github/workflows/ci.yml`](.github/workflows/ci.yml) — Rust workspace tests & release build
- [`.github/workflows/android-ci.yml`](.github/workflows/android-ci.yml) — Android unit tests, lint, and debug APK
- [`.github/workflows/apk-artifact.yml`](.github/workflows/apk-artifact.yml) — Release-signed APK publication (requires the four `ANDROID_KEYSTORE_*` secrets)
- [`.github/workflows/lean-formal.yml`](.github/workflows/lean-formal.yml) — Lean 4 proof verification

## Origin & Backup

This monorepo consolidates the Android app and engineering history from [`jeevesh415/blutooth-connector`](https://github.com/jeevesh415/blutooth-connector) together with the new Rust `hive-core` engine and `hive-agent` node. The original repository remains intact as an archive/reference.
