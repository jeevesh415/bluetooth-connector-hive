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

One controller (**Phone A**, unlocked via the local **🔑 Access Code** gate) coordinates multiple devices — Android phones, laptops, and desktops. **Internet is the primary path** whenever it is available; Bluetooth, Wi-Fi Direct/Aware, and local Wi-Fi remain fallback links:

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
| **`app/`** | Android application (`minSdk 29`, `compileSdk 36`, `targetSdk 36`, Java 17) — graphical AirMirror-style UI (`HiveUi.java` + 41 vector drawables), Bluetooth RFCOMM control & BLE L2CAP bulk, **IP / Tailscale TCP control plane** (`TcpControlTransport`, port `47823`), Wi-Fi Direct/Aware, WebRTC screen/camera/mic (with optional `RtcIceConfig` STUN/TURN relay and visible **Stop Sharing** action), Accessibility automation, flashlight, clipboard, ring, sensors, jailed file manager (`files.manage`, dual-authorized), `coordinator-abi-v1` telemetry layer, native Rust `libhive_core.so` JNI bridge (with pure-Java fallback), and encrypted resumable multipath transfer (`BCL2` magic, version 3). |
| **`hive-core/`** | Zero-dependency, memory-safe Rust library (`lib`, `cdylib`, `staticlib`) with streaming SHA-256/HMAC-SHA256, OS CSPRNG, mutual fresh-nonce session KDF, `HV` binary framing, replay guard, 1€ & Joseph-form Kalman filters, Goertzel/Hann-windowed DFT instability estimator, BDP windowing, FEC sizing, EM/photon-channel link budget physics (`photon.rs`), `coordinator-abi-v1` GRU+MLP `SafetyShield` (`policy.rs`), scheduler, and zero-dependency Android JNI exports (`jni_bridge.rs`). |
| **`hive-agent/`** | Lightweight native desktop TCP node agent speaking the `hive-core` framed protocol with mandatory mutual fresh-nonce challenge-response KDF (eliminating cross-reconnect replay), pre-alloc header validation, fatal auth/header disconnect, 32-client cap, 10 s timeouts, per-connection replay guard, and UDP `HIVE1` beacon broadcaster. |
| **`hive-mcp/`** | Zero-dependency **Model Context Protocol (MCP 2025-03-26)** JSON-RPC 2.0 server with strict RFC 8259 parser, loopback-only default SSRF policy (`HIVE_MCP_ALLOWED_HOSTS` opt-in for LAN), bearer-token **and** RFC 7636 OAuth 2.0 PKCE (`S256`) loopback gateway auth (`--oauth-loopback 127.0.0.1:<port>`), mutual nonce client handshake, and `hive_photon_link_budget` physics tool. |
| **`docs/`** | Architecture, frozen `COORDINATOR_ABI_V1.md`, protocol, multi-device, validation matrix, and engineering notes. |
| **`formal/`** | Lean 4 formal protocol proof (`BlutoothConnectorFormalProof.lean`, `BlutoothConnectorRefinement.lean` historical snapshot) and `HiveCoreFormalProof.lean` (verified in CI with Lean 4, covering 24 components including access gate, replay guard, chunk geometry, BDP/FEC bounds, 12-digit ID, mutual fresh-nonce handshake, PKCE single-use codes, Shannon monotonicity, remote Camera2 auth, `SafetyShield`, `files.manage` dual auth, and transparent Stop-Sharing state machine). |
| **`web/`** | Static Hive overview page + PWA `manifest.webmanifest` (`app/src/main/assets/web/index.html` is the in-app WebView dashboard). |

## Mathematical, Physics & Protocol Core

- **EM / Photon-Channel Link Budget Engine (`photon.rs` / `HiveCoreBridge.java`)** — exact SI 2019 constants (`h`, `c`, `k_B`, `e`), photon energy $E = h f$, vacuum wavelength $\lambda = c/f$, Friis FSPL, thermal noise floor, and finite-safe Shannon-Hartley capacity $C = B \log_2(1 + \text{SNR})$ across BLE 2.4 GHz, BT Classic, Wi-Fi 2.4/5/6 GHz, and visible 550 nm torch/camera links.
- **RFC 6298 RTT Estimator (`RttEstimator`)** — Jacobson/Karels `SRTT`, `RTTVAR`, and exponential-backoff `RTO`.
- **1€ Adaptive Filter (`OneEuroFilter` / `OneEuroFilter2D`)** — jitter-free steady touch with instant swipe response (ignores out-of-order timestamps & non-finite inputs).
- **Kalman Motion Predictor (`KalmanMotion1D`)** — 2-state constant-velocity filter with Joseph-form symmetric covariance update.
- **Aspect-Fit Homography (`ViewportMapper`)** — touch coordinate mapping across letterboxed/pillarboxed video frames.
- **Hann-Windowed Goertzel DFT Instability Estimator** — exact parity between Rust (`hive-core`) and Android (`SpectralPathScheduler`), `max_abs`-normalized, non-finite-guarded, capped at 256 samples (Rust) / 32 samples (Java), with `0.5` Nyquist weighting.
- **Little's Law / BDP Window Sizer** — saturates `+inf` overflow cleanly to `max_window`; wired into `MultipathFileTransfer` alongside a shared read-only `FileChannel` and 64 KiB buffered request framing.
- **Adaptive FEC Parity Estimator (`recommended_fec_parity`)** — solves tail-bound parity shards over total block size `n = k + m` (exact parity between Rust and Java fallback).
- **UCB1 + Softmax Multipath Scheduler (`HiveScheduler`)** — prefers fast stable links (Wi-Fi Direct / Aware) and demotes failing paths back to Bluetooth; capped at 128 tracked paths and linked to `photon::compute_link_budget`.
- **Coordinator ABI v1 (`policy.rs` / `coordinator/`)** — frozen 44-input, 12-output, 16,332-parameter GRU+MLP ABI wrapped in deterministic `SafetyShield` with opt-in local telemetry recording (off by default, max 5 MiB).
- **Controller Access Gate (`access.rs` / `ControllerAccessGate.java`)** — length-prefixed salted SHA-256 + 10,000-round `hive-ctrl-v2` session key KDF, monotonic lockout, and 5-attempt cap.
- **Mutual Fresh-Nonce Handshake (`protocol.rs` / `hive-agent` / `hive-mcp`)** — every HMAC-authenticated TCP connection exchanges fresh 256-bit OS CSPRNG server & client nonces (`Challenge` → `AuthProof` → `AuthOk`) to derive a unique ephemeral session key (`HIVE-KDF-V2`), blocking cross-reconnect frame replay without persistent server sequence state.
- **OAuth 2.0 PKCE Gateway (`hive-mcp/src/oauth.rs`)** — zero-dependency RFC 7636 `S256` authorization code + rotating refresh token store with optional RFC 8252 loopback-only HTTP server (`--oauth-loopback 127.0.0.1:<port>`). Rejects non-loopback binds and DNS-rebinding `Host` headers.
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

# Default start is enough: hive-agent listens on all interfaces, beacons,
# and publishes an internet pairing code. No extra flags are required.
cargo run --release -p hive-agent -- --name my-pc

# Optional self-hosted relay. Public iroh relays are used automatically.
cargo run --release -p hive-rendezvous -- 0.0.0.0:47824

# Run MCP server for AI agents (stdio JSON-RPC 2.0 + optional loopback OAuth 2.0 PKCE)
HIVE_MCP_BEARER_TOKEN="replace-with-random-token" \
HIVE_MCP_ALLOWED_HOSTS="192.168.1.50:47821" \
  cargo run --release -p hive-mcp -- --oauth-loopback 127.0.0.1:47822
```

### Connect Any AI Agent (MCP Config Example)

```json
{
  "mcpServers": {
    "bluetooth-connector-hive": {
      "command": "/path/to/bluetooth-connector-hive/target/release/hive-mcp",
      "args": ["--oauth-loopback", "127.0.0.1:47822"],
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
  - Rust workspace (`hive-core`, `hive-agent`, `hive-mcp`): unit, Goertzel DFT, photon physics, `coordinator-abi-v1` `SafetyShield`, OAuth PKCE RFC 7636 Appendix B, mutual nonce cross-reconnect replay rejection, loopback TCP/UDP, and release builds.
  - Android: Gradle unit tests (including `HiveCoreBridgeTest`, `CoordinatorContractTest`, `TcpControlTransportTest`, `SpectralPathSchedulerTest`, `CommandRouterAuthorizationTest`), Android Lint, `aapt2` vector drawable checks, debug APK, and persistently signed release APK (`compileSdk 36`, `targetSdk 36`, `minSdk 29`) bundling native Rust `libhive_core.so` for `arm64-v8a`, `armeabi-v7a`, and `x86_64`.
  - Lean 4 (`v4.34.1`): formal invariant checks (zero `sorry` / axioms) covering 24 modeled Hive components.
- **Requires two physical Android phones to verify end-to-end:**
  - Bluetooth Classic RFCOMM pairing, discoverability, auto-reconnect across sleep/OEM battery killers, and BLE L2CAP CoC throughput.
  - Wi-Fi Direct / Wi-Fi Aware hardware negotiation, Tailscale/WireGuard/TURN live WebRTC screen/camera/mic streaming, Accessibility gesture dispatch, AirMirror UI visual layout across screen densities/Android 16–17, and flashlight/sensor HAL rates.
- **Deployment notes / remaining external boundaries:**
  - **Internet-first connectivity:** devices use iroh. They hole-punch a direct QUIC path when possible and fall back to n0 public relays. No server deploy and no Tailscale setup are required. First pairing can happen over the internet with an 8-digit code shown on the device being paired and confirmed there. Unpaired controllers are rejected. `hive-rendezvous` remains an optional self-hosted extra.
  - **TCP LAN control plane:** port `47823` still performs mutual ECDSA-P256 identity authentication for first pairing on a trusted LAN.
  - **What Lean 4 proves (and doesn't):** `formal/HiveCoreFormalProof.lean` proves mathematical invariants of the abstract protocol/authorization/shield specs — it does not formally verify Android OS frameworks, JVM bytecode, or radio hardware.
  - **Desktop `hive-agent` scope:** speaks the Android JSON control plane on `47823`, internet overlay on `47826`, and can perform visible remote input, file listing, and screen snapshots on Windows/Linux/macOS. The computer terminal prints **REMOTE CONTROL ACTIVE**; type `disconnect` or `revoke` to stop or forget pairings.
  - `hive-mcp`'s OAuth 2.0 PKCE HTTP gateway is strictly **loopback-only** (RFC 8252). To expose it over the internet or untrusted LAN, place it behind a TLS-terminating reverse proxy.
  - Older Lean snapshot files (`formal/BlutoothConnectorFormalProof.lean`, `formal/BlutoothConnectorRefinement.lean`) retain historical class names as archival proof artifacts; `formal/HiveCoreFormalProof.lean` tracks the live Hive architecture.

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
