# Protocol and Systems Design

## State machine

DISCONNECTED -> CONNECTING -> LINKED -> NEGOTIATING -> READY -> CLOSED

Bluetooth RFCOMM is the control/discovery transport. Bulk data is a separate, explicitly advertised local-network service.

## Framing

Control frames use a 4-byte big-endian signed length followed by UTF-8 JSON. Frames must be between 1 and 65536 bytes and must use the exact supported protocol version.

## Sequencing and reliability

Each ordered RFCOMM session owns its own transmit sequence. Commands also carry a UUID requestId. Receiver-side deduplication is scoped by peer address plus requestId, preventing one peer from accidentally satisfying another peer's retry.

Command retries use the peer's measured RTT distribution to derive a bounded timeout. The timeout is an operational heuristic, not a latency guarantee.

## Control plane / data plane separation

Control plane:
- peer establishment and capability exchange
- commands, results and errors
- heartbeat
- state synchronization hooks

Data plane:
- file and other large payload streams

Keeping large streams off RFCOMM prevents bulk serialization from blocking interactive commands.

## Bulk protocol

The active TCP server accepts only version-3 multipath transfers (`0x42434C32` / `BCL2` header magic with version `3`, referred to as BCL3 in design notes).

Every chunk is authenticated with HMAC-SHA256 using a domain-separated subkey derived from the 256-bit bearer secret delivered over the secure Bluetooth control channel. Encryption uses AES-256-GCM with deterministic transfer/chunk-derived IVs (`BCL3-GCM-IV`); transfers abort if the source file size or mtime changes mid-transfer to avoid nonce reuse.

Each chunk uses AES-256-GCM with an encryption key derived from the bearer secret and random `transferId`, and a deterministic 96-bit IV derived from `transferId` and `chunkIndex` (safe under retries as long as the source file does not mutate mid-transfer). The canonical `BCL3-DESC-1` chunk descriptor is used as authenticated associated data and is also covered by the HMAC authorization proof.

Wire order:

MAGIC, VERSION, authorizationTag,
transferId, fileSize, offset, length,
chunkIndex, chunkCount, SHA-256, fileName,
GCM IV, ciphertextLength, ciphertext

The receiver authenticates metadata before accepting encrypted bytes, decrypts/authenticates the chunk, writes it at the specified offset, and only promotes the partial object after whole-file SHA-256 verification.

## Path scheduling

For paths p_i, the scheduler maintains short throughput and RTT histories. A DFT projection estimates high-frequency variability and feeds a softmax allocation utility.

This is an application-layer scheduler. It cannot enlarge a radio's PHY channel or make two addresses physically independent. Android Network-specific sockets are used when the platform exposes matching Network objects.

## Android network paths

The path catalog uses ConnectivityManager network snapshots and associates advertised endpoint transports with Android Network objects. When a matching Network exists, the sender uses that Network's SocketFactory, keeping the candidate path within that Android network. Wi-Fi Direct and Wi-Fi Aware require platform-specific session establishment; an interface label alone is never treated as proof that a path exists.

## Security boundary

Android's secure RFCOMM API provides an authenticated/encrypted Bluetooth link when the platform can establish an authenticated link key. The bulk bearer secret is distributed only over that channel.

The remaining trust decision is user/device pairing. There is no unattended public-key enrollment in the current protocol.

## Internet-first overlay

When the internet is available, previously paired devices prefer the internet path:

1. After the first authenticated session, both sides store a 256-bit pairing secret (`PAIR_INTERNET`).
2. Each device publishes encrypted presence and listens for overlay sessions on port `47826`.
3. Overlay handshake magic is `HINET1`. Both sides prove knowledge of the pairing secret, then AES-256-GCM wraps the existing JSON control frames.
4. If a direct candidate fails, both sides can meet at a self-hosted `hive-rendezvous` relay (`REGISTER` / `LOOKUP` / `RELAY`). The relay forwards opaque bytes only.
5. Bluetooth, Wi-Fi Direct, Wi-Fi Aware, and LAN stay available as fallback and as extra multipath capacity.

The default internet path is iroh: public relays plus NAT hole punching, with direct peer-to-peer preferred for speed. First pairing can use an 8-digit code shown on the device being paired and confirmed there. `hive-rendezvous` is optional.

## Measurements

Required benchmarks on real Android devices:
- control RTT p50/p95/p99
- command delivery rate
- reconnect time
- bulk Mbps
- path utilization
- chunk retry rate
- integrity failures
- energy per MB
- convergence time after link interruption

The mathematical scheduling layer should be tuned from measured distributions rather than assumed radio properties.
