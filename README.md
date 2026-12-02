# Rustify (RemoteDesk) — Native Cross-Platform Remote Desktop Software

A complete, native desktop remote-access application written in Rust with end-to-end encryption, self-hostable QUIC rendezvous/relay server, and OS-level service integration.

## Download & Auto-Updates

Ready-to-run builds for **Windows**, **Linux** (`.deb` & `.tar.gz`), and **macOS** are automatically built and published on every push to `main`:

- **Download Latest Release**: https://github.com/Allu555/Rustify/releases/latest

Whenever you push updates to `main` (or a `v*` tag), GitHub Actions automatically rebuilds all platforms and updates the `latest` release so other users can download the updated software immediately.

## Workspace Architecture

| Crate | Purpose |
| :--- | :--- |
| `crates/common` | Protocol messages (`SessionMessage`, `SignalingMessage`), versioned `bincode` framing with 16 MiB guard, Ed25519 identity & 9-digit `DeviceId`, `Noise_XX_25519_ChaChaPoly_BLAKE2s` handshake + replay-protected `SessionCipher` + key rotation, Argon2id password hashing & brute-force rate limiter. |
| `crates/server` | Self-hosted headless QUIC (`quinn`) rendezvous & encrypted-blind relay server, UDP STUN-style address reflector, SQLite device key store, per-IP token-bucket rate limiter, TOML config, Dockerfile. |
| `crates/core` | Session engine: `Capturer` (Windows DXGI Desktop Duplication, Linux X11/Wayland portal, macOS CoreGraphics), `VideoEncoder`/`VideoDecoder` (OpenH264 + DeltaZstd fallback + adaptive bitrate), `InputInjector` (Windows `SendInput` + secure desktop IPC, Linux XTest, macOS `CGEvent`), `ClipboardProvider` (`arboard` + BLAKE3 loop prevention), chunked resumable BLAKE3 `FileTransferManager`, `AudioCapture` (`cpal` + jitter buffer), chat, and local `.rdrec` session recording. |
| `crates/app` | Native desktop GUI (`eframe`/`egui` + `wgpu` rendering) combining Host & Viewer in one binary, visible system tray icon, non-dismissible active session banner, live permission toggles, TOFU fingerprint verification modal, address book, favorites, history, dark/light theme. |
| `crates/service` | Windows Service (`LocalSystem`) + Named Pipe IPC (`\\.\pipe\RemoteDeskServiceIPC`) for `SendSAS` (`Ctrl+Alt+Del`) and UAC/Winlogon secure desktop input injection; Linux `systemd` unit file. |
| `installer/` | WiX v4 `.wxs` MSI manifest for Windows; `.deb` and AppImage build scripts for Linux. |
| `crates/integration-tests` | End-to-end loopback integration test (server + STUN + host + viewer over QUIC + Noise + Argon2id + encrypted frames + input + disconnect). |

## Build & Test Commands

```bash
# Check entire workspace with strict clippy lints
cargo clippy --workspace -- -D warnings

# Run all unit, property/fuzz, and end-to-end integration tests
cargo test --workspace

# Run cargo-deny / cargo-audit (if installed)
cargo deny check
cargo audit
```

## Running the Self-Hosted Server

```bash
cp crates/server/server.example.toml server.toml
cargo run --release --bin remotedesk-server -- server.toml
```

Or via Docker:
```bash
docker build -f crates/server/Dockerfile -t remotedesk-server .
docker run -d -p 21116:21116/udp -p 21117:21117/udp -v remotedesk-data:/data remotedesk-server
```

### Ports & Firewall
- **21116/UDP**: QUIC rendezvous signaling & encrypted-blind relay.
- **21117/UDP**: Lightweight STUN-style external IP:port reflection for NAT hole punching.

## Threat Model & Safety Guarantees
- **Explicit Consent or Unattended Auth**: Every incoming session requires the host user to click **Accept**, OR valid Argon2id unattended password / one-time password authentication.
- **No Stealth Mode**: Active host sessions always display a visible system tray tooltip/icon and a non-dismissible top banner with live permission toggles and an **End Session** button.
- **Zero-Knowledge Relay**: The relay server forwards `RelayPacket` ciphertext opaquely; end-to-end confidentiality and authenticity are enforced by `Noise_XX` + `ChaCha20-Poly1305` + Ed25519 mutual identity verification + TOFU fingerprint pinning.
- **Replay & Brute-Force Protection**: 64-packet sliding replay window per epoch, explicit key rotation, and per-peer exponential lockout on failed password attempts.

## Known Platform Limitations
- **Windows**: `Ctrl+Alt+Del` (`SendSAS`) and UAC/Winlogon secure desktop injection require `remotedesk-service` installed and running as `LocalSystem` (handled automatically by the WiX MSI installer).
- **Linux Wayland**: Direct X11 XShm/XTest works out of the box on X11 and XWayland; pure Wayland sessions require `org.freedesktop.portal.ScreenCast` + `RemoteDesktop` (`libei`) user permission prompts.
- **macOS**: Requires Screen Recording and Accessibility permissions in System Settings -> Privacy & Security.
