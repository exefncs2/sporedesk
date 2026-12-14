# SporeDesk (Host Daemon)

**Zero-open-port P2P encrypted remote desktop & local security control hub built specifically for Linux KDE Plasma 6 (Wayland).**

[English](./README.md) | [繁體中文](./README.zh-TW.md) | [SporeDesk Android Client](https://github.com/exefncs2/sporedesk-app) | [SporeFlow (Engine)](https://github.com/exefncs2/sporeflow) | [SporeVault (Storage)](https://github.com/exefncs2/sporevault) | [SporeGuard (Log IDS)](https://github.com/exefncs2/sporeguard)

---

## 1. Overview & Threat Model

Exposing traditional remote desktop ports to the public internet invites automated credential-stuffing attacks, while cloud-relayed remote tools require trusting third-party accounts with full screen and input access.

**SporeDesk** is a self-hosted personal remote desktop daemon for KDE Wayland designed around strict security boundaries:
- **Zero Open Firewall Ports (P2P QUIC)**: Powered by `iroh` QUIC hole-punching with mutual TLS 1.3 authentication (256-bit Ed25519 keys) and compact `postcard` binary framing—no TCP listening ports are exposed on the host.
- **Single-Device Exclusive Allowlist**:
  - Pairing mode (`sporedesk-host pair`) requires local OS administrator authentication via Polkit (`pkexec`) and expires automatically after 120 seconds.
  - Only the single most recently paired mobile Ed25519 public key is authorized (verified in constant time); pairing a new phone immediately revokes the previous key. Unauthorized peers are dropped silently during handshake.
- **Memory Zeroization & Stuck-Key Teardown**:
  - Frame buffers, command payloads, and temporary clipboard text are explicitly wiped with `0x00` (`zeroize`) immediately after use.
  - On disconnect, SporeDesk releases all modifier keys and terminates the user-scoped `ydotoold` instance so the Linux kernel immediately removes the virtual `/dev/uinput` device.
- **Integrated Spore Ecosystem Hub**: Trigger remote `SporeGuard` security scans, inspect `Podman` containers, and run sub-millisecond `SporeVault` searches directly from the Android client.

---

## 2. Codebase Map & System Requirements

| File | Responsibility |
| :--- | :--- |
| [src/config.rs](./src/config.rs) | Private key directory (`~/.config/sporedesk/`), 120s pairing TTL, and QUIC ALPN identifiers. |
| [src/core.rs](./src/core.rs) | Atomic `0600` Ed25519 key storage, Polkit verification, constant-time peer allowlist check, H.264 stream forwarding, and `ydotoold` lifecycle management. |
| [src/main.rs](./src/main.rs) | CLI entry point (`pair`, `serve`, `status`). |
| [scripts/sporedesk-h264](./scripts/sporedesk-h264) | Captures desktop frames purely in RAM via KDE KWin `ScreenShot2` D-Bus (zero disk writes) with CPU static-frame filtering + GPU hardware encoding via GStreamer `nvh264enc` (OpenGL scaling + NVENC, with automatic `ffmpeg libx264` fallback). |
| [Dockerfile](./Dockerfile) / [Containerfile](./Containerfile) | Reproducible Fedora 45 Rust builder exporting the stripped `sporedesk-host` binary without requiring a host Rust toolchain. |

### OS Requirements
- **Supported Host OS**: Linux running **KDE Plasma 6 (Wayland)** with `systemd`, `ffmpeg`, `ydotool`, and `wl-clipboard` (e.g., Bazzite, Fedora KDE, Arch Linux KDE).
- **Why host-native execution?**: Capturing the physical Wayland compositor (`org.kde.KWin.ScreenShot2`) and injecting `/dev/uinput` events require direct session integration; Docker is used strictly as a clean hermetic build stage (`--target export`).

---

## 3. Build & Installation

```bash
# 1. Build the host binary via Docker or Podman (no host Rust toolchain needed)
docker build --target export --output type=local,dest=./dist .

# 2. Install binary, capture helpers, and user systemd unit
install -m 755 dist/sporedesk-host ~/.local/bin/sporedesk-host
install -m 755 scripts/sporedesk-h264 scripts/sporedesk-grab ~/.local/bin/
install -m 644 systemd/sporedesk-host.service ~/.config/systemd/user/

# 3. Pair your Android phone (prompts for local Polkit password and prints a 120s QR code)
~/.local/bin/sporedesk-host pair

# 4. Enable background systemd --user service
systemctl --user daemon-reload
systemctl --user enable --now sporedesk-host.service
```

> [!CAUTION]
> Host and peer keys are stored exclusively in `~/.config/sporedesk/` (`0700` directory, `0600` files). Never commit private keys to version control.

**All Rights Reserved** — 個人自用與展示專案（未授權商業使用、修改或再散佈，不接受外部 PR 或維護請求）。

---

## 🍄 孢子 × 菌蟻共生生態系總覽

```mermaid
flowchart TB
    APP["📱 Pixel 9a · SporeDesk App<br/>(遠端桌面 + 搜電腦檔案 + 孢子中樞)"]
    DESK["🖥️ SporeDesk Host<br/>(零開埠 iroh QUIC 入口)"]

    subgraph SPORE["🍄 孢子大腦層（常駐 127.0.0.1）"]
        FLOW["SporeFlow<br/>(向量運算核心)"]
        VAULT["SporeVault<br/>(長期記憶庫)"]
        GUARD["SporeGuard<br/>(異常巡檢雷達)"]
        SWARM["Spore Swarm<br/>(本機離線搜尋)"]
    end

    ANT["🐜 MycoAnt Micro-OS（菌蟻微型系統）<br/>• 12.8MB 純記憶體 KVM 微型系統<br/>• 按需 0.5s 孵化・隔離執行測試任務<br/>• 交回結果後立刻 0x00 歸零釋放"]

    APP <== "P2P 加密" ==> DESK
    DESK --> SPORE
    SPORE == "按需呼叫孵化・交回結果即歸零" ==> ANT
```

- **相關專案**：[SporeFlow](https://github.com/exefncs2/sporeflow) · [SporeVault](https://github.com/exefncs2/sporevault) · [SporeGuard](https://github.com/exefncs2/sporeguard) · [Spore Swarm](https://github.com/exefncs2/spore-swarm) · [MycoAnt](https://github.com/exefncs2/mycoant)

## Disclaimer（免責聲明）

本專案依「現況（AS IS）」提供，不附帶任何明示或默示之擔保（包括但不限於適售性、特定用途適用性或無侵權保證）。任何因檢視、編譯、測試或使用本專案所導致之直接、間接、附帶或資料遺失等損害，作者概不承擔任何法律或賠償責任。
