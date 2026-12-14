# SporeDesk（孢控被控端 · 繁體中文說明）

**免開防火牆埠的點對點（P2P）加密遠端桌面與本機資安遙控中樞（專為 Linux KDE Plasma Wayland 打造）**

[English](./README.md) | [繁體中文](./README.zh-TW.md) | [SporeDesk Android 用戶端](https://github.com/exefncs2/sporedesk-app) | [SporeFlow（向量引擎）](https://github.com/exefncs2/sporeflow) | [SporeVault（儲存庫）](https://github.com/exefncs2/sporevault) | [SporeGuard（日誌巡檢）](https://github.com/exefncs2/sporeguard)

---

## 一、這是什麼？解決什麼問題？（背景與資安設計）

傳統遠端桌面若要在外網（如手機 4G/5G 行動網路）連回家中電腦，不是得在路由器開啟對外通訊埠（Port Forwarding，極易遭全網自動化掃描爆破），就是得註冊第三方雲端帳號並將畫面交由廠商伺服器轉發。

**SporeDesk（孢控）** 是一套專為個人 Linux（KDE Plasma 6 Wayland）主機設計的私人遠端桌面被控端，採 **「零開埠、單一裝置白名單、緩衝區即時清零」** 的安全架構：

1. **免公網 IP、零開放 TCP 監聽埠**：底層採用 `iroh` QUIC 點對點（P2P）NAT 穿透與 TLS 1.3（256-bit Ed25519 公私鑰雙向身分驗證），電腦本機不對外開放任何傳統 TCP 監聽埠。
2. **單一授權手機排他白名單（Single-Device Allowlist）**：
   - 配對入口（`sporedesk-host pair`）必須先在本機通過系統管理員密碼驗證（Polkit `pkexec`）才會短暫開啟 120 秒。
   - 永遠只信任最後一支完成掃碼綁定的手機 Ed25519 公鑰（常數時間比對防時序旁路攻擊），重新配對即自動註銷舊手機；平時常駐模式（`serve`）收到任何未授權連線請求皆於握手階段直接丟棄。
3. **敏感緩衝區即時清零與斷線防卡鍵**：
   - 所有控制指令封包、畫面影格與中文剪貼簿輸入緩衝，處理完畢立即以 `0x00` 覆寫清除（`zeroize`）。
   - 遠端連線結束或異常斷線時，自動釋放所有修飾鍵並關閉 `ydotoold` 虛擬輸入裝置，讓 Linux 核心立即移除 `/dev/uinput` 節點，杜絕遠端斷線造成的鍵盤卡死風險。
4. **整合本機資安與服務遙控中樞**：除了低延遲 H.264 遠端桌面外，可直接從手機端一鍵查詢 `SporeFlow` / `SporeVault` / `Podman` 容器狀態、遠端觸發 `SporeGuard` 安全巡檢，以及執行毫秒級筆記檢索。

---

## 二、實際程式碼結構與系統環境需求

### 1. 檔案職責對照

| 檔案路徑 | 實際實作內容 |
| :--- | :--- |
| [src/config.rs](./src/config.rs) | 定義金鑰儲存路徑（`~/.config/sporedesk/`）、120 秒配對有效期限與 QUIC ALPN 協定識別碼。 |
| [src/core.rs](./src/core.rs) | 實作 Ed25519 金鑰原子讀寫（`0600` 權限）、Polkit 本機密碼驗證、單一公鑰白名單檢查、H.264 串流轉發、`ydotoold` 單例管理與斷線自動清理。 |
| [src/main.rs](./src/main.rs) | CLI 進入點（`pair` 一次性掃碼配對、`serve` 常駐背景服務、`status` 狀態檢查）。 |
| [scripts/sporedesk-h264](./scripts/sporedesk-h264) | 透過 KDE KWin `ScreenShot2` D-Bus 純記憶體擷取桌面畫面（無須寫入硬碟、零彈窗干擾），採 CPU 差異過濾搭配 GStreamer `nvh264enc`（NVIDIA NVENC 硬體編碼與 OpenGL 硬體縮放，`ffmpeg libx264` 自動保底）輸出超低延遲 H.264 串流。 |
| [Dockerfile](./Dockerfile) / [Containerfile](./Containerfile) | **容器化建置環境**：在 Fedora 45 容器內編譯並匯出 `sporedesk-host` 單一執行檔（宿主機無須安裝 Rust 工具鏈）。 |

### 2. 作業系統環境限制（為什麼不包成跨平台執行容器？）

- **支援環境**：配備 **KDE Plasma 6（Wayland）＋ `systemd` ＋ `GStreamer nvcodec`（或 `ffmpeg` 保底）＋ `ydotool` ＋ `wl-clipboard`** 的 Linux 桌面（如 Bazzite、Fedora KDE、Arch KDE）。
- **為什麼不在 Docker 容器內執行被控端？**：遠端桌面被控端必須直接存取宿主機實體螢幕合成器（KWin Wayland D-Bus）與核心虛擬輸入裝置（`/dev/uinput`）。在 Windows / macOS 的 Docker Desktop 虛擬機內無法存取外層桌面畫面，因此在宿主機以使用者權限（`systemd --user`）原生執行，僅利用 `Dockerfile` 做無污染編譯匯出，才是最乾淨且低延遲的做法。

---

## 三、正式編譯與安裝方式

```bash
# 1. 透過 Docker 或 Podman 免裝 Rust 直接編譯出執行檔至 ./dist
docker build --target export --output type=local,dest=./dist .

# (若使用 Podman 亦可執行：podman build --target export --output type=local,dest=./dist -f Containerfile .)

# 2. 安裝執行檔、擷取腳本與 systemd 使用者服務
install -m 755 dist/sporedesk-host ~/.local/bin/sporedesk-host
install -m 755 scripts/sporedesk-h264 scripts/sporedesk-grab ~/.local/bin/
install -m 644 systemd/sporedesk-host.service ~/.config/systemd/user/

# 3. 首次配對手機（會跳出系統密碼驗證並於終端機顯示 120 秒有效之一次性 QR Code）
~/.local/bin/sporedesk-host pair

# 4. 啟用開機背景常駐待命服務
systemctl --user daemon-reload
systemctl --user enable --now sporedesk-host.service
```

> [!CAUTION]
> 私鑰與授權公鑰僅存放於本機 `~/.config/sporedesk/`（目錄權限 `0700`、金鑰權限 `0600`），請勿手動複製或納入版本控制。

---
**All Rights Reserved** — 個人自用與展示專案（未授權商業使用、修改或再散佈，不接受外部 PR 或維護請求）。
