# 版本變更紀錄（Changelog）

本文件記錄 **SporeDesk（孢控 Host）** 的所有重要版本更新。格式參考 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/)，版本號遵循語意化版本（Semantic Versioning）。

## [v1.2.5] - 2026-12-14

### 新增功能
- **串流編碼分工模式即時 SEI 標記（`sporedesk-h264`）**：於 H.264 Annex-B 串流開頭注入輕量 SEI 標記（`SPORE_TIER:GPU` / `GL+GPU` / `CPU+GPU` / `CPU`），供手機端按鈕與懸浮球即時顯示目前實際運作的硬體／軟體分工模式。

## [v1.2.4] - 2026-12-14

### 效能與混合架構升級
- **CPU × GPU（NVIDIA NVENC）混合分工編碼管線（`sporedesk-h264`）**：
  - **CPU 前端智慧擷取與差異過濾**：改用常駐單一讀取執行緒與雙緩衝（Ping-Pong `bytearray` + `FileIO.readinto` 1MB 加大管道），消除每幀重複建立執行緒與 `b"".join` 記憶體配置；加入 C 層 `memcmp` 靜態畫面過濾（畫面靜止滿 160ms 自動節流省下無謂 PCIe 傳輸與流量，任意 1px 變動或游標移動立即滿速 `50/60fps`），結束時將像素緩衝以 `0x00` 清零。
  - **顯示卡硬體卸載（GStreamer `nvh264enc`）**：透過 GStreamer `nvcodec` 動態協商 NVENC API 13.0（避開系統 `ffmpeg` 綁定 13.1 之驅動版本限制），將 OpenGL 縮放、`RGBx → BT.709 YUV420` 色彩空間轉換與 `Main Profile CABAC` 超低延遲編碼卸載至顯示卡硬體單元；每幀末尾附加 4-byte Annex-B Filler Data NAL（`00 00 01 0C`）消除接收端等待下一幀起始碼的 20ms 緩衝延遲。
  - **三層自動降級保底**：支援 `GPU OpenGL 縮放 + NVENC` → `CPU 雙執行緒預縮放 + NVENC` → `CPU ffmpeg libx264` 自動退避，防止顯示卡編碼工作階段滿載時黑畫面斷流。
- **調升服務記憶體配額（`systemd/sporedesk-host.service`）**：將 `MemoryHigh` / `MemoryMax` 由 `256M / 512M` 調升至 `768M / 1024M`，避免載入 CUDA 與 OpenGL 驅動程式庫時觸發 Cgroup 交換區節流。

## [v1.2.3] - 2026-12-06

### 修正
- **修正 `@file` 遠端搜尋中文家目錄盲點**：補入 `~/專案`、`~/文件`、`~/桌面`、`~/下載` 搜尋根目錄（同時保留英文目錄相容性），解決繁中 Linux 桌機無法透過手機 `@file` 檢索個人資料夾的問題。

## [v1.2.2] - 2026-12-06

### 修正
- **音訊串流自動重啟與診斷日誌**：`StartAudioStream` 加入 `parec` 異常退出自動重啟迴圈（200ms 退避）並輸出診斷日誌，避免 PipeWire sink 切換或短暫中斷造成遠端永久無聲。

## [v1.2.1] - 2026-12-06

### 畫質與流暢度最佳化
- **針對 `1920x1080 @ 100Hz` sRGB 螢幕微調 `sporedesk-h264`**：
  - 原生 1080p 跳過多餘 `scale` 濾鏡（零模糊、省 CPU），720p 改用 `bilinear` 保留文字銳利度。
  - 明確標記 `BT.709` 色彩空間與色域，修正 Android 硬體解碼偏灰問題。
  - 由 `baseline / ultrafast` 升級為 `main / superfast`（開啟 CABAC 熵編碼，同碼率小字清晰度提升約 20%）。
  - 45fps 自動對齊為 `50fps`（精準對應 100Hz 螢幕 1/2 整數倍，消除幀節奏微抖動），GOP 延長至 2 秒並加寬 VBV 緩衝減少閃爍。

## [v1.2.0] - 2026-12-05

### 新增功能
- **低延遲桌面音訊串流（`StartAudioStream`）**：透過 PipeWire `parec`（48kHz / 2ch / s16le / 20ms）即時擷取系統預設輸出監聽音訊，經加密 P2P 通道串流至手機端播放，送完即時 `0x00` 緩衝區歸零。
- **擴充遠端桌機快捷鍵**：新增 `Tab`、`Ctrl+Z`、`Ctrl+A` 與方向鍵（`↑`、`↓`、`←`、`→`）支援。

## [v1.1.0] - 2026-12-03

### 新增功能
- **遠端本機檔案極速檢索（`@file` 指令）**：支援由手機端透過加密 P2P 通道直接搜尋主機指定目錄下的檔名與副檔名（例如 `.rs`、`.md`），回傳前 10 筆路徑與大小，全程零外網依賴。
- **預留菌蟻微系統調遣介面（`@ant` 指令）**：支援遠端觸發主機 `MycoAnt` KVM 微型系統執行隔離運算任務並回傳結果。

## [v1.0.1] - 2026-12-02

### 容器化建置與文件
- 新增標準 `Dockerfile`（與 `Containerfile` 同步），支援 `docker build --target export --output type=local,dest=./dist .` 直接免裝 Rust 匯出主機執行檔。
- 新增英文版 `README.md` 並全面重寫 `README.zh-TW.md`：改用標準資安威脅模型白話說明零開埠 P2P 架構、單一公鑰白名單、緩衝區 `0x00` 清零與 KDE Wayland 宿主機原生執行原因。

## [v1.0.0] - 2026-12-02

正式第一版（基準線）。

### 核心功能與規格
- **零開埠 P2P 加密遠端桌面**：基於 `iroh 1.5` QUIC NAT 穿透與 `postcard` 純二進位協定，256-bit Ed25519 金鑰搭配常數時間白名單驗證，不開放任何本機 TCP 監聽埠。
- **低延遲 H.264 影像串流**：透過 KWin `ScreenShot2` 擷取搭配 `ffmpeg libx264 ultrafast zerolatency` 單 Slice Annex-B 編碼，供手機端原生硬體解碼順暢播放。
- **Wayland 完整輸入控制**：單例管理 `ydotoold` 與虛擬輸入裝置，斷線自動釋放按鍵並完整清除 `uinput` 避免卡鍵；透過 `wl-copy` 搭配自動清剪貼簿支援中文與 Unicode 文字輸入。
- **防休眠與背景常駐**：連線期間自動 `systemd-inhibit` 防休眠／防鎖屏，支援 `systemd --user` 開機自動啟動。
- **孢子生態系遠端中樞**：內建 `SporeOverview`、`GuardScan` 與 `VaultSearch` 遠端查詢指令。

### 文件
- 統一 `README.zh-TW.md` 為台灣標準資工用語。
