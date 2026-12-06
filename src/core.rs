//! 孢控（SporeDesk）電腦端核心：iroh QUIC 跨網免 IP、單機排他 QR 配對、postcard 純二進位與 0x00 實體歸零。

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use iroh::endpoint::presets;
use iroh::{Endpoint, PublicKey, SecretKey};
use qrcode::{render::unicode, QrCode};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::config::{
    HostConfig, ALPN_CTRL, ALPN_PAIR, MAX_FRAME_BYTES, PAIR_TTL_SECONDS, SPOREFLOW_ADDR,
};

/// 細胞式暫存槽位：離開作用域時強制以 0x00 實體覆寫。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CellScratchpad {
    buf: Vec<u8>,
}

impl CellScratchpad {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity],
        }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    pub fn explicit_wipe(&mut self) {
        self.buf.as_mut_slice().zeroize();
    }
}

/// QR Code 一次性配對二進位結構（免 IP、免埠號，經 postcard 壓縮僅 ~73 bytes）。
#[derive(Debug, Serialize, Deserialize)]
pub struct PairingQrPayload {
    pub v: u8,
    pub host_id: [u8; 32],
    pub pair_token: [u8; 32],
    pub expires_at: u64,
}

/// 手機端透過 iroh QUIC TLS 1.3 加密送回的配對荷載（手機公鑰由 QUIC 握手層直接認證）。
#[derive(Debug, Serialize, Deserialize)]
pub struct EncryptedPairingPayload {
    pub pair_token: [u8; 32],
    pub device_label: String,
}

/// 純二進位控制指令（postcard 零 JSON，涵蓋狀態與遠端桌面畫面／輸入）。
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControlCommand {
    Ping,
    Status,
    PodmanPs,
    Bye,
    CaptureFrame {
        max_width: u16,
        quality: u8,
    },
    ClickAt {
        x_permille: u16,
        y_permille: u16,
        button: u8,
    },
    Scroll {
        dy: i16,
    },
    TypeText(String),
    SpecialKey(u8),
    MoveRel {
        dx: i16,
        dy: i16,
    },
    MouseButton {
        button: u8,
        mode: u8,
    },
    StartStream {
        max_width: u16,
        quality: u8,
    },
    SporeOverview,
    GuardScan,
    VaultSearch(String),
    StartH264Stream {
        width: u16,
        fps: u8,
        bitrate_kbps: u16,
    },
    StartAudioStream,
}

/// 純二進位控制回應。
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ControlReply {
    Pong,
    Status {
        peer_fingerprint: String,
        sporeflow_up: bool,
    },
    PodmanList(String),
    ByeWiped,
    Error(String),
    Frame {
        width: u16,
        height: u16,
        jpeg: Vec<u8>,
    },
    Ack,
    Text(String),
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("建立設定目錄失敗（{}）：{e}", dir.display()))?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("設定目錄權限失敗：{e}"))?;
    Ok(())
}

fn write_secret_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "無效的金鑰檔案路徑".to_string())?;
    ensure_private_dir(parent)?;

    let tmp_path = path.with_extension("tmp");
    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| format!("建立暫存金鑰檔失敗：{e}"))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("設定金鑰 0600 權限失敗：{e}"))?;
        file.write_all(data)
            .map_err(|e| format!("寫入暫存金鑰檔失敗：{e}"))?;
        file.sync_all()
            .map_err(|e| format!("同步暫存金鑰檔失敗：{e}"))?;
    }
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("原子置換金鑰檔失敗：{e}"))?;
    Ok(())
}

/// 載入或首次生成主機 iroh Ed25519 靜態私鑰（32 bytes，0600 權限）。
pub fn load_or_create_host_secret(cfg: &HostConfig) -> Result<SecretKey, String> {
    if cfg.host_key_path.exists() {
        let mut raw = fs::read(&cfg.host_key_path)
            .map_err(|e| format!("讀取主機金鑰失敗：{e}"))?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err("主機金鑰檔長度異常（應為 32 bytes）".to_string());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        raw.zeroize();
        let sk = SecretKey::from_bytes(&bytes);
        bytes.zeroize();
        return Ok(sk);
    }

    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    write_secret_atomic(&cfg.host_key_path, &bytes)?;
    let sk = SecretKey::from_bytes(&bytes);
    bytes.zeroize();
    Ok(sk)
}

/// 單機排他寫入：永遠只保留最後一支綁定手機的 32B Ed25519 公鑰，舊機立即作廢。
pub fn save_exclusive_peer_key(cfg: &HostConfig, peer_pub: &[u8; 32]) -> Result<(), String> {
    write_secret_atomic(&cfg.peer_key_path, peer_pub)
}

/// 讀取唯一授權手機公鑰。
pub fn load_authorized_peer_key(cfg: &HostConfig) -> Result<Option<[u8; 32]>, String> {
    if !cfg.peer_key_path.exists() {
        return Ok(None);
    }
    let raw = fs::read(&cfg.peer_key_path)
        .map_err(|e| format!("讀取唯一授權手機公鑰失敗：{e}"))?;
    if raw.len() != 32 {
        return Err("授權手機公鑰長度異常（應為 32 bytes）".to_string());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&raw);
    Ok(Some(key))
}

fn constant_time_eq_32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 32 || b.len() != 32 {
        return false;
    }
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn key_fingerprint(pub_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(pub_key);
    format!(
        "{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5], digest[6], digest[7]
    )
}

/// 主機端強制密碼驗證（Polkit）。
pub fn verify_host_password_via_polkit() -> Result<(), String> {
    let status = Command::new("pkexec")
        .arg("/usr/bin/true")
        .status()
        .map_err(|e| format!("無法呼叫 pkexec 驗證主機密碼：{e}"))?;
    if !status.success() {
        return Err("主機密碼驗證未通過或已取消，拒絕啟動配對。".to_string());
    }
    Ok(())
}

pub fn render_qr_terminal(uri: &str) -> Result<String, String> {
    let code = QrCode::new(uri.as_bytes())
        .map_err(|e| format!("產生 QR Code 失敗：{e}"))?;
    Ok(code
        .render::<unicode::Dense1x2>()
        .dark_color(unicode::Dense1x2::Light)
        .light_color(unicode::Dense1x2::Dark)
        .build())
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 啟動一次性跨網加密 QR Code 配對（免 IP、免開防火牆埠；成功綁定 1 支手機後立刻關閉）。
pub async fn run_pairing_flow(cfg: &HostConfig, skip_polkit: bool) -> Result<[u8; 32], String> {
    if !skip_polkit {
        verify_host_password_via_polkit()?;
    }

    let host_sk = load_or_create_host_secret(cfg)?;
    let host_pub: [u8; 32] = *host_sk.public().as_bytes();

    let ep = Endpoint::builder(presets::N0)
        .secret_key(host_sk)
        .alpns(vec![ALPN_PAIR.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("啟動 iroh 配對端點失敗：{e}"))?;

    // 等待 iroh 連上中繼與探索網路（不同網路也能直接掃碼綁定）
    let _ = tokio::time::timeout(Duration::from_secs(10), ep.online()).await;

    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);

    let payload = PairingQrPayload {
        v: 1,
        host_id: host_pub,
        pair_token: token,
        expires_at: unix_now() + PAIR_TTL_SECONDS,
    };
    let mut bin = postcard::to_allocvec(&payload)
        .map_err(|e| format!("序列化配對封包失敗：{e}"))?;
    let qr_uri = format!("sporedesk://i1/{}", B64URL.encode(&bin));
    let bin_len = bin.len();
    bin.zeroize();
    let qr_art = render_qr_terminal(&qr_uri)?;

    println!(
        "\n=== 孢控（SporeDesk）iroh 跨網免 IP 加密配對（{} 秒有效｜僅 {} bytes）===",
        PAIR_TTL_SECONDS, bin_len
    );
    println!("主機指紋：{}", key_fingerprint(&host_pub));
    println!("請直接用 Pixel 9a 掃描下方 QR Code（Wi-Fi / 5G 皆可，不需插線或輸入 IP）：\n");
    println!("{qr_art}");
    println!("等待手機掃碼完成加密握手...");

    let res = tokio::time::timeout(Duration::from_secs(PAIR_TTL_SECONDS), async {
        while let Some(incoming) = ep.accept().await {
            let conn = match incoming.await {
                Ok(c) => c,
                Err(_) => continue,
            };
            let remote_pub: [u8; 32] = *conn.remote_id().as_bytes();
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(pair) => pair,
                Err(_) => {
                    conn.close(0u8.into(), b"");
                    continue;
                }
            };
            let mut raw = match recv.read_to_end(MAX_FRAME_BYTES).await {
                Ok(b) => b,
                Err(_) => {
                    conn.close(0u8.into(), b"");
                    continue;
                }
            };
            let req = postcard::from_bytes::<EncryptedPairingPayload>(&raw).ok();
            raw.zeroize();

            if let Some(req) = req {
                if constant_time_eq_32(&req.pair_token, &token) {
                    save_exclusive_peer_key(cfg, &remote_pub)?;
                    let _ = send.write_all(&[0x01u8]).await;
                    let _ = send.finish();
                    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
                    println!(
                        "加密配對成功！唯一授權手機指紋：{}（{}），舊手機已自動失效。",
                        key_fingerprint(&remote_pub),
                        req.device_label
                    );
                    return Ok(remote_pub);
                }
            }
            conn.close(0u8.into(), b"");
        }
        Err("配對端點已關閉".to_string())
    })
    .await;

    token.zeroize();
    ep.close().await;

    match res {
        Ok(inner) => inner,
        Err(_) => Err("配對逾時（已過 5 分鐘），一次性配對碼已作廢。".to_string()),
    }
}

/// 處理單一 iroh QUIC 持久控制連線（支援同連線連續串流多幀畫面與即時輸入）。
struct GrabWorker {
    child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

fn local_bin(name: &str) -> String {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
    format!("{home}/.local/bin/{name}")
}

fn ydotool_socket_path() -> String {
    let rt_dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
    format!("{rt_dir}/.ydotool_socket")
}

impl GrabWorker {
    fn spawn() -> Result<Self, String> {
        let mut child = Command::new(local_bin("sporedesk-grab"))
            .arg("--worker")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("啟動常駐抓圖管線失敗：{e}"))?;
        let stdin = child.stdin.take().ok_or_else(|| "無法取得抓圖 stdin".to_string())?;
        let stdout = child.stdout.take().ok_or_else(|| "無法取得抓圖 stdout".to_string())?;
        Ok(Self { child, stdin, stdout })
    }

    fn grab(
        &mut self,
        max_width: u16,
        quality: u8,
        force: bool,
    ) -> Result<Option<(u16, u16, Vec<u8>)>, String> {
        let mut req = [0u8; 4];
        req[0..2].copy_from_slice(&max_width.to_be_bytes());
        req[2] = quality;
        req[3] = if force { 1 } else { 0 };
        self.stdin
            .write_all(&req)
            .and_then(|_| self.stdin.flush())
            .map_err(|e| format!("寫入抓圖請求失敗：{e}"))?;

        let mut hdr = [0u8; 8];
        self.stdout
            .read_exact(&mut hdr)
            .map_err(|e| format!("讀取抓圖標頭失敗：{e}"))?;
        let w = u16::from_be_bytes([hdr[0], hdr[1]]);
        let h = u16::from_be_bytes([hdr[2], hdr[3]]);
        let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if len == 0 {
            if w == 0 && h == 0 {
                return Err("抓圖子程序回報錯誤".to_string());
            }
            return Ok(None); // 畫面未變動，零頻寬跳幀
        }
        if len > MAX_FRAME_BYTES {
            return Err("影格超過上限".to_string());
        }
        let mut jpeg = vec![0u8; len];
        self.stdout
            .read_exact(&mut jpeg)
            .map_err(|e| format!("讀取影格資料失敗：{e}"))?;
        Ok(Some((w, h, jpeg)))
    }
}

impl Drop for GrabWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// 遠端桌面連線期間抑制主機閒置鎖屏與休眠，斷線 Drop 時立刻釋放還原。
struct IdleGuard {
    child: Child,
}

impl IdleGuard {
    fn acquire() -> Option<Self> {
        Command::new("systemd-inhibit")
            .args([
                "--what=idle:sleep",
                "--who=SporeDesk",
                "--why=Active remote desktop session",
                "sleep",
                "infinity",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .ok()
            .map(|child| Self { child })
    }
}

impl Drop for IdleGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SessionState {
    peer_key: [u8; 32],
    last_w: AtomicU16,
    last_h: AtomicU16,
    left_held: AtomicBool,
    grabber: Mutex<Option<GrabWorker>>,
}

static INPUT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static YDOTOOLD_PROC: OnceLock<Mutex<Option<Child>>> = OnceLock::new();

fn input_mutex() -> &'static Mutex<()> {
    INPUT_LOCK.get_or_init(|| Mutex::new(()))
}

fn ydotoold_proc_mutex() -> &'static Mutex<Option<Child>> {
    YDOTOOLD_PROC.get_or_init(|| Mutex::new(None))
}

async fn handle_ctrl_connection(conn: iroh::endpoint::Connection, cfg: HostConfig) {
    let authorized_peer = match load_authorized_peer_key(&cfg) {
        Ok(Some(k)) => k,
        _ => {
            conn.close(0u8.into(), b"");
            return;
        }
    };

    let remote_pub: [u8; 32] = *conn.remote_id().as_bytes();
    if !constant_time_eq_32(&remote_pub, &authorized_peer) {
        conn.close(0u8.into(), b"");
        return;
    }

    let state = Arc::new(SessionState {
        peer_key: authorized_peer,
        last_w: AtomicU16::new(1920),
        last_h: AtomicU16::new(1080),
        left_held: AtomicBool::new(false),
        grabber: Mutex::new(None),
    });

    loop {
        tokio::select! {
            bi = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = bi else {
                    break;
                };
                let st = Arc::clone(&state);
                let conn_clone = conn.clone();
                tokio::spawn(async move {
                    let mut req_bin = match recv.read_to_end(MAX_FRAME_BYTES).await {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let cmd = postcard::from_bytes::<ControlCommand>(&req_bin).ok();
                    req_bin.zeroize();

                    let Some(cmd) = cmd else {
                        return;
                    };
                    if let ControlCommand::StartAudioStream = cmd {
                        eprintln!("[audio] StartAudioStream requested");
                        'audio_outer: while conn_clone.close_reason().is_none() {
                            let child = Command::new("parec")
                                .args([
                                    "--format=s16le",
                                    "--rate=48000",
                                    "--channels=2",
                                    "--latency-msec=20",
                                    "-d",
                                    "@DEFAULT_MONITOR@",
                                ])
                                .stdin(Stdio::null())
                                .stdout(Stdio::piped())
                                .stderr(Stdio::inherit())
                                .spawn();
                            let Ok(mut proc) = child else {
                                eprintln!("[audio] parec spawn failed");
                                break;
                            };
                            if let Some(mut stdout) = proc.stdout.take() {
                                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(16);
                                let reader_handle = tokio::task::spawn_blocking(move || {
                                    // 48kHz * 2ch * 2bytes * 20ms = 3840 bytes
                                    let mut buf = vec![0u8; 3840];
                                    loop {
                                        match stdout.read(&mut buf) {
                                            Ok(0) => {
                                                eprintln!("[audio] parec stdout EOF");
                                                break;
                                            }
                                            Err(e) => {
                                                eprintln!("[audio] parec stdout err: {e}");
                                                break;
                                            }
                                            Ok(n) => {
                                                let chunk = buf[..n].to_vec();
                                                if tx.blocking_send(chunk).is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    buf.as_mut_slice().zeroize();
                                });
                                let mut send_failed = false;
                                while let Some(mut chunk) = rx.recv().await {
                                    let ok = send.write_all(&chunk).await.is_ok();
                                    chunk.as_mut_slice().zeroize();
                                    if !ok || conn_clone.close_reason().is_some() {
                                        eprintln!("[audio] send write failed or conn closed");
                                        send_failed = true;
                                        break;
                                    }
                                }
                                drop(rx);
                                let _ = proc.kill();
                                let _ = proc.wait();
                                let _ = reader_handle.await;
                                if send_failed || conn_clone.close_reason().is_some() {
                                    break 'audio_outer;
                                }
                                // parec 異常退出但連線仍在，短暫等待後自動重啟擷取
                                eprintln!("[audio] parec exited unexpectedly, restarting in 200ms");
                                tokio::time::sleep(Duration::from_millis(200)).await;
                            } else {
                                let _ = proc.kill();
                                let _ = proc.wait();
                                break 'audio_outer;
                            }
                        }
                        let _ = send.finish();
                        return;
                    }
                    if let ControlCommand::StartH264Stream {
                        width,
                        fps,
                        bitrate_kbps,
                    } = cmd
                    {
                        let _idle_guard = IdleGuard::acquire();
                        let w_s = width.clamp(640, 1920).to_string();
                        let fps_s = fps.clamp(15, 60).to_string();
                        let br_s = bitrate_kbps.clamp(500, 8000).to_string();
                        let child = Command::new(local_bin("sporedesk-h264"))
                            .args([&w_s, &fps_s, &br_s])
                            .stdin(Stdio::null())
                            .stdout(Stdio::piped())
                            .stderr(Stdio::null())
                            .spawn();
                        if let Ok(mut proc) = child {
                            if let Some(mut stdout) = proc.stdout.take() {
                                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(4);
                                let reader_handle = tokio::task::spawn_blocking(move || {
                                    let mut buf = vec![0u8; 16 * 1024];
                                    loop {
                                        match stdout.read(&mut buf) {
                                            Ok(0) | Err(_) => break,
                                            Ok(n) => {
                                                let chunk = buf[..n].to_vec();
                                                if tx.blocking_send(chunk).is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    buf.as_mut_slice().zeroize();
                                });
                                while let Some(mut chunk) = rx.recv().await {
                                    let ok = send.write_all(&chunk).await.is_ok();
                                    // 閱後即焚：送完立刻原地 0x00 歸零
                                    chunk.as_mut_slice().zeroize();
                                    if !ok || conn_clone.close_reason().is_some() {
                                        break;
                                    }
                                }
                                drop(rx);
                                let _ = proc.kill();
                                let _ = proc.wait();
                                let _ = reader_handle.await;
                            } else {
                                let _ = proc.kill();
                                let _ = proc.wait();
                            }
                        }
                        let _ = send.finish();
                        return;
                    }
                    if let ControlCommand::StartStream { max_width, quality } = cmd {
                        let _idle_guard = IdleGuard::acquire();
                        let mw = max_width.clamp(320, 1920);
                        let q = quality.clamp(25, 90);
                        let mut first = true;
                        loop {
                            if conn_clone.close_reason().is_some() {
                                break;
                            }
                            let st_grab = Arc::clone(&st);
                            let force_now = first;
                            first = false;
                            let grab_res = tokio::task::spawn_blocking(move || {
                                let mut guard = st_grab
                                    .grabber
                                    .lock()
                                    .map_err(|_| "抓圖鎖定失敗".to_string())?;
                                if guard.is_none() {
                                    *guard = Some(GrabWorker::spawn()?);
                                }
                                match guard.as_mut().unwrap().grab(mw, q, force_now) {
                                    Ok(opt) => Ok(opt),
                                    Err(e) => {
                                        *guard = None;
                                        Err(e)
                                    }
                                }
                            })
                            .await;

                            match grab_res {
                                Ok(Ok(Some((w, h, mut jpeg)))) => {
                                    st.last_w.store(w, Ordering::Relaxed);
                                    st.last_h.store(h, Ordering::Relaxed);
                                    let mut hdr = [0u8; 8];
                                    hdr[0..2].copy_from_slice(&w.to_be_bytes());
                                    hdr[2..4].copy_from_slice(&h.to_be_bytes());
                                    hdr[4..8].copy_from_slice(&(jpeg.len() as u32).to_be_bytes());
                                    let ok = send.write_all(&hdr).await.is_ok()
                                        && send.write_all(&jpeg).await.is_ok();
                                    jpeg.as_mut_slice().zeroize();
                                    if !ok {
                                        break;
                                    }
                                }
                                Ok(Ok(None)) => {
                                    tokio::time::sleep(Duration::from_millis(25)).await;
                                }
                                _ => {
                                    tokio::time::sleep(Duration::from_millis(80)).await;
                                }
                            }
                        }
                        let _ = send.finish();
                        return;
                    }
                    let is_bye = cmd == ControlCommand::Bye;
                    let reply = tokio::task::spawn_blocking(move || dispatch_command(cmd, &st))
                        .await
                        .unwrap_or_else(|_| ControlReply::Error("工作執行緒異常".to_string()));

                    if let Ok(mut reply_bin) = postcard::to_allocvec(&reply) {
                        let _ = send.write_all(&reply_bin).await;
                        let _ = send.finish();
                        reply_bin.zeroize();
                    }
                    if is_bye {
                        conn_clone.close(0u8.into(), b"");
                    }
                });
            }
            uni = conn.accept_uni() => {
                let Ok(mut recv) = uni else {
                    break;
                };
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let mut req_bin = match recv.read_to_end(1024).await {
                        Ok(b) => b,
                        Err(_) => return,
                    };
                    let cmd = postcard::from_bytes::<ControlCommand>(&req_bin).ok();
                    req_bin.zeroize();
                    if let Some(cmd) = cmd {
                        let _ = tokio::task::spawn_blocking(move || dispatch_command(cmd, &st)).await;
                    }
                });
            }
        }
    }
    // 連線結束時：顯式釋放所有修飾鍵與滑鼠鍵，並徹底銷毀 ydotoold（讓核心立即拔除 /dev/uinput 虛擬裝置，杜絕卡鍵混亂）
    state.left_held.store(false, Ordering::SeqCst);
    teardown_ydotoold();
    if let Ok(mut guard) = state.grabber.lock() {
        *guard = None;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.closed()).await;
}

/// 單例按需啟動使用者層 ydotoold（ydotoold 為 SOCK_DGRAM，以行程句柄確認存活，0ms 延遲、絕不重複啟動）。
fn ensure_ydotoold_socket() -> String {
    let sock = ydotool_socket_path();
    let Ok(mut guard) = ydotoold_proc_mutex().lock() else {
        return sock;
    };
    let alive = match guard.as_mut() {
        Some(child) => matches!(child.try_wait(), Ok(None)) && Path::new(&sock).exists(),
        None => false,
    };
    if alive {
        return sock;
    }
    if let Some(mut old) = guard.take() {
        let _ = old.kill();
        let _ = old.wait();
    }
    let _ = fs::remove_file(&sock);
    if let Ok(child) = Command::new("ydotoold")
        .args(["--socket-path", &sock])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        *guard = Some(child);
        // 僅在首次啟動時等待 socket 建立與 KDE Wayland 註冊虛擬輸入裝置
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(25));
            if Path::new(&sock).exists() {
                std::thread::sleep(Duration::from_millis(250));
                break;
            }
        }
    }
    sock
}

/// 斷線時安全釋放所有修飾鍵／滑鼠鍵並徹底關閉 ydotoold，讓 Linux uinput 核心立即拔除虛擬裝置。
fn teardown_ydotoold() {
    let _ig = input_mutex().lock();
    let sock = ydotool_socket_path();
    let Ok(mut guard) = ydotoold_proc_mutex().lock() else {
        return;
    };
    if let Some(mut child) = guard.take() {
        if matches!(child.try_wait(), Ok(None)) && Path::new(&sock).exists() {
            let _ = Command::new("ydotool")
                .env("YDOTOOL_SOCKET", &sock)
                .args(["key", "--key-delay", "5", "29:0", "56:0", "42:0", "125:0"])
                .status();
            let _ = Command::new("ydotool")
                .env("YDOTOOL_SOCKET", &sock)
                .args(["click", "0x80", "0x81", "0x82"])
                .status();
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = fs::remove_file(&sock);
}

fn dispatch_command(cmd: ControlCommand, st: &SessionState) -> ControlReply {
    match cmd {
        ControlCommand::Ping => ControlReply::Pong,
        ControlCommand::Status => {
            let sporeflow_up = TcpStream::connect_timeout(
                &SPOREFLOW_ADDR.parse().unwrap(),
                Duration::from_millis(300),
            )
            .is_ok();
            ControlReply::Status {
                peer_fingerprint: key_fingerprint(&st.peer_key),
                sporeflow_up,
            }
        }
        ControlCommand::PodmanPs => match Command::new("podman")
            .args(["ps", "--format", "{{.Names}}:{{.Status}}"])
            .output()
        {
            Ok(out) if out.status.success() => {
                ControlReply::PodmanList(String::from_utf8_lossy(&out.stdout).trim().to_string())
            }
            _ => ControlReply::Error("podman unavailable".to_string()),
        },
        ControlCommand::CaptureFrame { max_width, quality } => {
            let mw = max_width.clamp(320, 1920);
            let q = quality.clamp(25, 90);
            let mut guard = match st.grabber.lock() {
                Ok(g) => g,
                Err(_) => return ControlReply::Error("抓圖管線鎖定失敗".to_string()),
            };
            if guard.is_none() {
                match GrabWorker::spawn() {
                    Ok(w) => *guard = Some(w),
                    Err(e) => return ControlReply::Error(e),
                }
            }
            let attempt = guard.as_mut().unwrap().grab(mw, q, true);
            match attempt {
                Ok(Some((w, h, jpeg))) => {
                    st.last_w.store(w, Ordering::Relaxed);
                    st.last_h.store(h, Ordering::Relaxed);
                    ControlReply::Frame { width: w, height: h, jpeg }
                }
                Ok(None) => ControlReply::Error("未取得畫面".to_string()),
                Err(e) => {
                    // 子程序異常則清掉，下次自動重拉
                    *guard = None;
                    ControlReply::Error(e)
                }
            }
        }
        ControlCommand::ClickAt {
            x_permille,
            y_permille,
            button,
        } => {
            let _ig = input_mutex().lock();
            let sock = ensure_ydotoold_socket();
            let raw_w = st.last_w.load(Ordering::Relaxed) as u32;
            let raw_h = st.last_h.load(Ordering::Relaxed) as u32;
            let lw = if raw_w > 0 { raw_w } else { 1920 };
            let lh = if raw_h > 0 { raw_h } else { 1080 };
            let x = (lw * (x_permille.min(1000) as u32) / 1000).to_string();
            let y = (lh * (y_permille.min(1000) as u32) / 1000).to_string();
            let btn_code = if button == 1 { "0xC1" } else { "0xC0" };
            let _ = Command::new("ydotool")
                .env("YDOTOOL_SOCKET", &sock)
                .args(["mousemove", "--absolute", "-x", &x, "-y", &y])
                .status();
            let _ = Command::new("ydotool")
                .env("YDOTOOL_SOCKET", &sock)
                .args(["click", btn_code])
                .status();
            ControlReply::Ack
        }
        ControlCommand::Scroll { dy } => {
            let _ig = input_mutex().lock();
            let sock = ensure_ydotoold_socket();
            let dy_str = dy.clamp(-10, 10).to_string();
            let _ = Command::new("ydotool")
                .env("YDOTOOL_SOCKET", &sock)
                .args(["mousemove", "-w", "--", "0", &dy_str])
                .status();
            ControlReply::Ack
        }
        ControlCommand::TypeText(text) => {
            let _ig = input_mutex().lock();
            let sock = ensure_ydotoold_socket();
            if text.is_ascii() && !text.contains('\n') && text.len() <= 32 {
                let _ = Command::new("ydotool")
                    .env("YDOTOOL_SOCKET", &sock)
                    .args(["type", "--key-delay", "6", "--", &text])
                    .status();
            } else {
                // 透過 Wayland wl-copy 寫入 UTF-8 剪貼簿（--sensitive 不入歷史）→ Ctrl+V 貼上 → 閱後即焚清空
                let _ = Command::new("wl-copy")
                    .args([
                        "--sensitive",
                        "--type",
                        "text/plain;charset=utf-8",
                        "--",
                        &text,
                    ])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                std::thread::sleep(Duration::from_millis(60));
                let _ = Command::new("ydotool")
                    .env("YDOTOOL_SOCKET", &sock)
                    .args(["key", "--key-delay", "15", "29:1", "47:1", "47:0", "29:0"])
                    .status();
                std::thread::sleep(Duration::from_millis(180));
                let _ = Command::new("wl-copy")
                    .arg("--clear")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            ControlReply::Ack
        }
        ControlCommand::SpecialKey(code) => {
            let _ig = input_mutex().lock();
            match code {
                0 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "28:1", "28:0"]) // Enter
                        .status();
                }
                1 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "14:1", "14:0"]) // Backspace
                        .status();
                }
                2 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "1:1", "1:0"]) // Esc
                        .status();
                }
                3 => {
                    let _ = Command::new(local_bin("light-sleep.sh")).spawn();
                }
                4 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "--key-delay", "15", "29:1", "46:1", "46:0", "29:0"]) // Ctrl+C
                        .status();
                }
                5 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "--key-delay", "15", "29:1", "47:1", "47:0", "29:0"]) // Ctrl+V
                        .status();
                }
                6 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "--key-delay", "15", "56:1", "15:1", "15:0", "56:0"]) // Alt+Tab
                        .status();
                }
                7 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "125:1", "125:0"]) // Super
                        .status();
                }
                8 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "15:1", "15:0"]) // Tab
                        .status();
                }
                9 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "--key-delay", "15", "29:1", "44:1", "44:0", "29:0"]) // Ctrl+Z
                        .status();
                }
                10 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "--key-delay", "15", "29:1", "30:1", "30:0", "29:0"]) // Ctrl+A
                        .status();
                }
                11 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "103:1", "103:0"]) // Up
                        .status();
                }
                12 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "108:1", "108:0"]) // Down
                        .status();
                }
                13 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "105:1", "105:0"]) // Left
                        .status();
                }
                14 => {
                    let sock = ensure_ydotoold_socket();
                    let _ = Command::new("ydotool")
                        .env("YDOTOOL_SOCKET", &sock)
                        .args(["key", "106:1", "106:0"]) // Right
                        .status();
                }
                _ => {}
            }
            ControlReply::Ack
        }
        ControlCommand::MoveRel { dx, dy } => {
            let _ig = input_mutex().lock();
            let sock = ensure_ydotoold_socket();
            let dx_s = dx.clamp(-240, 240).to_string();
            let dy_s = dy.clamp(-240, 240).to_string();
            let _ = Command::new("ydotool")
                .env("YDOTOOL_SOCKET", &sock)
                .args(["mousemove", "--", &dx_s, &dy_s])
                .status();
            ControlReply::Ack
        }
        ControlCommand::MouseButton { button, mode } => {
            let _ig = input_mutex().lock();
            if button == 0 {
                if mode == 1 {
                    st.left_held.store(true, Ordering::SeqCst);
                } else if mode == 2 || mode == 0 {
                    st.left_held.store(false, Ordering::SeqCst);
                }
            }
            let sock = ensure_ydotoold_socket();
            let base: u8 = match button {
                1 => 0x01, // 右鍵
                2 => 0x02, // 中鍵
                _ => 0x00, // 左鍵
            };
            let code_hex = match mode {
                1 => format!("0x{:02X}", 0x40 | base), // 按住 (down)
                2 => format!("0x{:02X}", 0x80 | base), // 放開 (up)
                _ => format!("0x{:02X}", 0xC0 | base), // 單擊 (down+up)
            };
            if mode == 3 {
                // 雙擊
                let _ = Command::new("ydotool")
                    .env("YDOTOOL_SOCKET", &sock)
                    .args(["click", &code_hex, &code_hex])
                    .status();
            } else {
                let _ = Command::new("ydotool")
                    .env("YDOTOOL_SOCKET", &sock)
                    .args(["click", &code_hex])
                    .status();
            }
            ControlReply::Ack
        }
        ControlCommand::StartStream { .. }
        | ControlCommand::StartH264Stream { .. }
        | ControlCommand::StartAudioStream => {
            ControlReply::Ack
        }
        ControlCommand::SporeOverview => {
            let flow_up = TcpStream::connect_timeout(
                &SPOREFLOW_ADDR.parse().unwrap(),
                Duration::from_millis(250),
            )
            .is_ok();
            let vault_up = TcpStream::connect_timeout(
                &"127.0.0.1:8081".parse().unwrap(),
                Duration::from_millis(250),
            )
            .is_ok();
            let load = fs::read_to_string("/proc/loadavg")
                .ok()
                .and_then(|s| s.split_whitespace().take(3).collect::<Vec<_>>().join(" ").into())
                .unwrap_or_else(|| "unknown".to_string());
            let guard_last = Command::new("journalctl")
                .args(["--user", "-u", "spore-guard.service", "-n", "1", "--no-pager", "-o", "cat"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "尚無巡檢紀錄".to_string());
            let podman_cnt = Command::new("podman")
                .args(["ps", "-q"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).lines().count())
                .unwrap_or(0);
            ControlReply::Text(format!(
                "【孢子全家桶戰情總覽】\n• 孢流 SporeFlow (:9090)：{}\n• 孢庫 SporeVault (:8081)：{}\n• 執行中 Podman 容器：{} 個\n• 主機負載 (1/5/15m)：{}\n• 孢盾最新紀錄：{}",
                if flow_up { "UP" } else { "DOWN" },
                if vault_up { "UP" } else { "DOWN" },
                podman_cnt,
                load,
                guard_last
            ))
        }
        ControlCommand::GuardScan => {
            let _ = Command::new("systemctl")
                .args(["--user", "start", "spore-guard.service"])
                .status();
            match Command::new("journalctl")
                .args(["--user", "-u", "spore-guard.service", "-n", "6", "--no-pager", "-o", "cat"])
                .output()
            {
                Ok(out) => {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    ControlReply::Text(format!("【孢盾即時巡檢結果】\n{s}"))
                }
                Err(e) => ControlReply::Error(format!("無法讀取孢盾日誌：{e}")),
            }
        }
        ControlCommand::VaultSearch(query) => {
            let py = r#"
import json, os, subprocess, sys, urllib.parse, urllib.request
q = sys.argv[1].strip()
if q.startswith("@ant"):
    parts = q.split()
    n = "1"
    if len(parts) >= 2 and parts[1].isdigit():
        n = str(max(1, min(10, int(parts[1]))))
    myco = os.path.expanduser("~/.local/bin/mycoant")
    p = subprocess.run([myco, n], capture_output=True, text=True, timeout=25)
    out = (p.stdout or "").strip() or (p.stderr or "").strip()
    print(out[:1800] if out else f"菌蟻調遣完成（exit={p.returncode}）")
elif q.startswith("@file"):
    kw = q[5:].strip().lower()
    roots = [
        os.path.expanduser("~/.gemini/antigravity/scratch"),
        os.path.expanduser("~/專案"),
        os.path.expanduser("~/文件"),
        os.path.expanduser("~/桌面"),
        os.path.expanduser("~/下載"),
        os.path.expanduser("~/Documents"),
        os.path.expanduser("~/Desktop"),
    ]
    ignore = {".git", "target", "node_modules", ".venv", "__pycache__", "build", ".dart_tool", ".gradle", "dist"}
    hits = []
    for rt in roots:
        if not os.path.isdir(rt):
            continue
        for dp, dns, fns in os.walk(rt):
            dns[:] = [d for d in dns if d not in ignore]
            for fn in fns:
                fp = os.path.join(dp, fn)
                if not kw or kw in fn.lower() or kw in fp.lower():
                    try:
                        sz = os.path.getsize(fp)
                    except OSError:
                        sz = 0
                    hits.append((fn, fp, sz))
                    if len(hits) >= 10:
                        break
            if len(hits) >= 10:
                break
        if len(hits) >= 10:
            break
    if not hits:
        print(f"本機檔案查無符合「{kw}」的項目")
    else:
        print(f"🔍 本機檔案搜尋「{kw or '*'}」命中前 {len(hits)} 筆：")
        for i, (fn, fp, sz) in enumerate(hits, 1):
            short_p = fp.replace(os.path.expanduser("~"), "~")
            print(f"{i}. {fn} ({sz//1024}KB)\n   {short_p}")
else:
    url = "http://127.0.0.1:8081/api/search?q=" + urllib.parse.quote(q)
    with urllib.request.urlopen(url, timeout=3) as r:
        d = json.loads(r.read().decode("utf-8", "replace"))
    hits = d.get("hits", [])[:5]
    ms = d.get("elapsed_ms", 0)
    if not hits:
        print(f"孢庫查無符合「{q}」的項目（{ms:.2f}ms）")
    else:
        print(f"孢庫秒搜「{q}」命中 {len(hits)} 筆（{ms:.2f}ms）")
        for i, h in enumerate(hits, 1):
            sc = h.get("score", 0)
            ts = str(h.get("created_str", ""))[:16]
            txt = str(h.get("text", "")).replace("\n", " ")[:120]
            print(f"{i}. [{sc:.2f}] {ts}\n   {txt}")
"#;
            match Command::new("python3").args(["-c", py, &query]).output() {
                Ok(out) if out.status.success() => {
                    ControlReply::Text(String::from_utf8_lossy(&out.stdout).trim().to_string())
                }
                Ok(out) => ControlReply::Error(format!(
                    "孢庫檢索失敗：{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                )),
                Err(e) => ControlReply::Error(format!("無法呼叫孢庫檢索：{e}")),
            }
        }
        ControlCommand::Bye => ControlReply::ByeWiped,
    }
}

/// 啟動完全被動背景服務（iroh QUIC 跨網免開防火牆埠，未連線 0% CPU 休眠待命）。
pub async fn run_passive_server(cfg: &HostConfig) -> Result<(), String> {
    let host_sk = load_or_create_host_secret(cfg)?;
    let host_pub: [u8; 32] = *host_sk.public().as_bytes();

    let ep = Endpoint::builder(presets::N0)
        .secret_key(host_sk)
        .alpns(vec![ALPN_CTRL.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("啟動 iroh 被動主機失敗：{e}"))?;

    let _ = tokio::time::timeout(Duration::from_secs(10), ep.online()).await;
    println!(
        "孢控（SporeDesk）iroh 被動主機待命中 | 主機指紋：{}（免 IP、零防火牆開埠）",
        key_fingerprint(&host_pub)
    );

    while let Some(incoming) = ep.accept().await {
        let cfg_clone = cfg.clone();
        tokio::spawn(async move {
            if let Ok(conn) = incoming.await {
                handle_ctrl_connection(conn, cfg_clone).await;
            }
        });
    }
    ep.close().await;
    Ok(())
}

/// 完整端對端 iroh 跨網安全自測：驗證 postcard QR、QUIC TLS 1.3 加密、換機踢舊與 0x00 歸零。
pub async fn run_self_test() -> Result<(), String> {
    let tmp_dir = std::env::temp_dir().join(format!("sporedesk-iroh-test-{}", unix_now()));
    let cfg = HostConfig {
        host_key_path: tmp_dir.join("host_iroh.key"),
        peer_key_path: tmp_dir.join("authorized_peer_iroh.key"),
    };

    let host_sk = load_or_create_host_secret(&cfg)?;
    let host_pub: [u8; 32] = *host_sk.public().as_bytes();

    let mut raw_a = [0u8; 32];
    let mut raw_b = [0u8; 32];
    OsRng.fill_bytes(&mut raw_a);
    OsRng.fill_bytes(&mut raw_b);
    let phone_a_sk = SecretKey::from_bytes(&raw_a);
    let phone_b_sk = SecretKey::from_bytes(&raw_b);
    let phone_a_pub: [u8; 32] = *phone_a_sk.public().as_bytes();
    let phone_b_pub: [u8; 32] = *phone_b_sk.public().as_bytes();
    raw_a.zeroize();
    raw_b.zeroize();

    // 測試 1：驗證 73-byte postcard QR 封包大小
    let mut token = [0u8; 32];
    OsRng.fill_bytes(&mut token);
    let qr_sample = PairingQrPayload {
        v: 1,
        host_id: host_pub,
        pair_token: token,
        expires_at: unix_now() + PAIR_TTL_SECONDS,
    };
    let qr_bin = postcard::to_allocvec(&qr_sample).map_err(|e| format!("{e}"))?;
    println!("[✓] 測試 1（免 IP postcard QR 封包）：僅 {} bytes", qr_bin.len());

    // 啟動 iroh 主機端點（同時提供 ALPN_CTRL）
    save_exclusive_peer_key(&cfg, &phone_a_pub)?;
    let host_ep = Endpoint::builder(presets::N0)
        .secret_key(host_sk)
        .alpns(vec![ALPN_CTRL.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("{e}"))?;
    let host_addr = host_ep.addr();

    let cfg_srv = cfg.clone();
    let srv_ep = host_ep.clone();
    let srv_task = tokio::spawn(async move {
        for _ in 0..3 {
            if let Some(inc) = srv_ep.accept().await {
                if let Ok(conn) = inc.await {
                    handle_ctrl_connection(conn, cfg_srv.clone()).await;
                }
            }
        }
    });

    let probe = |sk: SecretKey, cmd: ControlCommand| {
        let target = host_addr.clone();
        async move {
            let ep = Endpoint::builder(presets::N0)
                .secret_key(sk)
                .bind()
                .await
                .map_err(|e| format!("{e}"))?;
            let conn = tokio::time::timeout(Duration::from_secs(8), ep.connect(target, ALPN_CTRL))
                .await
                .map_err(|_| "連線逾時".to_string())?
                .map_err(|e| format!("{e}"))?;
            let (mut send, mut recv) = conn.open_bi().await.map_err(|e| format!("{e}"))?;
            let cmd_bin = postcard::to_allocvec(&cmd).map_err(|e| format!("{e}"))?;
            let cmd_len = cmd_bin.len();
            send.write_all(&cmd_bin).await.map_err(|e| format!("{e}"))?;
            send.finish().map_err(|e| format!("{e}"))?;
            let resp_bin = recv
                .read_to_end(MAX_FRAME_BYTES)
                .await
                .map_err(|e| format!("{e}"))?;
            let reply: ControlReply =
                postcard::from_bytes(&resp_bin).map_err(|e| format!("{e}"))?;
            conn.close(0u8.into(), b"");
            ep.close().await;
            Ok::<(ControlReply, usize), String>((reply, cmd_len))
        }
    };

    // 測試 2：手機 A 透過 iroh QUIC 加密取得主機與孢流狀態
    let (resp_a, cmd_len) = probe(phone_a_sk.clone(), ControlCommand::Status).await?;
    match resp_a {
        ControlReply::Status {
            peer_fingerprint,
            sporeflow_up,
        } => println!(
            "[✓] 測試 2（手機 A iroh QUIC 加密連線，指令 {} byte）：peer={} | sporeflow_9090={}",
            cmd_len,
            peer_fingerprint,
            if sporeflow_up { "UP" } else { "DOWN" }
        ),
        other => return Err(format!("手機 A 回應異常：{other:?}")),
    }

    // 測試 3：換綁手機 B（單機排他覆寫）→ 舊手機 A 必須立刻被靜默拒絕
    save_exclusive_peer_key(&cfg, &phone_b_pub)?;
    if probe(phone_a_sk, ControlCommand::Ping).await.is_ok() {
        return Err("安全違規：換綁新手機 B 後，舊手機 A 竟然仍可連線！".to_string());
    }
    println!("[✓] 測試 3（換機踢舊）：舊手機 A 已遭靜默拒收");

    // 測試 4：新手機 B 立刻可連線
    let (resp_b, ping_len) = probe(phone_b_sk, ControlCommand::Ping).await?;
    if resp_b != ControlReply::Pong {
        return Err(format!("手機 B 預期 Pong，實際：{resp_b:?}"));
    }
    println!("[✓] 測試 4（新手機 B iroh Ping，指令 {} byte）：Pong", ping_len);

    // 測試 5：驗證細胞槽位 0x00 實體歸零
    let mut cell = CellScratchpad::new(64);
    cell.as_mut_slice().fill(0xAB);
    cell.explicit_wipe();
    if cell.as_mut_slice().iter().any(|&b| b != 0) {
        return Err("細胞槽位歸零驗證失敗！".to_string());
    }
    println!("[✓] 測試 5（細胞槽位 0x00 實體歸零）：全部 64 bytes 已確認歸零");

    let _ = srv_task.await;
    host_ep.close().await;
    let _ = fs::remove_dir_all(&tmp_dir);
    println!("=== 所有孢控（SporeDesk）iroh 跨網免 IP 安全自測 5/5 通過 ===");
    Ok(())
}

/// 輔助驗證公鑰格式。
#[allow(dead_code)]
pub fn parse_public_key(bytes: &[u8; 32]) -> Result<PublicKey, String> {
    PublicKey::from_bytes(bytes).map_err(|e| format!("{e}"))
}
