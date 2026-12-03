//! 孢控（SporeDesk）電腦端不可變設定與 iroh 協定常數。

use std::env;
use std::path::PathBuf;

/// 一次性配對通道 ALPN。
pub const ALPN_PAIR: &[u8] = b"sporedesk/pair/1";

/// 加密控制通道 ALPN。
pub const ALPN_CTRL: &[u8] = b"sporedesk/ctrl/1";

/// QR Code 一次性配對效期（5 分鐘後自動失效）。
pub const PAIR_TTL_SECONDS: u64 = 300;

/// 單一二進位訊框最大長度（2 MiB，容納高畫質 JPEG 畫面幀）。
pub const MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;

/// 本機孢流（SporeFlow）細胞引擎位址。
pub const SPOREFLOW_ADDR: &str = "127.0.0.1:9090";

/// 電腦端不可變執行設定。
#[derive(Debug, Clone)]
pub struct HostConfig {
    pub host_key_path: PathBuf,
    pub peer_key_path: PathBuf,
}

impl HostConfig {
    /// 依環境變數 `SPOREDESK_CONFIG_DIR` 或預設 `~/.config/sporedesk` 建立設定。
    pub fn from_env() -> Result<Self, String> {
        let config_dir = match env::var("SPOREDESK_CONFIG_DIR") {
            Ok(raw) if !raw.trim().is_empty() => PathBuf::from(raw.trim()),
            _ => {
                let home = env::var("HOME")
                    .map_err(|_| "無法取得 HOME 環境變數".to_string())?;
                PathBuf::from(home).join(".config").join("sporedesk")
            }
        };

        Ok(Self {
            host_key_path: config_dir.join("host_iroh.key"),
            peer_key_path: config_dir.join("authorized_peer_iroh.key"),
        })
    }
}
