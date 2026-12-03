//! 孢控（SporeDesk）電腦端 CLI 入口（iroh 跨網免 IP 版）。

mod config;
mod core;

use std::env;
use std::process::ExitCode;

use config::HostConfig;

fn print_usage() {
    eprintln!("孢控（SporeDesk）電腦端被動主機 v0.2.0（iroh 跨網免 IP）");
    eprintln!("用法：");
    eprintln!("  sporedesk-host pair        驗證主機密碼並顯示一次性 5 分鐘跨網配對 QR Code");
    eprintln!("  sporedesk-host serve       啟動完全被動背景待命服務（免 IP、零防火牆開埠）");
    eprintln!("  sporedesk-host status      查看主機與唯一授權手機指紋（不顯示私鑰）");
    eprintln!("  sporedesk-host self-test   執行 iroh QUIC、postcard、換機踢舊與 0x00 歸零自測");
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let sub = args.first().map(|s| s.as_str()).unwrap_or("help");

    let cfg = match HostConfig::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("設定初始化失敗：{e}");
            return ExitCode::FAILURE;
        }
    };

    let res = match sub {
        "pair" => {
            let skip_polkit = args.iter().any(|a| a == "--skip-polkit");
            core::run_pairing_flow(&cfg, skip_polkit).await.map(|_| ())
        }
        "serve" => core::run_passive_server(&cfg).await,
        "status" => match core::load_or_create_host_secret(&cfg) {
            Ok(sk) => {
                let host_pub: [u8; 32] = *sk.public().as_bytes();
                println!("主機 iroh 公鑰指紋：{}", core::key_fingerprint(&host_pub));
                match core::load_authorized_peer_key(&cfg) {
                    Ok(Some(pk)) => println!("唯一授權手機指紋：{}", core::key_fingerprint(&pk)),
                    Ok(None) => println!("唯一授權手機：尚未配對（請執行 sporedesk-host pair）"),
                    Err(e) => eprintln!("讀取授權狀態失敗：{e}"),
                }
                Ok(())
            }
            Err(e) => Err(e),
        },
        "self-test" => core::run_self_test().await,
        _ => {
            print_usage();
            Ok(())
        }
    };

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("執行失敗：{e}");
            ExitCode::FAILURE
        }
    }
}
