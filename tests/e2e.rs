//! Exercise the packaged entry point and real macOS sandbox without invoking Claude.
#![cfg(target_os = "macos")]

use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    process::{Output, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};

const OLD_SETTINGS: &str =
    r#"{"env":{"HTTPS_PROXY":"http://old:old-hicc-pass@127.0.0.1:8787"},"keep":true}"#;

// This mock never resolves or connects to the target sent by the client.
async fn handshake(socket: &mut TcpStream, reject: bool) -> io::Result<()> {
    let mut offer = [0; 3];
    socket.read_exact(&mut offer).await?;
    assert_eq!(offer, [5, 1, 2]);
    socket.write_all(&[5, 2]).await?;
    let expected = b"\x01\x0fsocks-test-user\x0fsocks-test-pass";
    let mut received = [0; 33];
    socket.read_exact(&mut received).await?;
    assert_eq!(&received, expected);
    socket.write_all(&[1, u8::from(reject)]).await
}

async fn connect_reply(socket: &mut TcpStream, domain: &[u8]) -> io::Result<()> {
    let mut buf = vec![0; 7 + domain.len()];
    socket.read_exact(&mut buf).await?;
    assert_eq!(&buf[..5], &[5, 1, 0, 3, domain.len() as u8]);
    assert_eq!(&buf[5..buf.len() - 2], domain);
    assert_eq!(&buf[buf.len() - 2..], &443_u16.to_be_bytes());
    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 42]).await
}

async fn mock_socks(listener: TcpListener, reject: bool) -> io::Result<()> {
    let (mut probe, _) = listener.accept().await?;
    handshake(&mut probe, reject).await?;
    if reject {
        return Ok(());
    }
    connect_reply(&mut probe, b"api.anthropic.com").await?;
    assert_eq!(probe.read(&mut [0]).await?, 0, "unexpected preflight data");
    let (mut session, _) = listener.accept().await?;
    drop(listener);
    handshake(&mut session, false).await?;
    connect_reply(&mut session, b"test.invalid").await?;
    let mut body = [0; 4];
    session.read_exact(&mut body).await?;
    assert_eq!(&body, b"ping");
    session.write_all(b"pong").await
}

async fn run(reject: bool) -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let home = temp.path().canonicalize()?;
    let target = TcpListener::bind("127.0.0.1:0").await?;
    fs::write(
        home.join("target-port"),
        target.local_addr()?.port().to_string(),
    )?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let profile = home.join("proxies.json");
    let url = format!(
        "socks5h://socks-test-user:socks-test-pass@{}",
        listener.local_addr()?
    );
    let config = serde_json::json!({"proxies":{"local":url}}).to_string();
    fs::write(&profile, &config)?;
    fs::set_permissions(&profile, fs::Permissions::from_mode(0o600))?;
    fs::create_dir(home.join(".claude"))?;
    let original = home.join(".claude/settings.json");
    fs::write(&original, OLD_SETTINGS)?;
    let fake = home.join("claude");
    fs::write(&fake, include_bytes!("fake_claude.py"))?;
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o700))?;

    let server = tokio::spawn(mock_socks(listener, reject));
    let mut launcher = Command::new(env!("CARGO_BIN_EXE_fscc"));
    launcher
        .args(["run", "local", "--", "--version"])
        .current_dir(&home)
        .env_clear()
        .env("HOME", &home)
        .env("CLAUDE_CC_CONFIG", &profile)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", home.display()),
        )
        .env("HTTPS_PROXY", "http://old:old-hicc-pass@127.0.0.1:8787")
        .env("all_proxy", "socks5://old:old-hicc-pass@127.0.0.1:8787")
        .env("NO_PROXY", "*")
        .stdin(Stdio::null())
        .kill_on_drop(true);
    let Output {
        status,
        stdout,
        stderr,
    } = timeout(Duration::from_secs(12), launcher.output()).await??;
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&stdout),
        String::from_utf8_lossy(&stderr)
    );
    for secret in [
        "socks-test-user",
        "socks-test-pass",
        "old-hicc-pass",
        "http://fscc:",
    ] {
        assert!(!log.contains(secret), "launcher leaked credentials");
    }
    assert_eq!(status.success(), !reject, "{log}");
    assert_eq!(home.join("started").exists(), !reject, "{log}");
    assert_eq!(log.contains("fake-claude-ok"), !reject, "{log}");
    if !reject {
        let settings_path = fs::read_to_string(home.join("settings-path"))?;
        assert!(
            !std::path::Path::new(&settings_path).try_exists()?,
            "temporary credentials survived the session"
        );
    }
    timeout(Duration::from_secs(2), server).await???;
    assert!(
        timeout(Duration::from_millis(50), target.accept())
            .await
            .is_err(),
        "unexpected direct connection"
    );
    assert_eq!(fs::read_to_string(original)?, OLD_SETTINGS);
    assert_eq!(fs::read_to_string(profile)?, config);
    Ok(())
}

#[tokio::test]
async fn forwards_only_via_selected_socks_and_fails_closed_on_disconnect() -> anyhow::Result<()> {
    run(false).await
}

#[tokio::test]
async fn failed_preflight_never_launches_claude() -> anyhow::Result<()> {
    run(true).await
}
