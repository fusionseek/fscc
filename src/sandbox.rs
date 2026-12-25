use crate::bridge::Bridge;
use anyhow::{Context, Result, bail, ensure};
use serde_json::json;
use std::{
    collections::BTreeMap,
    env,
    ffi::{OsStr, OsString},
    io::{self, Write},
    os::unix::process::ExitStatusExt,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use tokio::{
    process::Command,
    signal::unix::{SignalKind, signal},
};

fn profile_path(path: &Path) -> Result<PathBuf> {
    match path.canonicalize() {
        Ok(real) => Ok(real),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(path.to_owned()),
        Err(e) => Err(e.into()),
    }
}

fn sandbox(port: u16, profiles: &Path) -> Result<Command> {
    let mut cmd = Command::new("/usr/bin/sandbox-exec");
    let policy = include_str!("sandbox.sb").replace("__PORT__", &port.to_string());
    let mut param = OsString::from("CC_PROFILES=");
    param.push(profile_path(profiles)?);
    let mut key = OsString::from("CC_KEY=");
    key.push(profile_path(&crate::identity::private_path()?)?);
    cmd.arg("-D")
        .arg(param)
        .arg("-D")
        .arg(key)
        .arg("-p")
        .arg(policy);
    cmd.kill_on_drop(true);
    Ok(cmd)
}

fn settings(proxy: &str) -> BTreeMap<&'static str, &str> {
    BTreeMap::from([
        ("https_proxy", proxy),
        ("http_proxy", proxy),
        ("HTTPS_PROXY", proxy),
        ("HTTP_PROXY", proxy),
        ("no_proxy", ""),
        ("NO_PROXY", ""),
        ("CLAUDE_CODE_DISABLE_AGENT_VIEW", "1"),
        ("CLAUDE_CODE_DISABLE_BACKGROUND_TASKS", "1"),
        ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
        ("DISABLE_TELEMETRY", "1"),
        ("DISABLE_ERROR_REPORTING", "1"),
        ("DISABLE_AUTOUPDATER", "1"),
    ])
}

fn clean_environment(cmd: &mut Command) {
    // Do not let a shell's old proxy, process wrapper or external agent socket
    // override this session. Credentials for Claude itself stay as they are.
    for (key, _) in env::vars_os() {
        let name = key.to_string_lossy().to_ascii_uppercase();
        if name.ends_with("_PROXY")
            || name.starts_with("CLAUDE_CODE_PROXY_")
            || matches!(
                name.as_str(),
                "CLAUDE_CC_CONFIG"
                    | "CLAUDE_CODE_PROCESS_WRAPPER"
                    | "ANTHROPIC_UNIX_SOCKET"
                    | "SSH_AUTH_SOCK"
                    | "CLAUDE_CODE_AGENT_VIEW"
                    | "CLAUDE_CODE_PROXY"
                    | "CLAUDE_CODE_ENABLE_PROXY"
                    | "CLAUDE_CODE_ARGS_FROM_ENV"
            )
        {
            cmd.env_remove(key);
        }
    }
}

fn claude_binary() -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let path = env::var_os("PATH").context("没有设置 PATH")?;
    // No shell, aliases or hicc. Avoid implicit current-directory lookups.
    env::split_paths(&path)
        .filter(|d| d.is_absolute())
        .map(|d| d.join("claude"))
        .find(|p| {
            p.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .context("未在 PATH 中找到可执行的 claude")
}

pub fn check_args(args: &[OsString]) -> Result<()> {
    for arg in args {
        if arg == OsStr::new("--") {
            break;
        }
        let s = arg.to_string_lossy();
        let flag = s.split('=').next().unwrap_or_default();
        ensure!(
            !matches!(
                flag,
                "--settings"
                    | "--setting-sources"
                    | "--bg"
                    | "--background"
                    | "--remote-control"
                    | "--rc"
                    | "--daemon"
                    | "--bare"
                    | "--agents-view"
            ),
            "fscc 不允许覆盖会话设置或启动独立后台服务"
        );
    }
    if let Some(first) = args.first() {
        ensure!(
            !matches!(
                first.to_str(),
                Some("agents" | "daemon" | "remote-control" | "background" | "bg")
            ),
            "fscc 仅支持前台会话"
        );
    }
    Ok(())
}

pub async fn launch(
    bridge: &mut Bridge,
    profiles: &Path,
    args: &[OsString],
    doctor: bool,
) -> Result<i32> {
    let proxy = bridge.proxy_url();
    let env = settings(&proxy);
    let mut cmd = sandbox(bridge.addr().port(), profiles)?;
    clean_environment(&mut cmd);
    cmd.envs(&env);
    // Created outside the repo, mode 0600, and removed after wait (including errors).
    // Never pass proxy credentials as CLI arguments.
    let mut file: Option<NamedTempFile> = None;
    if doctor {
        cmd.arg("/usr/bin/curl").args([
            "-q",
            "--head",
            "--silent",
            "--show-error",
            "--max-time",
            "20",
            "--output",
            "/dev/null",
            "--write-out",
            "API 响应状态 HTTP %{http_code}\\n",
            "https://api.anthropic.com/",
        ]);
        // Do not load ~/.curlrc or use a user's stored proxy or credentials.
        cmd.env_remove("CURL_HOME");
    } else {
        let mut tmp = tempfile::Builder::new()
            .prefix("fscc-")
            .suffix(".json")
            .tempfile()
            .context("无法创建临时 Claude 设置")?;
        serde_json::to_writer(
            &mut tmp,
            &json!({"env":env,"disableAgentView":true,"disableRemoteControl":true}),
        )?;
        tmp.flush()?;
        cmd.arg(claude_binary()?)
            .arg("--settings")
            .arg(tmp.path())
            .args(args);
        file = Some(tmp);
    }
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    // The interactive child receives Ctrl+C directly from the foreground pgrp.
    // Its first Ctrl+C normally cancels a response, not the entire session.
    let _interrupt = signal(SignalKind::interrupt())?;
    let mut child = cmd.spawn().context("未能启动 macOS 沙箱，已拒绝直接运行")?;
    let result = tokio::select! {
        status = child.wait()=> {
            let status = status.context("无法获取受限进程的退出状态")?;
            status.code().unwrap_or_else(||128+status.signal().unwrap_or(1))
        }
        error = bridge.closed()=> {
            let _=child.kill().await;
            error.context("会话代理意外停止")?;
            bail!("会话代理意外停止");
        }
        _=term.recv()=>{let _=child.kill().await;143}
        _=hup.recv()=>{let _=child.kill().await;129}
    };
    drop(file);
    if doctor && result != 0 {
        bail!("沙箱中的 TLS 连通性测试失败，没有尝试直连");
    }
    if doctor {
        eprintln!("fscc · 沙箱到 API 的 TLS 验证通过，未检查账号权限");
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_settings_override_and_background_mode() {
        for arg in [
            "--settings=foo",
            "--setting-sources",
            "--bg",
            "--bare",
            "agents",
            "remote-control",
        ] {
            assert!(check_args(&[arg.into()]).is_err());
        }
        check_args(&["--continue".into()]).unwrap();
    }

    #[test]
    fn all_proxy_names_are_consistent() {
        let map = settings("http://127.0.0.1:5555");
        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            assert_eq!(map[key], map["http_proxy"]);
        }
        assert_eq!(map["NO_PROXY"], "");
        assert_eq!(map["no_proxy"], "");
    }
}
