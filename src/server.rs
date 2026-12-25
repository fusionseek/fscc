//! Provision a VPS over the operator's existing SSH login. The Linux CLI
//! shipped as a release asset and the script sent by this command are identical.
use crate::{
    identity,
    profiles::{self, Endpoint, Profiles},
};
use anyhow::{Context, Result, bail, ensure};
use clap::{Args, Subcommand};
use std::{
    io::{self, IsTerminal, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::{Command as Process, Stdio},
};

const SCRIPT: &[u8] = include_bytes!("../deploy-server.py");

#[derive(Subcommand)]
pub enum Command {
    /// 部署并保存节点。省略 --host 时交互输入 SSH 管理地址
    Deploy(Deploy),
}

#[derive(Args)]
pub struct Deploy {
    /// VPS 数字 IP
    #[arg(long)]
    host: Option<IpAddr>,
    /// 外部 SSH 端口，默认 22
    #[arg(long, short = 'p')]
    port: Option<u16>,
    /// SSH 管理账号，默认 root。其他账号需要免交互 sudo
    #[arg(long)]
    user: Option<String>,
    /// 登录 VPS 用的管理密钥路径，默认为 OpenSSH 默认密钥或本机 agent
    #[arg(long, short = 'i', value_name = "FILE")]
    identity: Option<PathBuf>,
    /// 保存到本机的节点名，不覆盖其他节点
    #[arg(long, default_value = "vps")]
    name: String,
    /// 预检服务器配置，不修改远端用户和 SSH 配置，不保存节点
    #[arg(long)]
    check: bool,
    /// 允许替换服务器已授权的 Mac 公钥，旧密钥将失去新连接权限
    #[arg(long)]
    replace_key: bool,
}

fn ask(label: &str, default: &str) -> Result<String> {
    eprint!("{label} > ");
    io::stderr().flush()?;
    let mut line = String::new();
    ensure!(io::stdin().read_line(&mut line)? != 0, "已取消部署");
    let value = line.trim();
    Ok(if value.is_empty() { default } else { value }.to_owned())
}

impl Deploy {
    fn target(&self) -> Result<(String, SocketAddr)> {
        let host = match self.host {
            Some(ip) => ip,
            None => {
                ensure!(
                    io::stdin().is_terminal(),
                    "非交互部署需要 --host 指定 VPS 的数字 IP"
                );
                ask("VPS 的 IP 地址", "")?.parse().context("需要数字 IP")?
            }
        };
        let user = match &self.user {
            Some(user) => user.clone(),
            None if self.host.is_none() => ask("SSH 管理账号 [root]", "root")?,
            None => "root".to_owned(),
        };
        let port = match self.port {
            Some(port) => port,
            None if self.host.is_none() => ask("外部 SSH 端口 [22]", "22")?
                .parse()
                .context("无效的 SSH 端口")?,
            None => 22,
        };
        ensure!(
            !user.is_empty()
                && !user.starts_with('-')
                && user != "fsccproxy"
                && user
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
            "请指定 VPS 的 SSH 管理账号"
        );
        ensure!(
            port != 0
                && !host.is_loopback()
                && !host.is_unspecified()
                && !host.is_multicast()
                && match host {
                    IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_link_local(),
                    IpAddr::V6(ip) => ip.to_ipv4_mapped().is_none() && !ip.is_unicast_link_local(),
                },
            "需要 Mac 可访问的 VPS 单播地址和有效 SSH 端口"
        );
        Ok((user, SocketAddr::new(host, port)))
    }

    // Only the parsed IP and integer fields reach the remote shell. Read the
    // exact source length first, leaving the public key for --key-file -.
    fn remote_command(&self, user: &str, addr: SocketAddr, size: usize) -> String {
        let sudo = if user == "root" { "" } else { "sudo -n " };
        let check = if self.check { " --check" } else { "" };
        let replace = if self.replace_key {
            " --replace-key"
        } else {
            ""
        };
        format!(
            "{sudo}/usr/bin/python3 -I -c 'import sys; data=sys.stdin.buffer.read({size}); \
             len(data)=={size} or sys.exit(1); exec(compile(data, \"fscc\", \"exec\"))' \
             server deploy --lang zh --host {} --port {} --key-file -{check}{replace}",
            addr.ip(),
            addr.port()
        )
    }

    fn ssh(&self, user: &str, addr: SocketAddr) -> Process {
        let mut cmd = Process::new("/usr/bin/ssh");
        cmd.args([
            "-F",
            "/dev/null",
            "-T",
            "-a",
            "-x",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "StrictHostKeyChecking=ask",
            "-o",
            "HostKeyAlgorithms=ssh-ed25519",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=2",
        ]);
        if let Some(path) = &self.identity {
            cmd.args(["-o", "IdentitiesOnly=yes", "-i"]).arg(path);
        }
        cmd.arg("-l")
            .arg(user)
            .arg("-p")
            .arg(addr.port().to_string())
            .arg(addr.ip().to_string())
            .arg(self.remote_command(user, addr, SCRIPT.len()));
        cmd
    }
}

fn send(mut cmd: Process, script: &[u8], public: &str) -> Result<String> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("无法启动 SSH 管理连接")?;
    let mut stdin = child.stdin.take().context("无法写入 SSH 管道")?;
    let sent = stdin
        .write_all(script)
        .and_then(|()| writeln!(stdin, "{public}"));
    drop(stdin);
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "部署命令失败（{}）。请检查管理 SSH、Python 3 和 sudo 权限。也可以在 VPS 上运行 fscc server deploy",
        output.status
    );
    sent.context("未能发送完整的部署文件和公钥")?;
    String::from_utf8(output.stdout).context("服务端返回了非 UTF-8 数据")
}

fn returned_uri(output: &str, addr: SocketAddr) -> Result<&str> {
    let uri = output.trim_end_matches(['\r', '\n']);
    ensure!(
        uri.starts_with("fscc+ssh://") && uri.lines().count() == 1,
        "服务器应只返回一行 SSH 节点地址，未保存节点"
    );
    match profiles::parse_uri(uri)? {
        Endpoint::Ssh(node) if node.addr == addr => Ok(uri),
        _ => bail!("服务器返回的地址与 SSH 管理地址不同，未保存节点"),
    }
}

impl Command {
    pub fn execute(self, profiles: &mut Profiles) -> Result<()> {
        let Self::Deploy(opts) = self;
        let (user, addr) = opts.target()?;
        let name = &opts.name;
        if !opts.check {
            profiles::validate_name(name)?;
            if profiles.names().contains(name) {
                ensure!(
                    matches!(profiles.get(name)?, Endpoint::Ssh(node) if node.addr == addr),
                    "节点 {name} 已指向其他地址，请通过 --name 选择新名称"
                );
            }
        }
        let public = identity::public_or_create()?;
        eprintln!("fscc · SSH 管理连接 {user}@{addr} · 首次连接请通过 VPS 控制台核对主机指纹");
        let output = send(opts.ssh(&user, addr), SCRIPT, &public)?;
        if opts.check {
            ensure!(output.is_empty(), "预检返回了意外内容，请检查远端登录脚本");
            return Ok(());
        }
        let uri = returned_uri(&output, addr)?;
        println!("{uri}");
        profiles
            .save(name, uri, false)
            .context("VPS 已部署，本机未保存节点")?;
        eprintln!("已保存节点 {name}。保留管理连接，运行 fscc doctor {name} 验证。");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

    fn options() -> Deploy {
        Deploy {
            host: Some("203.0.113.8".parse().unwrap()),
            user: None,
            port: Some(2222),
            identity: None,
            name: "vps".into(),
            check: false,
            replace_key: false,
        }
    }

    #[test]
    fn safely_frame_script_and_public_key() -> Result<()> {
        let mut opts = options();
        let (user, addr) = opts.target()?;
        let script =
            b"import sys\nprint(' '.join(sys.argv[1:]))\nprint(sys.stdin.read().strip())\n";
        opts.check = true;
        opts.replace_key = true;
        let mut cmd = Process::new("/bin/sh");
        cmd.arg("-c")
            .arg(opts.remote_command(&user, addr, script.len()));
        let result = send(cmd, script, "ssh-ed25519 example")?;
        assert_eq!(
            result,
            "server deploy --lang zh --host 203.0.113.8 --port 2222 --key-file - --check --replace-key\nssh-ed25519 example\n"
        );
        let mut cmd = Process::new("/bin/sh");
        cmd.arg("-c")
            .arg(opts.remote_command(&user, addr, SCRIPT.len()));
        assert!(send(cmd, script, "partial").is_err());
        Ok(())
    }

    #[test]
    fn restrict_admin_target_and_authentication() -> Result<()> {
        let mut opts = options();
        for invalid in ["", "fsccproxy", "-o", "bob;echo", "a@b", "a\nb"] {
            opts.user = Some(invalid.into());
            assert!(opts.target().is_err());
        }
        opts.user = Some("admin".into());
        let (user, addr) = opts.target()?;
        let cmd = opts.ssh(&user, addr);
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(args.contains(&"StrictHostKeyChecking=ask"));
        assert!(args.contains(&"-a"));
        assert!(
            args.last()
                .unwrap()
                .starts_with("sudo -n /usr/bin/python3 -I")
        );
        assert!(!args.last().unwrap().contains("admin"));
        for host in ["127.0.0.1", "fe80::1", "0.0.0.0", "::ffff:203.0.113.8"] {
            opts.host = Some(host.parse()?);
            assert!(opts.target().is_err());
        }
        Ok(())
    }

    #[test]
    fn only_accept_the_exact_provisioned_ssh_endpoint() -> Result<()> {
        let (_, addr) = options().target()?;
        let mut key = [42; 51];
        key[..19].copy_from_slice(b"\0\0\0\x0bssh-ed25519\0\0\0\x20");
        let uri = format!(
            "fscc+ssh://fsccproxy@{addr}?hostkey={}",
            URL_SAFE_NO_PAD.encode(key)
        );
        assert_eq!(returned_uri(&format!("{uri}\n"), addr)?, uri);
        for bad in [
            uri.replace("2222?", "2223?"),
            uri.replace("113.8:", "113.9:"),
            format!("extra\n{uri}"),
            "socks5://203.0.113.8:2222".to_owned(),
        ] {
            assert!(returned_uri(&bad, addr).is_err());
        }
        Ok(())
    }
}
