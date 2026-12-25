//! Provision a VPS over the operator's existing SSH login. The Linux CLI
//! shipped as a release asset and the script sent by this command are identical.
use crate::{
    identity,
    profiles::{self, Endpoint, Profiles},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Args, Subcommand};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use std::{
    io::{self, IsTerminal, Read, Write},
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    process::{Command as Process, ExitStatus, Stdio},
    thread,
};

const SCRIPT: &[u8] = include_bytes!("../deploy-server.py");

#[derive(Subcommand)]
pub enum Command {
    /// 默认部署 SSH 与 Shadowsocks，只保存并输出 SSH 节点地址
    Deploy(Deploy),
    /// 独立管理 Shadowsocks，不读取本机节点或专用密钥
    #[command(subcommand)]
    Ss(Ss),
}

#[derive(Args)]
pub struct Admin {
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
}

#[derive(Args)]
pub struct SsOptions {
    /// Shadowsocks TCP/UDP 端口（1024 至 65535）
    #[arg(long, value_parser = clap::value_parser!(u16).range(1024..))]
    ss_port: Option<u16>,
    /// 禁止自动在运行中的 firewalld 开放 Shadowsocks 端口
    #[arg(long)]
    no_firewall: bool,
}

#[derive(Args)]
pub struct Deploy {
    #[command(flatten)]
    admin: Admin,
    #[command(flatten)]
    ss: SsOptions,
    /// 仅部署 SSH
    #[arg(long, conflicts_with_all = ["ss_port", "no_firewall"])]
    ssh_only: bool,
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

#[derive(Subcommand)]
pub enum Ss {
    /// 独立部署 SS，成功后输出包含密钥的 Surge 配置
    Deploy {
        #[command(flatten)]
        admin: Admin,
        #[command(flatten)]
        ss: SsOptions,
        /// 只预检，不修改服务端，也不输出密钥
        #[arg(long)]
        check: bool,
    },
    /// 显示包含密钥的 Surge 配置或 ss:// 地址
    Show {
        #[command(flatten)]
        admin: Admin,
        /// 输出 Surge 配置（默认）
        #[arg(long, conflicts_with = "uri")]
        surge: bool,
        /// 输出 ss:// 地址
        #[arg(long)]
        uri: bool,
    },
    /// 检查 SS 服务状态，不输出密钥
    Status(Admin),
    /// 仅修复 fscc 旧版 SS 出站 ACL，必要时重启 SS，保留现有密码
    Repair(Admin),
    /// 更换 SS 密钥，原密钥将失效
    Rotate(Confirmed),
    /// 卸载 SS 服务，保留 SSH 节点
    Uninstall(Confirmed),
}

#[derive(Args)]
pub struct Confirmed {
    #[command(flatten)]
    admin: Admin,
    /// 确认执行操作
    #[arg(long, required = true)]
    yes: bool,
}

fn ask(label: &str, default: &str) -> Result<String> {
    eprint!("{label} > ");
    io::stderr().flush()?;
    let mut line = String::new();
    ensure!(io::stdin().read_line(&mut line)? != 0, "已取消操作");
    let value = line.trim();
    Ok(if value.is_empty() { default } else { value }.to_owned())
}

impl Admin {
    fn target(&self) -> Result<(String, SocketAddr)> {
        let host = match self.host {
            Some(ip) => ip,
            None => {
                ensure!(
                    io::stdin().is_terminal(),
                    "非交互操作需要 --host 指定 VPS 的数字 IP"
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

    fn ssh(&self, user: &str, addr: SocketAddr, remote: String) -> Process {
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
            .arg("--")
            .arg(addr.ip().to_string())
            .arg(remote);
        cmd
    }
}

struct Reply {
    status: ExitStatus,
    text: String,
}

// SSH runs one shell command. Only static words, parsed IP addresses and
// typed integers may reach the inner argument string. Paths and login names
// stay in the local ssh argv. Public keys travel after the framed script.
fn remote_command(user: &str, args: &str, size: usize) -> String {
    let sudo = if user == "root" { "" } else { "sudo -n " };
    format!(
        "{sudo}/usr/bin/python3 -I -c 'import sys; data=sys.stdin.buffer.read({size}); \
         len(data)=={size} or sys.exit(1); exec(compile(data, \"fscc\", \"exec\"))' server {args}"
    )
}

fn send(mut cmd: Process, script: &[u8], public: Option<&str>) -> Result<Reply> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("无法启动 SSH 管理连接")?;
    let mut stdin = child.stdin.take().context("无法写入 SSH 管道")?;
    let stdout = child.stdout.take().context("无法读取 SSH 管道")?;
    // Drain stdout while writing. A noisy shell or a rejected command must
    // neither deadlock the uploader nor consume unbounded memory.
    const MAX_REPLY: u64 = 8192;
    let mut bytes = Vec::new();
    let status = thread::scope(|scope| -> Result<ExitStatus> {
        let writer = scope.spawn(move || -> io::Result<()> {
            stdin.write_all(script)?;
            if let Some(key) = public {
                writeln!(stdin, "{key}")?;
            }
            Ok(())
        });
        let read = stdout.take(MAX_REPLY + 1).read_to_end(&mut bytes);
        if read.is_err() || bytes.len() > MAX_REPLY as usize {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let sent = writer.join().map_err(|_| anyhow::anyhow!("发送线程异常"))?;
        read.context("读取服务器响应失败")?;
        ensure!(
            bytes.len() <= MAX_REPLY as usize,
            "服务器响应过长，请检查远端登录脚本"
        );
        sent.context("未能发送完整的部署文件")?;
        Ok(status)
    })?;
    let text = String::from_utf8(bytes).context("服务端返回了非 UTF-8 数据")?;
    Ok(Reply { status, text })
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
    pub fn execute(self) -> Result<i32> {
        match self {
            Self::Deploy(opts) => opts.execute(),
            Self::Ss(cmd) => cmd.execute(),
        }
    }
}

impl SsOptions {
    fn append_to(&self, args: &mut String) {
        if let Some(port) = self.ss_port {
            args.push_str(&format!(" --ss-port {port}"));
        }
        if self.no_firewall {
            args.push_str(" --no-firewall");
        }
    }
}

fn request(
    admin: &Admin,
    user: &str,
    addr: SocketAddr,
    args: &str,
    public: Option<&str>,
) -> Result<Reply> {
    eprintln!("fscc · SSH 管理连接 {user}@{addr} · 首次连接请通过 VPS 控制台核对主机指纹");
    let remote = remote_command(user, args, SCRIPT.len());
    send(admin.ssh(user, addr, remote), SCRIPT, public)
}

impl Deploy {
    fn args(&self, addr: SocketAddr) -> String {
        let mut args = format!(
            "deploy --lang zh --host {} --port {} --key-file -",
            addr.ip(),
            addr.port()
        );
        if self.check {
            args.push_str(" --check");
        }
        if self.replace_key {
            args.push_str(" --replace-key");
        }
        if self.ssh_only {
            args.push_str(" --ssh-only");
        } else {
            self.ss.append_to(&mut args);
        }
        args
    }

    fn ssh_result<'a>(&self, reply: &'a Reply, addr: SocketAddr) -> Result<Option<&'a str>> {
        // Only a real combined deployment may return a usable SSH URI on exit 4.
        ensure!(
            reply.status.success()
                || (!self.check && !self.ssh_only && reply.status.code() == Some(4)),
            "部署失败（{}），请检查管理 SSH、Python 3 和 sudo 权限",
            reply.status
        );
        if self.check {
            ensure!(
                reply.text.is_empty(),
                "预检返回了意外内容，请检查远端登录脚本"
            );
            Ok(None)
        } else {
            Ok(Some(returned_uri(&reply.text, addr)?))
        }
    }

    fn execute(self) -> Result<i32> {
        let (user, addr) = self.admin.target()?;
        let name = &self.name;
        let mut profiles = Profiles::load()?;
        if !self.check {
            profiles::validate_name(name)?;
            if profiles.names().contains(name) {
                ensure!(
                    matches!(profiles.get(name)?, Endpoint::Ssh(node) if node.addr == addr),
                    "节点 {name} 已指向其他地址，请通过 --name 选择新名称"
                );
            }
        }
        let public = identity::public_or_create()?;
        let reply = request(&self.admin, &user, addr, &self.args(addr), Some(&public))?;
        let Some(uri) = self.ssh_result(&reply, addr)? else {
            return Ok(0);
        };
        profiles
            .save(name, uri, false)
            .context("VPS 已部署，本机未保存节点")?;
        println!("{uri}");
        eprintln!("已保存节点 {name}。保留管理连接，运行 fscc doctor {name} 验证。");
        if !reply.status.success() {
            eprintln!(
                "SSH 已就绪，Shadowsocks 部署失败。请用相同管理参数单独重试 fscc server ss deploy。"
            );
            return Ok(4);
        }
        if !self.ssh_only {
            eprintln!("请用相同管理参数运行 fscc server ss show 查看 Surge 配置。");
        }
        Ok(0)
    }
}

impl Ss {
    fn admin(&self) -> &Admin {
        match self {
            Self::Deploy { admin, .. }
            | Self::Show { admin, .. }
            | Self::Status(admin)
            | Self::Repair(admin)
            | Self::Rotate(Confirmed { admin, .. })
            | Self::Uninstall(Confirmed { admin, .. }) => admin,
        }
    }

    fn args(&self, host: IpAddr) -> String {
        match self {
            Self::Deploy { ss, check, .. } => {
                let mut args = format!("ss deploy --lang zh --host {host}");
                ss.append_to(&mut args);
                if *check {
                    args.push_str(" --check");
                }
                args
            }
            Self::Show { surge, uri, .. } => {
                let format = if *uri {
                    " --uri"
                } else if *surge {
                    " --surge"
                } else {
                    ""
                };
                format!("ss show --lang zh --host {host}{format}")
            }
            Self::Status(_) => "ss status --lang zh".into(),
            Self::Repair(_) => "ss repair --lang zh".into(),
            Self::Rotate(_) => "ss rotate --lang zh --yes".into(),
            Self::Uninstall(_) => "ss uninstall --lang zh --yes".into(),
        }
    }

    fn output<'a>(&self, text: &'a str, host: IpAddr) -> Result<Option<&'a str>> {
        if matches!(self, Self::Deploy { check: true, .. }) {
            ensure!(text.is_empty(), "SS 预检返回了意外内容，已隐藏输出");
            return Ok(None);
        }
        let line = text.strip_suffix('\n').unwrap_or(text);
        let valid = match self {
            Self::Status(_) => matches!(line, "active" | "inactive" | "not installed"),
            Self::Repair(_) => matches!(line, "repaired" | "unchanged"),
            Self::Rotate(_) => line == "rotated",
            Self::Uninstall(_) => line == "uninstalled",
            Self::Show { uri: true, .. } => valid_ss_uri(line, host),
            Self::Show { .. } => valid_surge(line, host, None),
            Self::Deploy { ss, .. } => valid_surge(line, host, ss.ss_port),
        };
        ensure!(valid, "服务器响应格式或地址不匹配，已隐藏输出");
        Ok(Some(line))
    }

    fn execute(self) -> Result<i32> {
        let admin = self.admin();
        let (user, addr) = admin.target()?;
        let reply = request(admin, &user, addr, &self.args(addr.ip()), None)?;
        ensure!(
            reply.status.success(),
            "Shadowsocks 操作失败（{}）",
            reply.status
        );
        if let Some(line) = self.output(&reply.text, addr.ip())? {
            println!("{line}");
        }
        Ok(0)
    }
}

// Reject banners, terminal controls, extra lines and unexpected key material.
// Never put a rejected response in error messages.
fn valid_key(key: &str) -> bool {
    key.len() == 44 && STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 32)
}

fn valid_surge(line: &str, host: IpAddr, expected_port: Option<u16>) -> bool {
    let Some((port, key)) = line
        .strip_prefix(&format!("FSCC-SS = ss, {host}, "))
        .and_then(|s| s.strip_suffix(", udp-relay=true"))
        .and_then(|s| s.split_once(", encrypt-method=2022-blake3-aes-256-gcm, password="))
    else {
        return false;
    };
    port.parse::<u16>().is_ok_and(|p| {
        p >= 1024 && p.to_string() == port && expected_port.is_none_or(|expected| expected == p)
    }) && valid_key(key)
}

fn valid_ss_uri(line: &str, host: IpAddr) -> bool {
    let Some((key, authority)) = line
        .strip_prefix("ss://2022-blake3-aes-256-gcm:")
        .and_then(|s| s.strip_suffix("#FSCC-SS"))
        .and_then(|s| s.split_once('@'))
    else {
        return false;
    };
    let Ok(raw) = percent_decode_str(key).decode_utf8() else {
        return false;
    };
    valid_key(&raw)
        && utf8_percent_encode(&raw, NON_ALPHANUMERIC).to_string() == key
        && authority.parse::<SocketAddr>().is_ok_and(|addr| {
            addr.ip() == host && addr.port() >= 1024 && addr.to_string() == authority
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use clap::Parser;
    use std::os::unix::process::ExitStatusExt;

    fn parse(args: &[&str]) -> Result<Command> {
        let cli =
            crate::Cli::try_parse_from(["fscc", "server"].into_iter().chain(args.iter().copied()))?;
        let Some(crate::Action::Server(command)) = cli.action else {
            bail!("expected a server command");
        };
        Ok(command)
    }

    fn ss(args: &[&str]) -> Result<Ss> {
        let Command::Ss(command) = parse(args)? else {
            bail!("expected an ss command");
        };
        Ok(command)
    }

    fn options() -> Deploy {
        let Command::Deploy(options) =
            parse(&["deploy", "--host", "203.0.113.8", "-p", "2222"]).unwrap()
        else {
            unreachable!()
        };
        options
    }

    #[test]
    fn safely_frame_script_and_public_key() -> Result<()> {
        let mut opts = options();
        let (user, addr) = opts.admin.target()?;
        let script =
            b"import sys\nprint(' '.join(sys.argv[1:]))\nprint(sys.stdin.read().strip())\n";
        opts.check = true;
        opts.replace_key = true;
        let mut cmd = Process::new("/bin/sh");
        cmd.arg("-c")
            .arg(remote_command(&user, &opts.args(addr), script.len()));
        let result = send(cmd, script, Some("ssh-ed25519 example"))?;
        assert!(result.status.success());
        assert_eq!(
            result.text,
            "server deploy --lang zh --host 203.0.113.8 --port 2222 --key-file - --check --replace-key\nssh-ed25519 example\n"
        );
        let mut cmd = Process::new("/bin/sh");
        cmd.arg("-c")
            .arg(remote_command(&user, &opts.args(addr), SCRIPT.len()));
        assert!(!send(cmd, script, Some("partial"))?.status.success());
        Ok(())
    }

    #[test]
    fn ss_payload_does_not_send_a_public_key_or_extra_newline() -> Result<()> {
        let mut script = b"import sys\nprint(repr(sys.stdin.buffer.read()))\n#".to_vec();
        script.resize(512 * 1024, b'x');
        let mut cmd = Process::new("/bin/sh");
        cmd.arg("-c")
            .arg(remote_command("root", "ss status --lang zh", script.len()));
        let result = send(cmd, &script, None)?;
        assert!(result.status.success());
        assert_eq!(result.text, "b''\n");
        // This child fills its output pipe before reading the input. The sender
        // must not block waiting for an input reader, or echo the banner.
        let mut noisy = Process::new("/usr/bin/python3");
        noisy.stderr(Stdio::null()).args([
            "-I",
            "-c",
            "import sys; sys.stdout.write('private'*200000); sys.stdin.read()",
        ]);
        assert!(send(noisy, &script, None).is_err());
        Ok(())
    }

    #[test]
    fn restrict_admin_target_and_authentication() -> Result<()> {
        let mut opts = options().admin;
        for invalid in ["", "fsccproxy", "-o", "bob;echo", "a@b", "a\nb"] {
            opts.user = Some(invalid.into());
            assert!(opts.target().is_err());
        }
        opts.user = Some("admin".into());
        opts.identity = Some("/tmp/secret name; echo".into());
        let (user, addr) = opts.target()?;
        let cmd = opts.ssh(
            &user,
            addr,
            remote_command(&user, "ss status --lang zh", SCRIPT.len()),
        );
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        assert!(args.contains(&"StrictHostKeyChecking=ask"));
        assert!(args.contains(&"-a"));
        assert!(args.contains(&"/tmp/secret name; echo"));
        let remote = args.last().unwrap();
        assert!(remote.starts_with("sudo -n /usr/bin/python3 -I"));
        for value in ["admin", "secret", " --port ", "--key-file"] {
            assert!(!remote.contains(value));
        }
        for host in ["127.0.0.1", "fe80::1", "0.0.0.0", "::ffff:203.0.113.8"] {
            opts.host = Some(host.parse()?);
            assert!(opts.target().is_err());
        }
        Ok(())
    }

    #[test]
    fn only_accept_the_exact_provisioned_ssh_endpoint() -> Result<()> {
        let opts = options();
        let (_, addr) = opts.admin.target()?;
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
            format!("{uri}\nFSCC-SS = ss, 203.0.113.8"),
            "socks5://203.0.113.8:2222".to_owned(),
        ] {
            assert!(returned_uri(&bad, addr).is_err());
        }
        let mut reply = Reply {
            status: ExitStatus::from_raw(4 << 8),
            text: uri.clone(),
        };
        assert_eq!(opts.ssh_result(&reply, addr)?, Some(uri.as_str()));
        let mut skip = options();
        skip.ssh_only = true;
        assert!(skip.ssh_result(&reply, addr).is_err());
        let mut check = options();
        check.check = true;
        assert!(check.ssh_result(&reply, addr).is_err());
        reply.status = ExitStatus::from_raw(1 << 8);
        assert!(opts.ssh_result(&reply, addr).is_err());
        Ok(())
    }

    #[test]
    fn validate_ss_options_and_confirmation_locally() {
        for args in [
            &["deploy", "--ssh-only", "--ss-port", "1080"][..],
            &["deploy", "--ssh-only", "--no-firewall"],
            &["deploy", "--ss-port", "65536"],
            &["ss", "deploy", "--ss-port", "1023"],
            &["ss", "deploy", "--ss-port", "8388;echo"],
            &["ss", "show", "--uri", "--surge"],
            &["ss", "show", "--host", "srv.example"],
            &["ss", "show", "--wecom"],
            &["ss", "rotate"],
            &["ss", "uninstall"],
            &["ss", "uninstall", "--y"],
            &["ss", "rotate", "--yes=false"],
            &["ss", "status", "--ss-port", "8388"],
            &["ss", "repair", "--yes"],
            &["ss", "repair", "--ss-port", "8388"],
            &["ss", "repair", "--uri"],
        ] {
            assert!(parse(args).is_err(), "unexpected acceptance of {args:?}");
        }
        for port in ["1024", "65535"] {
            assert!(parse(&["deploy", "--ss-port", port]).is_ok());
        }
    }

    #[test]
    fn pass_only_action_specific_flags_to_linux() -> Result<()> {
        let host: IpAddr = "203.0.113.8".parse()?;
        for (command, expected) in [
            (
                &[
                    "ss",
                    "deploy",
                    "--ss-port",
                    "8388",
                    "--no-firewall",
                    "--check",
                ][..],
                "ss deploy --lang zh --host 203.0.113.8 --ss-port 8388 --no-firewall --check",
            ),
            (
                &["ss", "show", "--port", "2345", "--surge"],
                "ss show --lang zh --host 203.0.113.8 --surge",
            ),
            (
                &["ss", "show", "--uri"],
                "ss show --lang zh --host 203.0.113.8 --uri",
            ),
            (&["ss", "status", "--user", "vps"], "ss status --lang zh"),
            (&["ss", "rotate", "--yes"], "ss rotate --lang zh --yes"),
            (
                &["ss", "uninstall", "--yes"],
                "ss uninstall --lang zh --yes",
            ),
        ] {
            assert_eq!(ss(command)?.args(host), expected);
        }
        let addr = SocketAddr::new(host, 2222);
        let Command::Deploy(opts) = parse(&["deploy", "--ss-port", "4444", "--no-firewall"])?
        else {
            unreachable!()
        };
        assert_eq!(
            opts.args(addr),
            "deploy --lang zh --host 203.0.113.8 --port 2222 --key-file - --ss-port 4444 --no-firewall"
        );
        let Command::Deploy(opts) = parse(&["deploy", "--ssh-only"])? else {
            unreachable!()
        };
        assert!(opts.args(addr).ends_with("--key-file - --ssh-only"));
        Ok(())
    }

    #[test]
    fn repair_uses_only_admin_connection_and_validates_one_status_line() -> Result<()> {
        let command = ss(&[
            "ss",
            "repair",
            "--host",
            "203.0.113.8",
            "--port",
            "2222",
            "--user",
            "admin",
            "-i",
            "/tmp/admin key",
        ])?;
        let admin = command.admin();
        let (user, addr) = admin.target()?;
        assert_eq!(user, "admin");
        assert_eq!(addr, "203.0.113.8:2222".parse()?);
        assert_eq!(
            admin.identity.as_deref(),
            Some(std::path::Path::new("/tmp/admin key"))
        );
        assert_eq!(command.args(addr.ip()), "ss repair --lang zh");
        for status in ["repaired", "unchanged"] {
            assert_eq!(
                command.output(&format!("{status}\n"), addr.ip())?,
                Some(status)
            );
        }
        for invalid in ["", "active", "rotated", "repaired\nsecret", "unchanged\n\n"] {
            let error = command.output(invalid, addr.ip()).unwrap_err();
            assert!(!error.to_string().contains("secret"));
        }
        Ok(())
    }

    #[test]
    fn validate_ss_output_without_leaking_unexpected_keys() -> Result<()> {
        let key = STANDARD.encode([0xfb; 32]);
        let encoded = utf8_percent_encode(&key, NON_ALPHANUMERIC);
        for host in ["2001:db8::1".parse()?, "203.0.113.1".parse()?] {
            let addr = SocketAddr::new(host, 8388);
            let surge = format!(
                "FSCC-SS = ss, {host}, 8388, encrypt-method=2022-blake3-aes-256-gcm, password={key}, udp-relay=true"
            );
            let uri = format!("ss://2022-blake3-aes-256-gcm:{encoded}@{addr}#FSCC-SS");
            let show = ss(&["ss", "show"])?;
            let show_uri = ss(&["ss", "show", "--uri"])?;
            assert_eq!(show.output(&surge, host)?, Some(surge.as_str()));
            assert_eq!(show_uri.output(&uri, host)?, Some(uri.as_str()));
            assert!(show.output(&uri, host).is_err());
            assert!(show_uri.output(&uri.replace("%3D", "="), host).is_err());
            assert!(
                show.output(&surge.replace(&key, "malformed"), host)
                    .is_err()
            );
            assert!(show.output(&format!("banner\n{surge}"), host).is_err());
            assert!(
                ss(&["ss", "deploy", "--ss-port", "4444"])?
                    .output(&surge, host)
                    .is_err()
            );
            for (cmd, allowed) in [
                (&["ss", "rotate", "--yes"][..], "rotated"),
                (&["ss", "uninstall", "--yes"], "uninstalled"),
                (&["ss", "status"], "active"),
                (&["ss", "status"], "not installed"),
                (&["ss", "repair"], "repaired"),
                (&["ss", "deploy", "--check"], ""),
            ] {
                let action = ss(cmd)?;
                assert!(action.output(allowed, host).is_ok());
                let error = action.output(&surge, host).unwrap_err();
                assert!(!error.to_string().contains(&key));
            }
        }
        Ok(())
    }
}
