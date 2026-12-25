//! Interactive SSH and SOCKS5 launcher for Claude Code on macOS.
mod bridge;
mod identity;
mod profiles;
mod route;
mod sandbox;
mod server;
mod tunnel;

use anyhow::{Context, Result, ensure};
use bridge::{Bridge, Upstream};
use clap::{Parser, Subcommand};
use console::{Key, Term};
use profiles::{Endpoint, Profiles};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    process::ExitCode,
};

#[derive(Parser)]
#[command(
    name = "fscc",
    version,
    about = "选择 SSH 或 SOCKS5 节点，在 macOS 受限网络环境中运行 Claude Code",
    after_help = "直接运行 fscc 打开选择菜单。示例：fscc run work -- --continue  或  fscc -- --resume\n运行 fscc keygen 获取部署所需的 Mac 公钥。添加节点可直接粘贴 VPS 输出的 fscc+ssh:// 地址。"
)]
struct Cli {
    /// 为远程节点指定网卡，例如 en0。默认选择唯一可用的 en 网卡
    #[arg(long, global = true, value_name = "enN")]
    interface: Option<String>,
    #[command(subcommand)]
    action: Option<Action>,
    /// 传给 Claude 的参数，放在 -- 后
    #[arg(last = true, value_name = "CLAUDE_ARGS")]
    args: Vec<OsString>,
}

#[derive(Subcommand)]
enum Action {
    /// 通过管理 SSH 部署节点或管理独立的 Shadowsocks 服务
    #[command(subcommand)]
    Server(server::Command),
    /// 生成专用密钥或显示已有公钥，私钥保留在本机
    Keygen,
    /// 保存一个节点，地址在隐藏提示下输入
    Add {
        name: String,
        /// 从管道读取一行地址，无需把口令写进命令行
        #[arg(long)]
        stdin: bool,
        /// 允许覆盖已存在的同名节点
        #[arg(long)]
        replace: bool,
    },
    /// 仅列出节点名
    List,
    /// 删除指定节点
    Remove { name: String },
    /// 选择或指定节点，启动前台 Claude
    Run {
        name: Option<String>,
        #[arg(last = true, value_name = "CLAUDE_ARGS")]
        args: Vec<OsString>,
    },
    /// 检查所选节点和受限网络的 TLS 连通性，不发送 Claude 登录凭据
    Doctor { name: Option<String> },
}

fn read_uri(from_stdin: bool) -> Result<String> {
    if from_stdin {
        ensure!(
            !io::stdin().is_terminal(),
            "请使用管道提供地址，或省略 --stdin 后隐藏输入"
        );
        let mut value = String::new();
        io::stdin().take(4097).read_to_string(&mut value)?;
        ensure!(value.len() <= 4096, "代理地址过长");
        return Ok(value.trim_end_matches(['\n', '\r']).to_owned());
    }
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "请在终端中输入，或使用 fscc add 名称 --stdin"
    );
    eprint!("节点地址（隐藏输入，粘贴 fscc+ssh://… 或 SOCKS5 地址）> ");
    io::stderr().flush()?;
    Term::stderr()
        .read_secure_line()
        .context("无法读取代理地址")
}

fn add(profiles: &mut Profiles, name: &str, from_stdin: bool, replace: bool) -> Result<Endpoint> {
    ensure!(
        replace || !profiles.names().iter().any(|s| s == name),
        "节点已经存在，覆盖请使用 fscc add 名称 --replace"
    );
    let uri = read_uri(from_stdin)?;
    profiles.save(name, &uri, replace)?;
    let node = profiles.get(name)?;
    match &node {
        Endpoint::Ssh(_) => eprintln!("已保存 SSH 节点 {name}。验证连接请运行 fscc doctor {name}"),
        Endpoint::Socks(Upstream::Socks { auth: Some(_), .. }) => {
            eprintln!("已保存 {name}。SOCKS5 密码以明文保存在权限为 0600 的文件中。")
        }
        _ => eprintln!("已保存 {name}。"),
    }
    Ok(node)
}

fn choose(profiles: &mut Profiles, name: Option<String>) -> Result<Option<(String, Endpoint)>> {
    if let Some(name) = name {
        let up = profiles.get(&name)?;
        return Ok(Some((name, up)));
    }
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "非交互环境请指定节点，例如 fscc run work -- -p ..."
    );
    let term = Term::stderr();
    let names = profiles.names();
    let mut labels = names.clone();
    labels.push("＋ 添加并使用新节点".into());
    labels.push("◇ 临时节点（不保存）".into());
    let mut index = 0;
    eprintln!("\nClaude Code   ·   SSH / SOCKS5\n↑ ↓ 选择   Enter 确认   q 退出\n");
    loop {
        for (i, label) in labels.iter().enumerate() {
            let arrow = if i == index { "❯" } else { " " };
            term.write_line(&format!(" {arrow}  {label}"))?;
        }
        let key = term.read_key()?;
        term.clear_last_lines(labels.len())?;
        match key {
            Key::ArrowDown | Key::Char('j') => index = (index + 1) % labels.len(),
            Key::ArrowUp | Key::Char('k') => index = (index + labels.len() - 1) % labels.len(),
            Key::Char('q') | Key::Escape | Key::CtrlC => return Ok(None),
            Key::Enter => break,
            _ => {}
        }
    }
    if index < names.len() {
        let name = names[index].clone();
        let up = profiles.get(&name)?;
        return Ok(Some((name, up)));
    }
    if index == names.len() {
        eprint!("新节点名称 > ");
        io::stderr().flush()?;
        let name = term.read_line()?.trim().to_owned();
        if name.is_empty() {
            return Ok(None);
        }
        let up = add(profiles, &name, false, false)?;
        return Ok(Some((name, up)));
    }
    let up = profiles::parse_uri(&read_uri(false)?)?;
    Ok(Some(("临时节点".into(), up)))
}

async fn run(cli: Cli) -> Result<i32> {
    let (name, args, doctor) = match cli.action {
        Some(Action::Server(cmd)) => {
            ensure!(cli.interface.is_none(), "--interface 仅适用于会话和诊断");
            return cmd.execute();
        }
        Some(Action::Keygen) => {
            identity::print_or_create()?;
            return Ok(0);
        }
        Some(Action::Add {
            name,
            stdin,
            replace,
        }) => {
            add(&mut Profiles::load()?, &name, stdin, replace)?;
            return Ok(0);
        }
        Some(Action::List) => {
            let names = Profiles::load()?.names();
            if names.is_empty() {
                eprintln!("尚无节点。使用 fscc add work 添加，或直接输入 fscc。");
            }
            for name in names {
                println!("{name}");
            }
            return Ok(0);
        }
        Some(Action::Remove { name }) => {
            Profiles::load()?.remove(&name)?;
            eprintln!("已移除 {name}");
            return Ok(0);
        }
        Some(Action::Run { name, args }) => (name, args, false),
        Some(Action::Doctor { name }) => (name, Vec::new(), true),
        None => (None, cli.args, false),
    };
    sandbox::check_args(&args)?;
    let mut profiles = Profiles::load()?;
    let Some((name, endpoint)) = choose(&mut profiles, name)? else {
        return Ok(0);
    };
    match endpoint {
        Endpoint::Socks(upstream) => {
            let Upstream::Socks { addr, .. } = &upstream else {
                anyhow::bail!("配置中不能指定本地套接字");
            };
            let nic = route::configure(*addr, cli.interface.as_deref())?;
            eprintln!("fscc · {name} · {nic} · SOCKS5");
            session(upstream, &profiles, &args, doctor).await
        }
        Endpoint::Ssh(node) => {
            let key = identity::checked_key()?;
            let nic = route::configure(node.addr, cli.interface.as_deref())?;
            let bind = (!node.addr.ip().is_loopback()).then_some(nic.as_str());
            eprintln!("fscc · {name} · {nic} · 正在核对 SSH 主机密钥并建立隧道");
            let mut tunnel = tunnel::Tunnel::start(&node, bind, &key).await?;
            let upstream = tunnel.upstream();
            tokio::select! {
                result = tunnel.closed() => {
                    result.context("SSH 隧道中断，会话已停止")?;
                    anyhow::bail!("SSH 隧道已退出，会话已停止");
                }
                status=session(upstream,&profiles,&args,doctor)=>status,
            }
        }
    }
}

async fn session(
    upstream: Upstream,
    profiles: &Profiles,
    args: &[OsString],
    doctor: bool,
) -> Result<i32> {
    bridge::probe(&upstream, "api.anthropic.com", 443)
        .await
        .context("代理预检失败，未尝试直连")?;
    let mut bridge = Bridge::start(upstream).await.context("本地转发启动失败")?;
    eprintln!("fscc · 预检通过，启动受限会话");
    sandbox::launch(&mut bridge, profiles.path(), args, doctor).await
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if !cfg!(target_os = "macos") {
        eprintln!("仅支持 macOS");
        return ExitCode::FAILURE;
    }
    match run(Cli::parse()).await {
        Ok(code) => ExitCode::from(code as u8),
        Err(e) => {
            eprintln!("fscc · {e:#}");
            ExitCode::FAILURE
        }
    }
}
