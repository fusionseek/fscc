//! Private OpenSSH dynamic forward. No TCP SOCKS listener is exposed on the Mac.
use crate::bridge::Upstream;
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    fs, io,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::Stdio,
    time::Duration,
};
use tempfile::{Builder, TempDir};
use tokio::{
    net::UnixStream,
    process::{Child, Command},
    signal::unix::{SignalKind, signal},
    time::{sleep, timeout},
};

#[derive(Clone)]
pub struct SshNode {
    pub addr: SocketAddr,
    pub host_key: [u8; 51],
}

pub struct Tunnel {
    child: Child,
    upstream: Upstream,
    _directory: TempDir,
}

impl Tunnel {
    pub async fn start(
        node: &SshNode,
        interface: Option<&str>,
        private_key: &Path,
    ) -> Result<Self> {
        let directory = session_dir()?;
        let socket = directory.path().join("s");
        let mut cmd = ssh_command(node, interface, private_key, &socket)?;
        let mut term = signal(SignalKind::terminate())?;
        let mut hup = signal(SignalKind::hangup())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut child = cmd.spawn().context("无法启动 /usr/bin/ssh")?;
        let pid = child.id().context("未获取 SSH 进程号")?;
        let ready = tokio::select! {
            status = child.wait() => {
                bail!("SSH 在建立通道前退出（{}），请检查服务器主机公钥和本机私钥", status?)
            }
            result = timeout(Duration::from_secs(60), wait_ready(&socket, pid)) =>
                result.context("等待 SSH 登录超时").and_then(|r| r),
            _ = term.recv() => Err(anyhow::anyhow!("SSH 启动被终止")),
            _ = hup.recv() => Err(anyhow::anyhow!("SSH 启动时终端断开")),
            _ = interrupt.recv() => Err(anyhow::anyhow!("已取消 SSH 登录")),
        };
        if let Err(e) = ready {
            // Let ssh restore the terminal if it was reading a passphrase.
            // The unwaited child retains this PID until reaped.
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
            if timeout(Duration::from_secs(1), child.wait()).await.is_err() {
                let _ = child.kill().await;
            }
            return Err(e);
        }
        Ok(Self {
            child,
            upstream: Upstream::Unix { socket, pid },
            _directory: directory,
        })
    }

    pub fn upstream(&self) -> Upstream {
        self.upstream.clone()
    }

    pub async fn closed(&mut self) -> Result<()> {
        let status = self.child.wait().await.context("无法获取 SSH 进程状态")?;
        bail!("SSH 通道已断开（{status}），拒绝直连")
    }
}

// Command::kill_on_drop kills the SSH process even when startup gets cancelled.
// TempDir then removes both the one-host trust file and the socket.
fn session_dir() -> Result<TempDir> {
    // macOS limits sun_path to 104 bytes. $TMPDIR can already be longer.
    Builder::new()
        .prefix("fscc-ssh-")
        .rand_bytes(16)
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/private/tmp")
        .context("无法创建独立的 SSH 会话目录")
}

fn ssh_command(
    node: &SshNode,
    interface: Option<&str>,
    private_key: &Path,
    socket: &Path,
) -> Result<Command> {
    if let Some(name) = interface {
        ensure!(
            name.strip_prefix("en")
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                && name.len() < libc::IFNAMSIZ,
            "SSH 网卡必须是 en 开头的物理网卡"
        );
    }
    let key = private_key.canonicalize().context("SSH 私钥路径不可用")?;
    let meta = key.metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o077 == 0,
        "SSH 私钥必须为当前用户的私有文件，请检查文件所有者和权限（建议 0600）"
    );
    // OpenSSH performs its own expansion of % tokens and environment variables.
    ensure!(
        !key.as_os_str()
            .as_encoded_bytes()
            .iter()
            .any(|c| matches!(c, b'%' | b'$') || c.is_ascii_control()),
        "SSH 私钥路径不支持 %、$ 或控制字符"
    );

    let known_hosts = socket.with_file_name("known_hosts");
    fs::write(
        &known_hosts,
        format!(
            "fscc-pinned ssh-ed25519 {}\n",
            STANDARD.encode(node.host_key)
        ),
    )
    .context("无法写入会话主机公钥")?;
    let mut cmd = Command::new("/usr/bin/ssh");
    cmd.env_clear()
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .args(["-F", "/dev/null", "-nNT", "-D"])
        .arg(socket)
        .arg("-i")
        .arg(key)
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", known_hosts.display()));
    for option in [
        "HostKeyAlias=fscc-pinned",
        "HostKeyAlgorithms=ssh-ed25519",
        "StrictHostKeyChecking=yes",
        "GlobalKnownHostsFile=/dev/null",
        "UpdateHostKeys=no",
        "VerifyHostKeyDNS=no",
        "CheckHostIP=no",
        "IdentityFile=none",
        "CertificateFile=none",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ForwardAgent=no",
        "PreferredAuthentications=publickey",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "ProxyCommand=none",
        "ProxyJump=none",
        "ControlMaster=no",
        "ControlPath=none",
        "ExitOnForwardFailure=yes",
        "StreamLocalBindUnlink=no",
        "StreamLocalBindMask=0177",
        "ConnectionAttempts=1",
        "ConnectTimeout=12",
        "ServerAliveInterval=10",
        "ServerAliveCountMax=2",
    ] {
        cmd.arg("-o").arg(option);
    }
    if let Some(name) = interface {
        cmd.args(["-B", name]);
    }
    cmd.args(["-l", "fsccproxy", "-p"])
        .arg(node.addr.port().to_string())
        .arg("--")
        .arg(node.addr.ip().to_string());
    Ok(cmd)
}

async fn wait_ready(socket: &Path, pid: u32) -> Result<()> {
    loop {
        match UnixStream::connect(socket).await {
            Ok(stream) => return verify_peer(&stream, pid),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                sleep(Duration::from_millis(50)).await
            }
            Err(e) => return Err(e).context("无法连接 SSH 动态转发套接字"),
        }
    }
}

fn verify_peer(stream: &UnixStream, pid: u32) -> Result<()> {
    ensure!(
        stream.peer_cred()?.pid() == Some(pid as libc::pid_t),
        "SSH 套接字不属于当前会话，已阻止连接"
    );
    Ok(())
}

/// Revalidate every new SOCKS connection, even after the readiness check.
pub(crate) async fn connect_socket(socket: &Path, pid: u32) -> Result<UnixStream> {
    let stream = UnixStream::connect(socket)
        .await
        .context("SSH 动态转发不可用")?;
    verify_peer(&stream, pid)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node() -> SshNode {
        let mut host_key = [42; 51];
        host_key[..19].copy_from_slice(b"\0\0\0\x0bssh-ed25519\0\0\0\x20");
        SshNode {
            addr: "[::1]:2222".parse().unwrap(),
            host_key,
        }
    }

    #[test]
    fn openssh_accepts_pinned_unix_forwarding_options() {
        let dir = session_dir().unwrap();
        assert_eq!(dir.path().metadata().unwrap().mode() & 0o777, 0o700);
        let socket = dir.path().join("s");
        let key = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let node = node();
        let cmd = ssh_command(&node, Some("en0"), key.path(), &socket).unwrap();

        // -G prints configuration then exits without attempting to authenticate or connect.
        let output = std::process::Command::new("/usr/bin/ssh")
            .env_clear()
            .arg("-G")
            .args(cmd.as_std().get_args())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let config = String::from_utf8(output.stdout).unwrap();
        for line in [
            "user fsccproxy",
            "hostname ::1",
            "port 2222",
            "bindinterface en0",
            "hostkeyalias fscc-pinned",
            "hostkeyalgorithms ssh-ed25519",
            "stricthostkeychecking true",
            "globalknownhostsfile /dev/null",
            "forwardagent no",
            "kbdinteractiveauthentication no",
            "passwordauthentication no",
            "preferredauthentications publickey",
            "exitonforwardfailure yes",
            &format!("dynamicforward {}", socket.display()),
        ] {
            assert!(config.lines().any(|s| s == line), "missing {line}");
        }
        assert_eq!(
            fs::read_to_string(dir.path().join("known_hosts")).unwrap(),
            format!(
                "fscc-pinned ssh-ed25519 {}\n",
                STANDARD.encode(node.host_key)
            )
        );
    }

    #[test]
    fn rejects_untrusted_options_and_shared_private_keys() {
        let dir = session_dir().unwrap();
        let key = tempfile::NamedTempFile::new_in(dir.path()).unwrap();
        let socket = dir.path().join("s");
        for name in ["-v", "en", "en1 2", "utun2", "en1\n"] {
            assert!(ssh_command(&node(), Some(name), key.path(), &socket).is_err());
        }
        fs::set_permissions(key.path(), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ssh_command(&node(), None, key.path(), &socket).is_err());
    }

    #[tokio::test]
    async fn unix_forwarder_must_belong_to_the_launched_process() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixListener,
        };
        let dir = session_dir().unwrap();
        let socket = dir.path().join("s");
        let listener = UnixListener::bind(&socket).unwrap();
        let pid = std::process::id();
        assert!(connect_socket(&socket, pid + 1).await.is_err());
        let (mut unauthorized, _) = listener.accept().await.unwrap();
        assert_eq!(unauthorized.read(&mut [0]).await.unwrap(), 0);

        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0; 3];
            s.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            s.write_all(&[5, 0]).await.unwrap();
            let mut req = [0; 19];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"\x05\x01\x00\x03\x0cfake.invalid\x01\xbb");
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
        });
        crate::bridge::probe(
            &Upstream::Unix {
                socket: socket.clone(),
                pid,
            },
            "fake.invalid",
            443,
        )
        .await
        .unwrap();
        server.await.unwrap();
        drop(dir);
        assert!(!socket.exists());
    }
}
