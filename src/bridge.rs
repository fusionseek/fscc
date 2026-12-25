//! Per-session loopback CONNECT proxy. Destination names stay as bytes until
//! they reach the selected SOCKS server or private SSH tunnel.
use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const MAX_SESSIONS: usize = 128;
const MAX_HEADER: usize = 16 * 1024;
const CLIENT_LIMIT: Duration = Duration::from_secs(5);
const SOCKS_LIMIT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 12 });

#[derive(Clone)]
pub enum Upstream {
    Socks {
        addr: SocketAddr,
        auth: Option<(String, String)>,
    },
    Unix {
        socket: PathBuf,
        pid: u32,
    },
}

trait Transport: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Transport for T {}

pub struct Bridge {
    addr: SocketAddr,
    password: String,
    task: JoinHandle<Result<()>>,
}

impl Bridge {
    pub async fn start(upstream: Upstream) -> Result<Self> {
        let mut secret = [0; 24];
        getrandom::fill(&mut secret).map_err(|_| anyhow::anyhow!("无法生成本地代理凭据"))?;
        let password = URL_SAFE_NO_PAD.encode(secret);
        let expected = STANDARD.encode(format!("fscc:{password}"));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(serve(listener, Arc::new(upstream), Arc::new(expected)));
        Ok(Self {
            addr,
            password,
            task,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Only pass via the child environment or a private configuration file.
    pub fn proxy_url(&self) -> String {
        format!("http://fscc:{}@{}", self.password, self.addr())
    }

    pub async fn closed(&mut self) -> Result<()> {
        (&mut self.task).await.context("本地代理任务意外终止")?
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(
    listener: TcpListener,
    upstream: Arc<Upstream>,
    expected: Arc<String>,
) -> Result<()> {
    // Dropping the listener task also drops the JoinSet and cancels open tunnels.
    let mut active = JoinSet::new();
    loop {
        tokio::select! {
            _ = active.join_next(), if !active.is_empty() => {},
            next = listener.accept(), if active.len() < MAX_SESSIONS => {
                let (stream, _) = next.context("本地代理监听失败")?;
                let upstream = upstream.clone();
                let expected = expected.clone();
                active.spawn(async move {
                    // Never send raw request data, credentials or target names to logs.
                    let _ = handle(stream, &upstream, &expected).await;
                });
            }
        }
    }
}

const BAD_REQUEST: &str = "400 Bad Request";
const AUTH_REQUIRED: &str =
    "407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"fscc\"";
const CONNECT_ONLY: &str = "405 Method Not Allowed\r\nAllow: CONNECT";

async fn reject(client: &mut TcpStream, status: &str) -> Result<()> {
    let msg = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    timeout(CLIENT_LIMIT, client.write_all(msg.as_bytes())).await??;
    Ok(())
}

async fn handle(mut client: TcpStream, upstream: &Upstream, expected: &str) -> Result<()> {
    client.set_nodelay(true)?;
    let mut bytes = vec![0; MAX_HEADER];
    let (end, used) = match timeout(CLIENT_LIMIT, read_header(&mut client, &mut bytes)).await {
        Ok(Ok(bounds)) => bounds,
        Ok(Err(_)) => return reject(&mut client, BAD_REQUEST).await,
        Err(_) => return reject(&mut client, "408 Request Timeout").await,
    };
    let (host, port) = match parse_connect(&bytes[..end], expected) {
        Ok(target) => target,
        Err(status) => return reject(&mut client, status).await,
    };

    let mut remote = match timeout(SOCKS_LIMIT, open_socks(upstream, host, port)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(_)) => return reject(&mut client, "502 Bad Gateway").await,
        Err(_) => return reject(&mut client, "504 Gateway Timeout").await,
    };
    timeout(CLIENT_LIMIT, async {
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        // A client may pipeline TLS bytes together with its CONNECT headers.
        remote.write_all(&bytes[end..used]).await
    })
    .await??;
    drop(bytes);
    copy_bidirectional(&mut client, &mut remote).await?;
    Ok(())
}

async fn read_header(stream: &mut TcpStream, buf: &mut [u8]) -> Result<(usize, usize)> {
    let mut n = 0;
    while n < buf.len() {
        let scan = n.saturating_sub(3);
        let count = stream.read(&mut buf[n..]).await?;
        ensure!(count > 0, "请求中断");
        n += count;
        if let Some(i) = buf[scan..n].windows(4).position(|s| s == b"\r\n\r\n") {
            return Ok((scan + i + 4, n));
        }
    }
    bail!("请求头过长")
}

fn parse_connect<'a>(buf: &'a [u8], expected: &str) -> Result<(&'a str, u16), &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if req.parse(buf) != Ok(httparse::Status::Complete(buf.len())) {
        return Err(BAD_REQUEST);
    }
    let mut auth = req
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("Proxy-Authorization"));
    let token = auth.next().ok_or(AUTH_REQUIRED)?.value;
    if auth.next().is_some()
        || token.len() != 6 + expected.len()
        || !token[..6].eq_ignore_ascii_case(b"Basic ")
        || token[6..] != *expected.as_bytes()
    {
        return Err(AUTH_REQUIRED);
    }
    if req.method != Some("CONNECT") {
        return Err(CONNECT_ONLY);
    }
    for h in req.headers.iter() {
        if h.name.eq_ignore_ascii_case("Transfer-Encoding")
            || (h.name.eq_ignore_ascii_case("Content-Length") && h.value != b"0")
        {
            return Err(BAD_REQUEST);
        }
    }

    let (host, port) = req
        .path
        .and_then(|s| s.rsplit_once(':'))
        .ok_or(BAD_REQUEST)?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>().map_err(|_| BAD_REQUEST)?;
        ip
    } else {
        if host.contains(':') || !valid_host(host) {
            return Err(BAD_REQUEST);
        }
        host
    };
    if !port.as_bytes().iter().all(u8::is_ascii_digit) {
        return Err(BAD_REQUEST);
    }
    let port = port
        .parse::<u16>()
        .ok()
        .filter(|p| *p > 0)
        .ok_or(BAD_REQUEST)?;
    Ok((host, port))
}

fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (host.len() <= 254
            && host
                .strip_suffix('.')
                .unwrap_or(host)
                .split('.')
                .all(|label| {
                    (1..=63).contains(&label.len())
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                }))
}

/// Tests the same route, authentication and CONNECT used for actual sessions.
/// Never sends a Claude token, TLS ClientHello or any application data.
pub async fn probe(upstream: &Upstream, host: &str, port: u16) -> Result<()> {
    timeout(SOCKS_LIMIT, open_socks(upstream, host, port))
        .await
        .context("SOCKS5 连接超时")??;
    Ok(())
}

async fn open_socks(upstream: &Upstream, host: &str, port: u16) -> Result<Box<dyn Transport>> {
    ensure!(valid_host(host) && port != 0, "无效的代理目标地址");
    let (mut stream, auth): (Box<dyn Transport>, _) = match upstream {
        Upstream::Socks { addr, auth } => {
            let tcp = crate::route::connect(*addr)
                .await
                .context("无法连接 SOCKS5 节点")?;
            tcp.set_nodelay(true)?;
            (Box::new(tcp), auth.as_ref())
        }
        Upstream::Unix { socket, pid } => {
            let local = crate::tunnel::connect_socket(socket, *pid).await?;
            (Box::new(local), None)
        }
    };
    // Offer *only* the configured method. No downgrade to anonymous access.
    let method = if auth.is_some() { 2 } else { 0 };
    stream.write_all(&[5, 1, method]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    ensure!(response == [5, method], "SOCKS5 节点拒绝所选认证方式");
    if let Some((user, pass)) = auth {
        ensure!(
            (1..=255).contains(&user.len()) && (1..=255).contains(&pass.len()),
            "SOCKS5 用户名和密码各需 1 至 255 字节"
        );
        stream.write_all(&[1, user.len() as u8]).await?;
        stream.write_all(user.as_bytes()).await?;
        stream.write_u8(pass.len() as u8).await?;
        stream.write_all(pass.as_bytes()).await?;
        stream.read_exact(&mut response).await?;
        ensure!(response == [1, 0], "SOCKS5 认证失败");
    }

    let mut req = vec![5, 1, 0];
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            req.push(1);
            req.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            req.push(4);
            req.extend(ip.octets());
        }
        Err(_) => {
            req.extend([3, host.len() as u8]);
            req.extend(host.as_bytes());
        }
    }
    req.extend(port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut head = [0; 4];
    stream.read_exact(&mut head).await?;
    ensure!(head[0] == 5 && head[2] == 0, "SOCKS5 响应无效");
    ensure!(head[1] == 0, "SOCKS5 无法连接目标（错误码 {}）", head[1]);
    let size = match head[3] {
        1 => 4,
        4 => 16,
        3 => stream.read_u8().await? as usize,
        _ => bail!("SOCKS5 绑定地址类型无效"),
    };
    ensure!(size > 0, "SOCKS5 绑定地址为空");
    let mut discard = [0; 257];
    stream.read_exact(&mut discard[..size + 2]).await?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn mock(auth: bool) -> (TcpListener, Upstream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let upstream = Upstream::Socks {
            addr: listener.local_addr().unwrap(),
            auth: auth.then(|| ("alice".into(), "hello".into())),
        };
        (listener, upstream)
    }

    fn authorization(bridge: &Bridge) -> String {
        let url = bridge.proxy_url();
        let (credentials, _) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once('@')
            .unwrap();
        let basic = STANDARD.encode(credentials);
        format!("Proxy-Authorization: Basic {basic}\r\n")
    }

    async fn expect(stream: &mut TcpStream, expected: &[u8]) {
        let mut buf = vec![0; expected.len()];
        timeout(Duration::from_secs(3), stream.read_exact(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(buf, expected);
    }

    async fn request(bridge: &Bridge, target: &str, headers: &str, early: &[u8]) -> TcpStream {
        let mut client = TcpStream::connect(bridge.addr()).await.unwrap();
        let mut raw = format!("CONNECT {target} HTTP/1.1\r\n{headers}\r\n").into_bytes();
        raw.extend(early);
        client.write_all(&raw).await.unwrap();
        client
    }

    #[tokio::test]
    async fn authenticated_round_trip_with_remote_dns_and_buffered_payload() {
        let (listener, upstream) = mock(true).await;
        let bridge = Bridge::start(upstream).await.unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            expect(&mut s, &[5, 1, 2]).await;
            s.write_all(&[5, 2]).await.unwrap();
            expect(&mut s, b"\x01\x05alice\x05hello").await;
            s.write_all(&[1, 0]).await.unwrap();
            expect(&mut s, b"\x05\x01\x00\x03\x0cfake.invalid\x01\xbb").await;
            s.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 42])
                .await
                .unwrap();
            expect(&mut s, b"early").await;
            s.write_all(b"reply").await.unwrap();
        });
        let mut client = request(
            &bridge,
            "fake.invalid:443",
            &authorization(&bridge),
            b"early",
        )
        .await;
        expect(
            &mut client,
            b"HTTP/1.1 200 Connection Established\r\n\r\nreply",
        )
        .await;
        server.await.unwrap();
    }

    #[tokio::test]
    async fn local_credentials_are_required_and_session_specific() {
        let (listener, upstream) = mock(false).await;
        let bridge = Bridge::start(upstream.clone()).await.unwrap();
        let other = Bridge::start(upstream).await.unwrap();
        assert!(bridge.addr().ip().is_loopback());
        for header in [
            "".into(),
            authorization(&other),
            authorization(&bridge).repeat(2),
        ] {
            let mut client = request(&bridge, "fake.invalid:443", &header, b"").await;
            expect(&mut client, b"HTTP/1.1 407 ").await;
        }
        assert!(
            timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }

    #[test]
    fn reject_ambiguous_authority_and_request_body() {
        for authority in [
            "bad",
            "bad:0",
            "bad:65536",
            "bad:+1",
            "[bad]:2",
            "::1:443",
            "x@y:443",
            "host/foo:42",
            "host?:42",
            "host..tld:80",
        ] {
            let raw =
                format!("CONNECT {authority} HTTP/1.1\r\nProxy-Authorization: Basic abc\r\n\r\n");
            assert!(parse_connect(raw.as_bytes(), "abc").is_err());
        }
        let headers = "Proxy-Authorization: Basic abc\r\n";
        let raw = format!("CONNECT [::1]:443 HTTP/1.1\r\n{headers}\r\n");
        assert_eq!(parse_connect(raw.as_bytes(), "abc"), Ok(("::1", 443)));
        let raw = format!("CONNECT x:443 HTTP/1.1\r\n{headers}Transfer-Encoding: chunked\r\n\r\n");
        assert_eq!(parse_connect(raw.as_bytes(), "abc"), Err(BAD_REQUEST));
        let raw = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        assert_eq!(parse_connect(raw.as_bytes(), "abc"), Err(CONNECT_ONLY));
    }

    #[tokio::test]
    async fn failed_or_downgraded_auth_does_not_expose_credentials() {
        for downgrade in [true, false] {
            let (listener, upstream) = mock(true).await;
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                expect(&mut s, &[5, 1, 2]).await;
                if downgrade {
                    s.write_all(&[5, 0]).await.unwrap();
                } else {
                    s.write_all(&[5, 2]).await.unwrap();
                    expect(&mut s, b"\x01\x05alice\x05hello").await;
                    s.write_all(&[1, 1]).await.unwrap();
                }
                assert_eq!(s.read(&mut [0; 1]).await.unwrap(), 0);
            });
            let error = probe(&upstream, "test.invalid", 443).await.unwrap_err();
            let text = format!("{error:#}");
            assert!(!text.contains("alice") && !text.contains("hello"));
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn failed_socks_request_never_connects_directly() {
        let (listener, upstream) = mock(false).await;
        let (destination, _) = mock(false).await;
        let target = destination.local_addr().unwrap();
        let bridge = Bridge::start(upstream).await.unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            expect(&mut s, &[5, 1, 0]).await;
            s.write_all(&[5, 0]).await.unwrap();
            expect(&mut s, &[5, 1, 0, 1, 127, 0, 0, 1]).await;
            expect(&mut s, &target.port().to_be_bytes()).await;
            s.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let mut client = request(&bridge, &target.to_string(), &authorization(&bridge), b"").await;
        expect(&mut client, b"HTTP/1.1 502 ").await;
        server.await.unwrap();
        assert!(
            timeout(Duration::from_millis(50), destination.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn stalled_socks_handshake_times_out() {
        let (listener, upstream) = mock(false).await;
        let bridge = Bridge::start(upstream).await.unwrap();
        let mut client = request(&bridge, "fake.invalid:443", &authorization(&bridge), b"").await;
        let (mut s, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        expect(&mut s, &[5, 1, 0]).await;
        expect(&mut client, b"HTTP/1.1 504 ").await;
        assert_eq!(s.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn dropping_bridge_cancels_inflight_handshake() {
        let (listener, upstream) = mock(false).await;
        let bridge = Bridge::start(upstream).await.unwrap();
        let mut client = request(&bridge, "fake.invalid:443", &authorization(&bridge), b"").await;
        let (mut s, _) = timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        expect(&mut s, &[5, 1, 0]).await;
        drop(bridge);
        for stream in [&mut s, &mut client] {
            let n = timeout(Duration::from_secs(2), stream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 0);
        }
    }
}
