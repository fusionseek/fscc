//! Only the bridge process opens connections outside loopback.
//! Pin one interface for the entire session. Never retry via the default route.
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    io,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::OnceLock,
};
use tokio::net::{TcpSocket, TcpStream};

#[derive(Clone)]
struct Interface {
    index: u32,
    name: CString,
}

static BOUND: OnceLock<Interface> = OnceLock::new();

fn physical(name: &str) -> bool {
    name.strip_prefix("en")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
}

fn candidates(ip: IpAddr) -> io::Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let family = if ip.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let mut head = std::ptr::null_mut();
    // getifaddrs owns the list, addresses and names until freeifaddrs.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut item = head;
        while !item.is_null() {
            let info = &*item;
            item = info.ifa_next;
            let flags = libc::IFF_UP | libc::IFF_RUNNING;
            if info.ifa_addr.is_null()
                || info.ifa_name.is_null()
                || (*info.ifa_addr).sa_family as i32 != family
                || info.ifa_flags as i32 & flags != flags
            {
                continue;
            }
            // Ignore self-assigned/link-local addresses for public upstreams.
            if family == libc::AF_INET {
                let a = (*(info.ifa_addr.cast::<libc::sockaddr_in>()))
                    .sin_addr
                    .s_addr;
                if std::net::Ipv4Addr::from(a.to_ne_bytes()).is_link_local() {
                    continue;
                }
            } else {
                let a = (*(info.ifa_addr.cast::<libc::sockaddr_in6>()))
                    .sin6_addr
                    .s6_addr;
                if std::net::Ipv6Addr::from(a).is_unicast_link_local() {
                    continue;
                }
            }
            if let Ok(name) = CStr::from_ptr(info.ifa_name).to_str()
                && physical(name)
            {
                names.insert(name.to_owned());
            }
        }
        libc::freeifaddrs(head);
    }
    Ok(names)
}

pub fn configure(addr: SocketAddr, requested: Option<&str>) -> Result<String> {
    if addr.ip().is_loopback() {
        ensure!(requested.is_none(), "回环节点不能指定物理网卡");
        return Ok("本机回环".into());
    }
    let names = candidates(addr.ip()).context("无法读取可用网卡")?;
    let name = if let Some(chosen) = requested {
        ensure!(names.contains(chosen), "指定网卡不可用，或没有对应 IP 地址");
        chosen.to_owned()
    } else {
        match names.len() {
            0 => bail!("没有可用的 en 网卡，拒绝改走系统默认路由"),
            1 => names.into_iter().next().unwrap(),
            _ => bail!(
                "有多个可用网卡 {}，请用 --interface 指定一个",
                names.into_iter().collect::<Vec<_>>().join("、")
            ),
        }
    };
    let c_name = CString::new(name.as_str())?;
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    ensure!(index != 0, "所选网卡已离线");
    BOUND
        .set(Interface {
            name: c_name,
            index,
        })
        .map_err(|_| anyhow::anyhow!("本次会话已经绑定网卡"))?;
    Ok(name)
}

fn bind_interface(socket: &TcpSocket, v4: bool, interface: &Interface) -> io::Result<()> {
    let (level, opt) = if v4 {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    };
    // Darwin expects a 32-bit interface index for both socket options.
    unsafe {
        if libc::if_nametoindex(interface.name.as_ptr()) != interface.index {
            return Err(io::Error::new(
                io::ErrorKind::NetworkUnreachable,
                "网卡已变更",
            ));
        }
        if libc::setsockopt(
            socket.as_raw_fd(),
            level,
            opt,
            (&raw const interface.index).cast(),
            size_of::<u32>() as libc::socklen_t,
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub async fn connect(addr: SocketAddr) -> io::Result<TcpStream> {
    if addr.ip().is_loopback() {
        return TcpStream::connect(addr).await;
    }
    let iface = BOUND
        .get()
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "没有绑定物理网卡"))?;
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    bind_interface(&socket, addr.is_ipv4(), iface)?;
    socket.connect(addr).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_tunnel_selection() {
        for s in ["lo0", "utun3", "en", "awdl0", "en0/1", "bridge100"] {
            assert!(!physical(s));
        }
        assert!(physical("en0"));
    }

    #[tokio::test]
    async fn binds_darwin_sockets_without_sending_packets() {
        let name = CString::new("lo0").unwrap();
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0);
        let interface = Interface { index, name };
        bind_interface(&TcpSocket::new_v4().unwrap(), true, &interface).unwrap();
        bind_interface(&TcpSocket::new_v6().unwrap(), false, &interface).unwrap();
    }
}
