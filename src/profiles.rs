use crate::bridge::Upstream;
use crate::tunnel::SshNode;
use anyhow::{Context, Result, anyhow, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{ErrorKind, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub enum Endpoint {
    Socks(Upstream),
    Ssh(SshNode),
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Config {
    proxies: BTreeMap<String, String>,
}

pub struct Profiles {
    path: PathBuf,
    config: Config,
}

impl Profiles {
    pub fn load() -> Result<Self> {
        let path = match env::var_os("CLAUDE_CC_CONFIG") {
            Some(p) => PathBuf::from(p),
            None => PathBuf::from(env::var_os("HOME").context("未设置 HOME")?)
                .join(".config/claude-cc/proxies.json"),
        };
        Self::load_path(path)
    }

    fn load_path(path: PathBuf) -> Result<Self> {
        ensure!(
            path.is_absolute() && path.file_name().is_some(),
            "代理配置必须是绝对文件路径，请检查 CLAUDE_CC_CONFIG 或 HOME"
        );
        let config = read_config(&path)?;
        Ok(Self { path, config })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn names(&self) -> Vec<String> {
        self.config.proxies.keys().cloned().collect()
    }

    pub fn get(&self, name: &str) -> Result<Endpoint> {
        let uri = self.config.proxies.get(name).context("未找到该代理")?;
        parse_uri(uri)
    }

    pub fn save(&mut self, name: &str, uri: &str, replace: bool) -> Result<()> {
        validate_name(name)?;
        parse_uri(uri)?;
        self.update(|config| {
            ensure!(
                replace || config.proxies.get(name).is_none_or(|old| old == uri),
                "同名节点已存在且地址或主机公钥不同，已保留原节点。请核实后另选名称"
            );
            config.proxies.insert(name.to_owned(), uri.to_owned());
            Ok(())
        })
    }

    pub fn remove(&mut self, name: &str) -> Result<()> {
        self.update(|config| {
            ensure!(config.proxies.remove(name).is_some(), "未找到该代理");
            Ok(())
        })
    }

    fn update(&mut self, change: impl FnOnce(&mut Config) -> Result<()>) -> Result<()> {
        let parent = self.path.parent().context("无效的配置目录")?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .context("无法创建配置目录")?;
        // Lock the directory, not the file whose inode changes on each rename.
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(parent)
            .context("无法打开配置目录，请使用非符号链接目录")?;
        let meta = dir.metadata()?;
        ensure!(
            meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o022 == 0,
            "配置目录应归当前用户所有，且其他用户和群组不可写"
        );
        dir.lock().context("无法锁定配置目录")?;
        let mut next = read_config(&self.path)?;
        change(&mut next)?;

        let mut temp = NamedTempFile::new_in(parent).context("无法创建临时配置文件")?;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
        serde_json::to_writer_pretty(&mut temp, &next).context("无法写入代理配置")?;
        temp.write_all(b"\n")?;
        temp.as_file().sync_all()?;
        temp.persist(&self.path).context("无法保存代理配置")?;
        self.config = next;
        Ok(())
    }
}

fn read_config(path: &Path) -> Result<Config> {
    let file: File = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Config::default()),
        Err(e) => return Err(e).context("无法读取代理配置，请检查路径和符号链接"),
    };
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() },
        "代理配置必须是当前用户所有的独立普通文件"
    );
    ensure!(
        meta.mode() & 0o7777 == 0o600,
        "代理配置权限应为 0600，请执行 chmod 600 修正配置文件权限"
    );
    // serde_json errors may include a malformed value containing a password.
    let config: Config = serde_json::from_reader(std::io::BufReader::new(file))
        .map_err(|_| anyhow!("无法解析代理配置，请检查 JSON 格式和 proxies 字段"))?;
    for name in config.proxies.keys() {
        validate_name(name)?;
    }
    Ok(config)
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(
        name.chars().next().is_some_and(char::is_alphanumeric)
            && name.chars().count() <= 64
            && name
                .chars()
                .all(|c| c.is_alphanumeric() || "._-".contains(c)),
        "代理名称应为 1 到 64 个字符，以字母或数字开头，只能包含字母、数字及 . _ -"
    );
    Ok(())
}

// Parse the authority literally. URL normalization must not reinterpret a shortened
// IPv4 address, a DNS name, or an unexpected path as a different endpoint.
pub fn parse_uri(uri: &str) -> Result<Endpoint> {
    if let Some(authority) = uri.strip_prefix("fscc+ssh://") {
        return parse_ssh(authority).map(Endpoint::Ssh);
    }
    parse_socks(uri).map(Endpoint::Socks)
}

fn parse_ssh(authority: &str) -> Result<SshNode> {
    let (endpoint, encoded) = authority
        .strip_prefix("fsccproxy@")
        .and_then(|s| s.split_once("?hostkey="))
        .context("SSH 节点需要 fsccproxy 用户、IP、端口和 hostkey 参数")?;
    let addr = endpoint
        .parse::<SocketAddr>()
        .map_err(|_| anyhow!("SSH 节点必须使用 IP:端口，IPv6 地址加方括号"))?;
    ensure!(
        addr.port() != 0
            && !endpoint.contains('%')
            && endpoint
                .rsplit_once(':')
                .is_some_and(|(_, port)| !port.starts_with('0'))
            && !addr.ip().is_unspecified()
            && !addr.ip().is_multicast()
            && match addr.ip() {
                std::net::IpAddr::V4(ip) => !ip.is_broadcast(),
                std::net::IpAddr::V6(ip) => ip.to_ipv4_mapped().is_none(),
            },
        "SSH 节点需要单播 IP 和有效端口，不接受范围 ID 或映射地址"
    );
    // OpenSSH wire format: a 4-byte length before each of the algorithm
    // name and the public key. Only the exact, unpadded URL-safe form is valid.
    const PREFIX: &[u8; 19] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
    let mut host_key = [0; 51];
    ensure!(
        encoded.len() == 68
            && URL_SAFE_NO_PAD.decode_slice(encoded, &mut host_key).is_ok()
            && host_key.starts_with(PREFIX),
        "SSH 节点的 hostkey 必须是 URL 安全、无填充的 Ed25519 主机公钥"
    );
    Ok(SshNode { addr, host_key })
}

fn parse_socks(uri: &str) -> Result<Upstream> {
    let authority = uri
        .strip_prefix("socks5://")
        .or_else(|| uri.strip_prefix("socks5h://"));
    let (endpoint, auth) = if let Some(authority) = authority {
        let authority = authority.strip_suffix('/').unwrap_or(authority);
        ensure!(
            !authority.contains(['/', '?', '#', '\\'])
                && !authority.chars().any(char::is_whitespace),
            "SOCKS5 地址不能含路径、参数或空白，凭据中的特殊字符请使用百分号编码"
        );
        if let Some((credentials, endpoint)) = authority.split_once('@') {
            let (user, pass) = credentials
                .split_once(':')
                .context("需要完整的用户名和密码")?;
            (endpoint, Some((decode_field(user)?, decode_field(pass)?)))
        } else {
            (authority, None)
        }
    } else {
        (uri, None)
    };
    let addr: SocketAddr = endpoint.parse().map_err(|_| {
        anyhow!("请使用 IP:端口 或 socks5h://用户名:密码@IP:端口，IPv6 地址加方括号，不使用域名")
    })?;
    ensure!(
        addr.port() != 0
            && !addr.ip().is_unspecified()
            && !addr.ip().is_multicast()
            && !endpoint.contains('%'),
        "请指定有效的 SOCKS5 单播 IP 和非零端口"
    );
    Ok(Upstream::Socks { addr, auth })
}

fn decode_field(raw: &str) -> Result<String> {
    let bytes = raw.as_bytes();
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'%' {
            ensure!(
                bytes.get(i + 1).is_some_and(u8::is_ascii_hexdigit)
                    && bytes.get(i + 2).is_some_and(u8::is_ascii_hexdigit),
                "凭据的百分号编码不完整，百分号本身应写为 %25"
            );
        }
    }
    let value = percent_decode_str(raw)
        .decode_utf8()
        .context("凭据必须是 UTF-8 编码")?;
    ensure!(
        (1..=255).contains(&value.len()) && !value.chars().any(char::is_control),
        "SOCKS5 用户名和密码各需 1 到 255 字节，且不能包含控制字符"
    );
    Ok(value.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn plain_socks_addr(endpoint: Endpoint) -> SocketAddr {
        let Endpoint::Socks(Upstream::Socks { addr, auth: None }) = endpoint else {
            panic!("expected an unauthenticated SOCKS5 profile")
        };
        addr
    }

    #[test]
    fn endpoints_are_numeric_and_credentials_decoded_once() {
        let plain = plain_socks_addr(parse_uri("127.0.0.1:1080").unwrap());
        assert_eq!(plain.port(), 1080);
        let Endpoint::Socks(Upstream::Socks {
            addr,
            auth: Some(auth),
        }) = parse_uri("socks5h://u%40x:p%3A%2520@[2001:db8::1]:1080/").unwrap()
        else {
            panic!("expected an authenticated SOCKS5 profile")
        };
        assert!(addr.is_ipv6());
        assert_eq!(auth, ("u@x".into(), "p:%20".into()));
        assert!(parse_uri("socks5://192.0.2.1:1080").is_ok());
    }

    fn example_key() -> [u8; 51] {
        let mut key = [0xfb; 51];
        key[..19].copy_from_slice(b"\0\0\0\x0bssh-ed25519\0\0\0\x20");
        key
    }

    #[test]
    fn ssh_and_legacy_socks_can_share_the_same_file() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("nodes.json");
        let mut profiles = Profiles::load_path(path.clone())?;
        profiles.save("old", "127.0.0.1:1080", true)?;
        let key = example_key();
        let encoded = URL_SAFE_NO_PAD.encode(key);
        for endpoint in ["203.0.113.1:22", "[2001:db8::1]:2222"] {
            let uri = format!("fscc+ssh://fsccproxy@{endpoint}?hostkey={encoded}");
            profiles.save("new", &uri, true)?;
            let saved = Profiles::load_path(path.clone())?;
            assert_eq!(plain_socks_addr(saved.get("old")?).port(), 1080);
            let Endpoint::Ssh(node) = saved.get("new")? else {
                panic!("expected an SSH profile")
            };
            assert_eq!(node.addr, endpoint.parse::<SocketAddr>()?);
            assert_eq!(node.host_key, key);
        }
        Ok(())
    }

    #[test]
    fn ssh_rejects_ambiguous_addresses_credentials_and_extra_parameters() {
        let key = URL_SAFE_NO_PAD.encode(example_key());
        for authority in [
            "root@203.0.113.1:22",
            "fsccproxy:secret@203.0.113.1:22",
            "fsccproxy@host.invalid:22",
            "fsccproxy@203.0.113.1",
            "fsccproxy@127.1:22",
            "fsccproxy@203.0.113.01:22",
            "fsccproxy@0.0.0.0:22",
            "fsccproxy@255.255.255.255:22",
            "fsccproxy@224.0.0.1:22",
            "fsccproxy@203.0.113.1:0",
            "fsccproxy@203.0.113.1:022",
            "fsccproxy@203.0.113.1:65536",
            "fsccproxy@203.0.113.1:22/",
            "fsccproxy@203.0.113.1:22?token=secret",
            "fsccproxy@[fe80::1%4]:22",
            "fsccproxy@[::ffff:203.0.113.1]:22",
            "fsccproxy@2001:db8::1:22",
        ] {
            let err = parse_uri(&format!("fscc+ssh://{authority}?hostkey={key}"))
                .err()
                .unwrap();
            assert!(!format!("{err:#}").contains("secret"));
        }
    }

    #[test]
    fn ssh_requires_exact_ed25519_wire_key_and_url_encoding() {
        let base = "fscc+ssh://fsccproxy@203.0.113.1:22";
        let key = example_key();
        let encoded = URL_SAFE_NO_PAD.encode(key);
        assert!(parse_uri(base).is_err());
        for suffix in [
            String::new(),
            encoded[..67].to_string(),
            format!("{encoded}="),
            format!("{encoded}#fragment"),
            format!("{encoded}&password=secret"),
            format!("{encoded}&hostkey={encoded}"),
            base64::engine::general_purpose::STANDARD.encode(key),
        ] {
            assert!(parse_uri(&format!("{base}?hostkey={suffix}")).is_err());
        }
        for position in [3, 4, 18] {
            let mut bad_key = key;
            bad_key[position] ^= 1;
            assert!(
                parse_uri(&format!(
                    "{base}?hostkey={}",
                    URL_SAFE_NO_PAD.encode(bad_key)
                ))
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_bad_profiles_without_disclosing_secrets() {
        for uri in [
            "socks5://name:secret@dns.invalid:80",
            "socks5://:secret@127.0.0.1:1080",
            "socks5://name:secret%@127.0.0.1:1080",
            "socks5://name:secret%0a@127.0.0.1:1080",
            "socks5://name:secret@127.0.0.1:1080/../",
            "socks5://127.0.0.1:1080?secret",
            "http://127.0.0.1:1080",
            "127.0.0.1:0",
            "0.0.0.0:1080",
            "127.1:1080",
        ] {
            let err = parse_uri(uri).err().unwrap();
            assert!(!format!("{err:#}").contains("secret"));
        }
        assert!(decode_field(&"a".repeat(256)).is_err());
        for name in ["", "-flag", "bad name", "a\nb", ".."] {
            assert!(validate_name(name).is_err());
        }
    }

    #[test]
    fn private_atomic_upserts_and_removal_preserve_other_profiles() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("new/proxies.json");
        let mut a = Profiles::load_path(path.clone())?;
        let mut b = Profiles::load_path(path.clone())?;
        a.save("节点", "127.0.0.1:1080", true)?;
        b.save("b", "127.0.0.1:1081", true)?;
        assert!(b.save("节点", "127.0.0.1:1082", false).is_err());
        b.save("节点", "127.0.0.1:1080", false)?;
        a.save("节点", "127.0.0.1:1082", true)?;
        assert_eq!(a.names(), vec!["b", "节点"]);
        assert_eq!(plain_socks_addr(a.get("节点")?).port(), 1082);
        assert_eq!(fs::metadata(&path)?.mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(path.parent().unwrap())?.mode() & 0o777, 0o700);
        assert!(a.save("节点", "bad", true).is_err());
        b.remove("b")?;
        let saved = Profiles::load_path(path)?;
        assert_eq!(saved.names(), vec!["节点"]);
        assert_eq!(plain_socks_addr(saved.get("节点")?).port(), 1082);
        Ok(())
    }

    #[test]
    fn reject_untrusted_files_and_keep_malformed_input_intact() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("proxies.json");
        let mut profiles = Profiles::load_path(path.clone())?;
        profiles.save("test", "127.0.0.1:1080", true)?;
        let link = dir.path().join("link");
        symlink(&path, &link)?;
        assert!(Profiles::load_path(link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
        assert!(Profiles::load_path(path.clone()).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
        let invalid = r#"{"proxies":"secret"}"#;
        fs::write(&path, invalid)?;
        let err = profiles.remove("test").unwrap_err();
        assert!(!format!("{err:#}").contains("secret"));
        assert_eq!(fs::read_to_string(path)?, invalid);
        Ok(())
    }
}
