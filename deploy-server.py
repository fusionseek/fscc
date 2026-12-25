#!/usr/bin/python3 -I
"""AlmaLinux, Debian and Ubuntu with systemd and OpenSSH. Manage restricted SSH and Shadowsocks."""
import argparse
import base64
import contextlib
import ctypes
import fcntl
import getpass
import grp
import hashlib
import http.client
import io
import ipaddress
import json
import os
import platform
from pathlib import Path
import pwd
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.parse import quote, urljoin, urlsplit
import warnings
import zipfile
import zlib

VERSION = "0.6.1"
LANGUAGE = "en"
USER = "fsccproxy"
OWNER = "fscc-managed-v1"
SSHD = "/usr/sbin/sshd"
CONFIG = Path("/etc/ssh/sshd_config")
KEYS = Path("/etc/ssh/fsccproxy.keys")
SHELL = "/usr/sbin/nologin"
START = "# >>> fscc managed SSH forwarding >>>"
END = "# <<< fscc managed SSH forwarding <<<"
TARGETS = ("api.anthropic.com:443", "claude.ai:443", "claude.com:443", "platform.claude.com:443")
WIRE_PREFIX = b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
OS_RELEASE = Path("/etc/os-release")
FIPS_FLAG = Path("/proc/sys/crypto/fips_enabled")
SELINUX_FLAG = Path("/sys/fs/selinux/enforce")
WECOM_HOST = "qyapi.weixin.qq.com"
WECOM_PATH = "/cgi-bin/webhook/send?key="


def msg(english, chinese):
    # Linux text consoles often have no CJK glyphs even with a UTF-8 locale.
    return chinese if LANGUAGE == "zh" else english


def require(condition, message):
    if not condition:
        raise ValueError(message)


def note(message):
    print(message, file=sys.stderr, flush=True)


def run(*cmd):
    proc = subprocess.run(list(map(str, cmd)), stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          encoding="utf-8", errors="replace", timeout=30)
    if proc.returncode:
        detail = proc.stderr.strip() or proc.stdout.strip()
        if not detail:
            detail = msg(f"exit code {proc.returncode}", f"退出码 {proc.returncode}")
        raise RuntimeError(msg(f"{cmd[0]} failed. {detail[:500]}", f"{cmd[0]} 失败：{detail[:500]}"))
    return proc.stdout


def platform_settings():
    # Read data only. Never execute os-release or systemd environment files as root.
    fields = {}
    for line in OS_RELEASE.read_text(encoding="utf-8").splitlines():
        key, _, value = line.partition("=")
        if key in ("ID", "VERSION_ID"):
            fields[key] = value.strip().strip("\"'")
    distro = fields.get("ID")
    unit = {"almalinux": "sshd.service", "debian": "ssh.service",
            "ubuntu": "ssh.service"}.get(distro)
    require(unit, msg("This command requires AlmaLinux, Debian or Ubuntu with systemd.",
                      "当前脚本仅支持 AlmaLinux、Debian 或 Ubuntu 的 systemd 服务器"))
    if FIPS_FLAG.exists():
        require(FIPS_FLAG.read_text().strip() == "0",
                msg("FIPS mode does not support Ed25519. System security settings are unchanged.",
                    "FIPS 模式与 fscc 的 Ed25519 节点不兼容，未更改系统安全策略"))
    # The flag is present for both permissive and enforcing SELinux.
    selinux = SELINUX_FLAG.exists()
    if selinux:
        require(shutil.which("restorecon"),
                msg("SELinux is active. Install policycoreutils to provide restorecon.",
                    "SELinux 已启用，缺少 restorecon，请先安装 policycoreutils"))
    status = msg("enabled", "已启用") if selinux else msg("not detected", "未检测到")
    note("{} {} - {} - SELinux {}".format(distro, fields.get("VERSION_ID", ""), unit, status))
    return unit, selinux


def relabel(path, selinux):
    if selinux:
        # The staged file may have inherited a different label before rename.
        # Let the host's policy decide the correct type, including local overrides.
        run("restorecon", str(path))
        if shutil.which("matchpathcon"):
            run("matchpathcon", "-V", str(path))


def parse_key(text):
    parts = text.strip().split()
    require(len(parts) >= 2 and parts[0] == "ssh-ed25519" and len(parts[1]) == 68
            and len(text.strip().splitlines()) == 1,
            msg("Paste one ssh-ed25519 public key line. Keep the private key on your Mac.",
                "仅接受一行 ssh-ed25519 公钥，请勿粘贴私钥"))
    key = base64.b64decode(parts[1], validate=True)
    require(len(key) == 51 and key.startswith(WIRE_PREFIX), msg("Invalid public key.", "公钥格式有误"))
    return key


def authority(host, port):
    ip = ipaddress.ip_address(host)
    require(not (ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local
                 or getattr(ip, "ipv4_mapped", None) or "%" in host or host == "255.255.255.255"),
            msg("Enter a unicast VPS IP address reachable from your Mac.", "请输入 Mac 可以访问的 VPS 单播 IP"))
    require(1 <= port <= 65535, msg("The port must be between 1 and 65535.", "端口应为 1 至 65535"))
    return f"[{ip}]:{port}" if ip.version == 6 else f"{ip}:{port}"


def import_uri(address, key):
    pin = base64.urlsafe_b64encode(key).decode("ascii").rstrip("=")
    return f"fscc+ssh://{USER}@{address}?hostkey={pin}"


class WeComError(RuntimeError):
    """Only errors constructed here may be displayed to the user."""


def read_wecom_key():
    # A VPS console can lack a controlling terminal. Never let getpass fall
    # back to echoing the webhook, or share a pipe with --key-file -.
    if not sys.stdin.isatty():
        raise WeComError(msg("A terminal is required for hidden input.", "请在交互终端中输入。"))
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        value = getpass.getpass(msg("WeCom robot URL or key (hidden) > ",
                                    "企业微信群机器人 Webhook 地址或 key（隐藏输入）> ")).strip()
    prefix = "https://" + WECOM_HOST + WECOM_PATH
    if value.startswith(prefix):
        value = value[len(prefix):]
    if not re.fullmatch(r"[A-Za-z0-9_-]{16,128}", value):
        raise WeComError(msg("Invalid WeCom robot URL or key.", "企业微信机器人地址或 key 格式无效。"))
    return value


def _zip_library():
    # Use the system ABI directly. No helper processes, files or password arguments.
    c = ctypes
    ptr, string, num, size = c.c_void_p, c.c_char_p, c.c_int, c.c_size_t
    mode = c.c_ushort if sys.platform == "darwin" else c.c_uint
    try:
        lib = c.CDLL("/usr/lib/libarchive.dylib" if sys.platform == "darwin" else "libarchive.so.13")
        for symbol, result, args in (
            ("archive_write_new", ptr, []),
            ("archive_write_set_format_zip", num, [ptr]),
            ("archive_write_set_options", num, [ptr, string]),
            ("archive_write_set_passphrase", num, [ptr, string]),
            ("archive_write_set_bytes_per_block", num, [ptr, num]),
            ("archive_write_open_memory", num, [ptr, ptr, size, c.POINTER(size)]),
            ("archive_entry_new", ptr, []),
            ("archive_entry_copy_pathname", None, [ptr, string]),
            ("archive_entry_set_size", None, [ptr, c.c_int64]),
            ("archive_entry_set_mode", None, [ptr, mode]),
            ("archive_write_header", num, [ptr, ptr]),
            ("archive_write_data", c.c_ssize_t, [ptr, string, size]),
            ("archive_write_finish_entry", num, [ptr]),
            ("archive_entry_free", None, [ptr]),
            ("archive_write_close", num, [ptr]),
            ("archive_write_free", num, [ptr]),
        ):
            fn = getattr(lib, symbol)
            fn.restype, fn.argtypes = result, args
    except (OSError, AttributeError):
        raise RuntimeError(msg("Install system libarchive with AES-256 ZIP support.",
                               "请安装支持 AES-256 ZIP 的系统 libarchive。")) from None
    return lib


def _zip_has_aes256(info):
    # Check the WinZip AES record in addition to the generic encryption flag.
    if not (info.flag_bits & 1) or info.compress_type != 99:
        return False
    extra = info.extra
    while len(extra) >= 4:
        length = int.from_bytes(extra[2:4], "little")
        if length + 4 > len(extra):
            return False
        if extra[:2] == b"\x01\x99":
            return length == 7 and extra[6:9] == b"AE\x03"
        extra = extra[4 + length:]
    return False


def encrypted_zip(files, password):
    require(isinstance(password, str) and password and password.isprintable(),
            msg("Invalid ZIP password.", "ZIP 密码无效。"))
    require(isinstance(files, dict) and 0 < len(files) <= 64,
            msg("Invalid ZIP contents.", "ZIP 文件列表无效。"))
    for name, data in files.items():
        require(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,254}", name)
                and not name.endswith(".") and isinstance(data, bytes) and data,
                msg("Invalid ZIP member.", "ZIP 内文件名或内容无效。"))
    total = sum(map(len, files.values()))
    require(total <= 16 * 1024 * 1024, msg("ZIP payload too large.", "ZIP 内容过大。"))
    lib = _zip_library()
    error = msg("AES-256 ZIP creation failed. Check system libarchive support.",
                "创建 AES-256 ZIP 失败，请检查系统 libarchive 支持。")

    def check(status):
        if status != 0:  # Even ARCHIVE_WARN is fatal for encryption options.
            raise RuntimeError(error)

    output = ctypes.create_string_buffer(total + 2048 * len(files) + 4096)
    used = ctypes.c_size_t()
    writer = lib.archive_write_new()
    if not writer:
        raise RuntimeError(error)
    try:
        check(lib.archive_write_set_format_zip(writer))
        check(lib.archive_write_set_options(writer, b"zip:compression=store,zip:encryption=aes256"))
        check(lib.archive_write_set_passphrase(writer, password.encode("utf-8")))
        check(lib.archive_write_set_bytes_per_block(writer, 0))
        check(lib.archive_write_open_memory(writer, output, len(output), ctypes.byref(used)))
        for name, data in files.items():
            entry = lib.archive_entry_new()
            if not entry:
                raise RuntimeError(error)
            try:
                lib.archive_entry_copy_pathname(entry, name.encode("ascii"))
                lib.archive_entry_set_mode(entry, 0o100600)
                lib.archive_entry_set_size(entry, len(data))
                check(lib.archive_write_header(writer, entry))
                if lib.archive_write_data(writer, data, len(data)) != len(data):
                    raise RuntimeError(error)
                check(lib.archive_write_finish_entry(writer))
            finally:
                lib.archive_entry_free(entry)
        check(lib.archive_write_close(writer))
    finally:
        check(lib.archive_write_free(writer))
    result = output[:used.value]
    try:
        with zipfile.ZipFile(io.BytesIO(result)) as archive:
            entries = archive.infolist()
            if (len(entries) != len(files) or set(archive.namelist()) != set(files)
                    or not all(_zip_has_aes256(item) for item in entries)):
                raise RuntimeError(error)
    except (zipfile.BadZipFile, NotImplementedError):
        raise RuntimeError(error) from None
    return result


def wecom_post(path, body, content_type):
    # A fixed HTTPS endpoint avoids forwarding the key via redirects or
    # proxy environment variables. Never log the path, response or exception.
    conn = http.client.HTTPSConnection(WECOM_HOST, timeout=10, context=ssl.create_default_context())
    with contextlib.closing(conn):
        conn.request("POST", path, body=body, headers={"Content-Type": content_type})
        response = conn.getresponse()
        if response.status != 200:
            raise WeComError(msg(f"WeCom HTTP status {response.status}.",
                                 f"企业微信 HTTP 状态码 {response.status}。"))
        raw = response.read(16385)
    if len(raw) > 16384:
        raise WeComError(msg("Oversized WeCom response.", "企业微信响应过长。"))
    data = json.loads(raw.decode("utf-8"))
    code = data.get("errcode") if isinstance(data, dict) else None
    if type(code) is not int or abs(code) > 99999999:
        raise WeComError(msg("Invalid WeCom response.", "企业微信响应格式异常。"))
    if code != 0:
        raise WeComError(msg(f"WeCom error code {code}.", f"企业微信错误码 {code}。"))
    return data


def read_zip_password():
    if not sys.stdin.isatty():
        raise WeComError(msg("A terminal is required for hidden input.", "请在交互终端中输入。"))
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        password = getpass.getpass(msg("ZIP password (hidden) > ", "ZIP 密码（隐藏输入）> "))
        if not password.strip() or not password.isprintable():
            raise WeComError(msg("Enter a non-empty ZIP password.", "请输入非空 ZIP 密码。"))
        if password != getpass.getpass(msg("Confirm ZIP password (hidden) > ", "再次输入 ZIP 密码（隐藏输入）> ")):
            raise WeComError(msg("ZIP passwords do not match.", "两次输入的 ZIP 密码不一致。"))
    return password


def wecom_message(key, message):
    wecom_post(WECOM_PATH + key, json.dumps(message).encode("utf-8"), "application/json; charset=utf-8")


def send_wecom(key, content):
    wecom_message(key, {"msgtype": "text", "text": {"content": content}})


def send_wecom_zip(key, blob):
    if not 5 < len(blob) <= 20 * 1024 * 1024:
        raise WeComError(msg("Invalid WeCom file size.", "文件大小超出企微限制。"))
    boundary = "fscc-" + os.urandom(24).hex()
    header = (f"--{boundary}\r\n"
              f'Content-Disposition: form-data; name="media"; filename="fscc.zip"; filelength={len(blob)}\r\n'
              "Content-Type: application/octet-stream\r\n\r\n")
    body = header.encode("ascii") + blob + f"\r\n--{boundary}--\r\n".encode("ascii")
    uploaded = wecom_post("/cgi-bin/webhook/upload_media?key=" + key + "&type=file",
                          body, "multipart/form-data; boundary=" + boundary)
    media = uploaded.get("media_id")
    if (uploaded.get("type", "file") != "file" or not isinstance(media, str)
            or not re.fullmatch(r"[A-Za-z0-9_./+=-]{1,1024}", media)):
        raise WeComError(msg("Invalid file upload response.", "企微文件上传响应无效。"))
    note(msg("Encrypted ZIP uploaded. Requesting delivery to the group.",
             "加密 ZIP 已上传，正在请求发送到群聊。"))
    wecom_message(key, {"msgtype": "file", "file": {"media_id": media}})


def notify_wecom_zip(files):
    note(msg("fscc.zip contains usable proxy credentials. Use a trusted group. Share the password separately.",
             "fscc.zip 包含可直接使用的代理凭据。请仅发往可信群聊，并单独传递密码。"))
    try:
        password = read_zip_password()
        try:
            blob = encrypted_zip(files, password)
        except (OSError, RuntimeError, ValueError, ctypes.ArgumentError):
            raise WeComError(msg("Cannot create AES-256 ZIP. Check system libarchive support. Nothing sent.",
                                 "无法创建 AES-256 ZIP。请检查系统 libarchive 支持，未发送文件。")) from None
        send_wecom_zip(read_wecom_key(), blob)
    except WeComError as error:
        note(str(error))
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        note(msg("Hidden input unavailable or cancelled.", "无法隐藏输入或已取消。"))
    except (OSError, http.client.HTTPException, ValueError, RuntimeError):
        note(msg("WeCom delivery could not be confirmed.", "无法确认企业微信是否收到文件。"))
    else:
        note(msg("WeCom accepted fscc.zip.", "企业微信已接收 fscc.zip。"))
        return
    note(msg("Check the group before retrying with fscc server show --wecom-zip.",
             "请先检查群消息，需要时运行 fscc server show --wecom-zip 重发。"))
    sys.exit(3)


def notify_wecom(uri, full_uri, surge=False):
    if surge:
        note(msg("The entire WeCom group will receive a usable Shadowsocks PASSWORD. Only use a trusted private group.",
                 "整个群会收到可直接使用的 Shadowsocks 密码。只向可信私密群发送。"))
    elif full_uri:
        note(msg("The WeCom group will see the full URI, including the VPS IP, port and public host key.",
                 "企业微信群将收到完整节点地址，包括 VPS 的 IP、端口和主机公钥。"))
    else:
        note(msg("The WeCom group will receive only the public hostkey value.",
                 "企业微信群将只收到 hostkey 公钥值。"))
    try:
        key = read_wecom_key()
        send_wecom(key, uri if full_uri or surge else uri.split("?hostkey=", 1)[1])
    except WeComError as error:
        note(str(error))
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt):
        note(msg("Hidden input unavailable or cancelled.", "无法隐藏输入或已取消。"))
    except (OSError, http.client.HTTPException, ValueError, RuntimeError):
        note(msg("WeCom delivery could not be confirmed.", "无法确认企业微信是否收到消息。"))
    else:
        note(msg("WeCom accepted the message.", "企业微信已接收消息。"))
        return
    flag = "--wecom-uri" if full_uri else "--wecom"
    retry = "fscc server ss show --wecom-surge" if surge else f"fscc server show {flag}"
    note(msg(f"Node ready. Check the group before retrying with {retry}.",
             f"节点已就绪。请先检查群消息，需要时用 {retry} 重发。"))
    sys.exit(3)


def authorized_key(key):
    limits = ",".join('permitopen="' + h + '"' for h in TARGETS)
    encoded = base64.b64encode(key).decode("ascii")
    return f'restrict,port-forwarding,command="{SHELL}",{limits} ssh-ed25519 {encoded} fscc-vps\n'.encode()


def policy():
    return {
        "AuthorizedKeysFile": str(KEYS),
        "AuthorizedKeysCommand": "none",
        "TrustedUserCAKeys": "none",
        "AuthenticationMethods": "publickey",
        "PubkeyAuthentication": "yes",
        "PasswordAuthentication": "no",
        "KbdInteractiveAuthentication": "no",
        "AllowTcpForwarding": "local",
        "AllowStreamLocalForwarding": "no",
        "PermitOpen": " ".join(TARGETS),
        "PermitListen": "none",
        "MaxSessions": "0",
        "PermitTTY": "no",
        "PermitUserRC": "no",
        "PermitTunnel": "no",
        "AllowAgentForwarding": "no",
        "X11Forwarding": "no",
    }


def candidate(original):
    # Keep the Match block at EOF, never in a globally included snippet at the top.
    lines = original.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.strip() == START.encode()]
    ends = [i for i, line in enumerate(lines) if line.strip() == END.encode()]
    if starts or ends:
        require(len(starts) == len(ends) == 1 and starts[0] < ends[0]
                and not b"".join(lines[ends[0]+1:]).strip(),
                msg("The fscc markers are incomplete or misplaced. Check the end of sshd_config.",
                    "fscc 标记不完整或不在配置末尾，已停止以保护现有规则"))
        original = b"".join(lines[:starts[0]])
    if original and not original.endswith(b"\n"):
        original += b"\n"
    block = [START, f"Match User {USER}"] + [f"    {k} {v}" for k, v in policy().items()] + [END, ""]
    return original + "\n".join(block).encode()


def effective(config, client):
    run(SSHD, "-t", "-f", config)
    result = run(SSHD, "-T", "-f", config, "-C", f"user={USER},host={client},addr={client}")
    values = {}
    for line in result.splitlines():
        key, _, value = line.partition(" ")
        values.setdefault(key, []).append(value.strip())
    return values


def validate(values):
    checks = {**policy(), "DisableForwarding": "no", "UsePAM": "yes", "PermitUserEnvironment": "no"}
    for key, expected in checks.items():
        actual = " ".join(values.get(key.lower(), []))
        if key == "PermitTunnel" and actual == "false":
            actual = "no"
        require(actual == expected,
                msg(f"SSH setting {key} conflicts with the required policy. Deployment stopped.",
                    f"实际 SSH 规则与预期冲突，请检查 {key}，未启用节点"))
    for name in ("allowusers", "allowgroups", "denyusers", "denygroups"):
        if values.get(name):
            note(msg(f"Check that {name} allows {USER} to log in. Global restrictions will stay in place.",
                     f"注意：服务器配置了 {name}，请确认它允许 {USER} 登录。脚本不会放宽全局限制。"))
    require("ssh-ed25519" in values.get("hostkeyalgorithms", [""])[0].split(","),
            msg("SSH does not allow Ed25519 host keys.", "服务器未启用 Ed25519 主机密钥"))
    algs = values.get("pubkeyacceptedalgorithms", values.get("pubkeyacceptedkeytypes", [""]))[0]
    require("ssh-ed25519" in algs.split(","),
            msg("SSH does not accept Ed25519 user keys.",
                "服务器不接受 Ed25519 用户密钥"))


def host_key(values):
    # Derive the public half from the configured key, avoiding stale .pub sidecars.
    for path in values.get("hostkey", []):
        if not Path(path).is_file():
            continue
        public = run("/usr/bin/ssh-keygen", "-y", "-P", "", "-f", path)
        if public.startswith("ssh-ed25519 "):
            return parse_key(public)
    raise ValueError(msg("No active OpenSSH Ed25519 host key found.", "找不到 OpenSSH 实际使用的 Ed25519 主机密钥"))


@contextlib.contextmanager
def staged(target, data, mode):
    fd, name = tempfile.mkstemp(prefix=".fscc-", dir=str(target.parent))
    tmp = Path(name)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(data)
            out.flush()
            os.fchmod(out.fileno(), mode)
            os.fsync(out.fileno())
        yield tmp
    finally:
        with contextlib.suppress(FileNotFoundError):
            tmp.unlink()


def restore(target, contents, mode):
    if contents is None:
        with contextlib.suppress(FileNotFoundError):
            target.unlink()
    else:
        with staged(target, contents, mode) as tmp:
            os.replace(tmp, target)


def existing_account():
    try:
        account = pwd.getpwnam(USER)
    except KeyError:
        return False
    require(account.pw_uid != 0 and account.pw_gecos == OWNER and account.pw_shell == SHELL
            and account.pw_dir == "/nonexistent",
            msg(f"An unmanaged account named {USER} already exists. Refusing to modify it.",
                f"已有其他用途的 {USER} 用户，拒绝接管"))
    return True


def safe_file(path):
    require(not path.is_symlink(), msg(f"Refusing to modify symlink {path}.", f"拒绝修改符号链接 {path}"))
    if path.exists():
        stat = path.stat()
        require(path.is_file() and stat.st_uid == os.geteuid() and not stat.st_mode & 0o022
                and stat.st_nlink == 1,
                msg(f"Check the owner, permissions and file type of {path}.",
                    f"{path} 所有者、权限或文件类型异常"))


def reload_sshd(unit):
    run(SSHD, "-t", "-f", CONFIG)
    run("systemctl", "reload", unit)
    run("systemctl", "is-active", "--quiet", unit)


def prompt(label, default=None):
    hint = "" if default is None else f" [{default}]"
    note(f"{label}{hint} >")
    answer = input().strip()
    return answer or default


def public_address(args, conn, ports):
    # SSH_CONNECTION describes sshd's local endpoint. NAT can change both
    # the IP and the port visible to the Mac.
    terminal = sys.stdin.isatty()
    host, port = args.host, args.port
    if terminal and (host is None or port is None):
        note(msg("Use the external IP and port for SSH. Press Enter to accept the value in brackets.",
                 "请确认 Mac 实际访问的 SSH 地址。回车接受方括号内的值，使用 NAT 时请填写外部映射。"))
    if host is None:
        host = conn[2] if len(conn) == 4 else None
        if terminal or host is None:
            host = prompt(msg("VPS public IP address", "VPS 的 IP 地址"), host)
    if port is None:
        port = conn[3] if len(conn) == 4 else (ports[0] if len(ports) == 1 else None)
        if terminal:
            port = prompt(msg("External SSH port", "SSH 端口"), port)
    require(host, msg("Specify the VPS IP reachable from your Mac with --host.",
                      "请用 --host 指定 Mac 实际访问的 VPS IP"))
    require(port is not None, msg("Specify the SSH port reachable from your Mac with --port.",
                                  "请用 --port 指定 Mac 实际访问的 SSH 端口"))
    return authority(host, int(port))


def ssh_connection():
    conn = os.environ.get("SSH_CONNECTION", "").split()
    client = str(ipaddress.ip_address(conn[0])) if len(conn) == 4 else "127.0.0.1"
    return conn, client


def show(args, unit):
    # Rebuild the URI from the active configuration without provisioning any files.
    safe_file(CONFIG)
    safe_file(KEYS)
    require(existing_account() and KEYS.is_file() and START.encode() in CONFIG.read_bytes(),
            msg("No complete fscc deployment found. Run fscc server deploy first.",
                "未找到完整部署，请先运行 fscc server deploy。"))
    data = KEYS.read_bytes()
    _, marker, key = data.partition(b" ssh-ed25519 ")
    require(marker and authorized_key(parse_key("ssh-ed25519 " + key.decode("ascii"))) == data
            and KEYS.stat().st_mode & 0o777 == 0o644,
            msg("Check the fscc authorization file and its permissions.",
                "请检查 fscc 授权文件及其权限。"))
    run("systemctl", "is-active", "--quiet", unit)
    conn, client = ssh_connection()
    values = effective(CONFIG, client)
    validate(values)
    address = public_address(args, conn, values.get("port", []))
    return import_uri(address, host_key(values))


def deploy(args, unit="ssh.service", selinux=False):
    safe_file(CONFIG)
    safe_file(KEYS)
    original = CONFIG.read_bytes()
    old_keys = KEYS.read_bytes() if KEYS.exists() else None
    key_mode = KEYS.stat().st_mode & 0o777 if old_keys is not None else 0o644
    managed = existing_account()
    require(old_keys is None or (managed and START.encode() in original),
            msg(f"Refusing to overwrite unmanaged file {KEYS}.", f"已有未受本脚本管理的 {KEYS}，拒绝覆盖"))
    try:
        run("systemctl", "is-active", "--quiet", unit)
    except RuntimeError as error:
        raise RuntimeError(msg(f"{unit} is inactive or systemd is unavailable. No changes made. {error}",
                               f"{unit} 未运行或 systemd 不可用，未修改配置。{error}")) from error
    conn, client = ssh_connection()
    if any(line.lower().lstrip().startswith(b"match ") and line.strip() != b"Match User fsccproxy"
           for line in original.splitlines()):
        note(msg("Other Match rules exist. Verify forwarding permissions for your client IP.",
                 "已有其他 Match 规则，请核对不同来源地址的有效转发权限。"))
    new_config = candidate(original)
    mode = CONFIG.stat().st_mode & 0o777
    with staged(CONFIG, new_config, mode) as cfg:
        values = effective(cfg, client)
        validate(values)
        if client != "127.0.0.1":
            validate(effective(cfg, "127.0.0.1"))
        address = public_address(args, conn, values.get("port", []))
        args.ssh_endpoint = address
        pin = host_key(values)
        if args.key_file and args.key_file != "-":
            text = Path(args.key_file).read_text(encoding="utf-8")
        elif args.key_file == "-" and not sys.stdin.isatty():
            text = sys.stdin.read(4097)
        else:
            note(msg("Paste the full ssh-ed25519 public key from fscc keygen on your Mac >",
                     "请粘贴 Mac 上 fscc keygen 输出的整行 ssh-ed25519 公钥："))
            text = input()
        key = parse_key(text)
        require(key != pin, msg("The client key must differ from the VPS host key.", "客户端公钥不能是 VPS 主机密钥"))
        new_keys = authorized_key(key)
        require(old_keys is None or old_keys == new_keys or args.replace_key,
                msg("The Mac public key has changed. Use --replace-key only to revoke and replace it.",
                    "与已部署的 Mac 公钥不同。如确认要撤销旧密钥并替换，请加 --replace-key"))
        with staged(KEYS, new_keys, 0o644) as keys:
            run("/usr/bin/ssh-keygen", "-lf", keys)
            note(msg(f"SSH endpoint {address}. Forwarding is limited to approved Claude hosts on port 443.",
                     f"目标 SSH 地址 {address}，只放行指定 Claude 域名的 443 端口。"))
            if args.check:
                note(msg("Check passed. No changes made. Omit --check to deploy and print the URI.",
                         "检查通过，未修改任何配置。去掉 --check 才会部署并输出节点地址。"))
                return None
            if not managed:
                run("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
                    "--shell", SHELL, "--comment", OWNER, "--user-group", USER)
                require(existing_account(), msg("Could not create the dedicated account.", "专用用户创建失败"))
                note(msg("Created restricted account fsccproxy. It will remain available for retries on failure.",
                         "已创建无登录 Shell 的专用系统用户 fsccproxy。若随后出错将保留该受限用户，可修复后重试。"))
                # Account/group membership can affect Match rules.
                validate(effective(cfg, client))
            require(CONFIG.read_bytes() == original and
                    (KEYS.read_bytes() if KEYS.exists() else None) == old_keys,
                    msg("The SSH configuration changed during deployment. Please retry.",
                        "部署期间检测到配置变动，请重新执行"))
            changed = original != new_config
            if changed:
                fd, backup = tempfile.mkstemp(prefix="sshd_config.fscc-backup-", dir=str(CONFIG.parent))
                os.close(fd)
                shutil.copy2(str(CONFIG), backup)
                note(msg(f"Saved the SSH configuration backup to {backup}.", f"已备份 SSH 配置到 {backup}"))
            keys_changed = False
            try:
                if changed:
                    os.replace(cfg, CONFIG)
                    relabel(CONFIG, selinux)
                    reload_sshd(unit)
                if old_keys != new_keys or key_mode != 0o644:
                    os.replace(keys, KEYS)
                    keys_changed = True
                relabel(KEYS, selinux)
                validate(effective(CONFIG, client))
            except BaseException:
                note(msg("Deployment failed. Restoring the previous SSH settings and authorization.",
                         "部署未完成，正在恢复以前的配置和授权。"))
                try:
                    if keys_changed:
                        restore(KEYS, old_keys, key_mode)
                        if old_keys is not None:
                            relabel(KEYS, selinux)
                finally:
                    if changed:
                        restore(CONFIG, original, mode)
                        relabel(CONFIG, selinux)
                        reload_sshd(unit)
                raise
    return import_uri(address, pin)


# GitHub release asset SHA-256 values, cross-checked with the published .sha256 files.
SS_ARCHIVES = {
    "x86_64": "8439bf43c324b0fc273e663d0b1f8926fd8f666cbd1e0fd59b35096f0e778e92",
    "aarch64": "2c24915b56a05effdab5898848bacfbcb625bc277b18febafc7a3aa45f87f3b0",
}
SS_MAX_BYTES = 16 * 1024 * 1024


def ss_archive_spec():
    arch = platform.machine()
    require(arch in SS_ARCHIVES, msg("Requires x86_64 or aarch64 Linux.", "需要 x86_64 或 aarch64 Linux。"))
    url = ("https://github.com/shadowsocks/shadowsocks-rust/releases/download/v1.25.0/"
           f"shadowsocks-v1.25.0.{arch}-unknown-linux-musl.tar.xz")
    return url, SS_ARCHIVES[arch]


def ss_download(url):
    deadline = time.monotonic() + 120
    context = ssl.create_default_context()
    for _ in range(4):
        parts = urlsplit(url)
        require(parts.scheme == "https" and parts.netloc in (
            "github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"),
            msg("Refusing non-GitHub or insecure download.", "仅允许 GitHub 官方 HTTPS 下载。"))
        conn = http.client.HTTPSConnection(parts.netloc, timeout=30, context=context)
        with contextlib.closing(conn):
            target = parts.path + ("?" + parts.query if parts.query else "")
            conn.request("GET", target, headers={"User-Agent": "fscc"})
            with conn.getresponse() as response:
                if response.status in (301, 302, 303, 307, 308):
                    location = response.getheader("Location")
                    require(location, msg("Missing redirect URL.", "下载重定向地址缺失。"))
                    url = urljoin(url, location)
                    continue
                require(response.status == 200, msg(f"GitHub HTTP {response.status}.",
                                                    f"GitHub 下载失败，HTTP {response.status}。"))
                data = bytearray()
                while len(data) <= SS_MAX_BYTES:
                    require(time.monotonic() < deadline, msg("Download timed out.", "下载超时。"))
                    chunk = response.read1(min(65536, SS_MAX_BYTES + 1 - len(data)))
                    if not chunk:
                        break
                    data.extend(chunk)
                return data
    raise ValueError(msg("Too many GitHub redirects.", "GitHub 下载重定向过多。"))


def ss_binary(archive=None, member="ssserver"):
    require(member in ("ssserver", "sslocal"), msg("Unknown program.", "不支持该程序。"))
    url, digest = ss_archive_spec()
    if archive is None:
        try:
            data = ss_download(url)
        except (OSError, http.client.HTTPException) as error:
            raise RuntimeError(msg("GitHub download failed. Check HTTPS access or use a local archive.",
                                   "GitHub 下载失败，请检查 HTTPS 连接或使用本地归档。")) from error
    else:
        path = Path(archive)
        require(path.is_file(), msg("Expected a local archive file.", "请提供本地归档文件。"))
        with path.open("rb") as source:
            data = source.read(SS_MAX_BYTES + 1)
    require(len(data) <= SS_MAX_BYTES, msg("Archive exceeds 16 MiB.", "归档超过 16 MiB。"))
    require(hashlib.sha256(data).hexdigest() == digest,
            msg("Archive SHA-256 mismatch. Check the release and architecture.",
                "归档 SHA-256 不匹配，请确认版本和架构。"))
    # Verify the exact bytes before any decompression. Never extract paths to disk.
    invalid = msg("Invalid binary in release archive.", "归档中的程序不符合预期。")
    binary = None
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r|xz") as bundle:
            for entry in bundle:
                if entry.name != member:
                    continue
                require(binary is None and entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE)
                        and 0 < entry.size <= SS_MAX_BYTES, invalid)
                with bundle.extractfile(entry) as source:
                    binary = source.read(entry.size)
                require(len(binary) == entry.size and binary.startswith(b"\x7fELF"), invalid)
    except (tarfile.TarError, EOFError) as error:
        raise ValueError(msg("Cannot read the archive. Python xz/lzma support is required.",
                             "无法读取归档，Python 需要支持 xz/lzma。")) from error
    require(binary is not None, invalid)
    return binary


SS_NAME = "fscc-ss.service"
SS_USER = "fsccss"
SS_OWNER = "fscc-managed-ss-v1"
SS_DIR = Path("/etc/fscc-ss")
SS_EXEC = Path("/usr/local/bin/fscc-ssserver")
SS_UNIT = Path("/etc/systemd/system") / SS_NAME
SS_METHOD = "2022-blake3-aes-256-gcm"
SS_DEFAULT_PORT = 8388
SS_MANIFEST = "managed.json"
SS_METHODS = ("deploy", "show", "status", "repair", "rotate", "uninstall")
SS_FAILURES = (OSError, ValueError, RuntimeError, EOFError, subprocess.TimeoutExpired)


def ss_service():
    return f"""# {SS_OWNER}
[Unit]
Description=fscc Shadowsocks for Surge
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User={SS_USER}
Group={SS_USER}
ExecStart={SS_EXEC} -c {SS_DIR}/server.json
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes
LimitCORE=0

[Install]
WantedBy=multi-user.target
""".encode("ascii")


def ss_acl(host):
    # shadowsocks-rust also checks each IPv4 address as IPv4-mapped IPv6.
    # The individual IPv4 rules protect both representations. A blanket
    # mapped-prefix rule would block every IPv4 destination, including DNS results.
    return ("""[outbound_block_list]
0.0.0.0/8
10.0.0.0/8
100.64.0.0/10
127.0.0.0/8
169.254.0.0/16
172.16.0.0/12
192.168.0.0/16
198.18.0.0/15
224.0.0.0/4
240.0.0.0/4
::/128
::1/128
fc00::/7
fe80::/10
ff00::/8
||localhost
||metadata.google.internal
""" + host + "\n").encode("ascii")


def ss_legacy_acl(host):
    # Only the exact fscc 0.4.0 through 0.6.0 policy qualifies for migration.
    return ss_acl(host).replace(b"::1/128\n", b"::1/128\n::ffff:0:0/96\n")


def ss_config(host, port, password):
    return {"server": "::" if ":" in host else "0.0.0.0", "server_port": port,
            "mode": "tcp_and_udp", "method": SS_METHOD, "password": password,
            "acl": str(SS_DIR / "outbound.acl")}


def ss_output(host, config, uri=False):
    port, password = config["server_port"], config["password"]
    endpoint = authority(host, port)
    if uri:
        # SIP002 requires plain, percent-encoded userinfo for AEAD-2022.
        return "ss://{}:{}@{}#FSCC-SS".format(SS_METHOD, quote(password, safe=""), endpoint)
    return (f"FSCC-SS = ss, {host}, {port}, encrypt-method={SS_METHOD}, "
            f"password={password}, udp-relay=true")


def ss_account(create=False):
    try:
        account = pwd.getpwnam(SS_USER)
    except KeyError:
        if not create:
            return None
        run("useradd", "--system", "--no-create-home", "--home-dir", "/nonexistent",
            "--shell", SHELL, "--comment", SS_OWNER, "--user-group", SS_USER)
        return ss_account()
    try:
        group = grp.getgrgid(account.pw_gid)
    except KeyError:
        raise ValueError("Missing fsccss group. Check the service account.") from None
    require(account.pw_uid > 0 and account.pw_gid > 0 and account.pw_gecos == SS_OWNER
            and account.pw_shell == SHELL and account.pw_dir == "/nonexistent"
            and group.gr_name == SS_USER and not set(group.gr_mem).difference([SS_USER])
            and not any(p.pw_gid == account.pw_gid and p.pw_uid != account.pw_uid for p in pwd.getpwall()),
            "Unsafe or unrelated fsccss account or group. Refusing to use it.")
    return account


def ss_files():
    return (SS_EXEC, SS_UNIT, SS_DIR / "outbound.acl", SS_DIR / "server.json", SS_DIR / SS_MANIFEST)


def ss_load():
    for path in (SS_DIR, SS_EXEC.parent, SS_UNIT.parent):
        require(not path.is_symlink(), f"Refusing symlink {path}")
        if path.exists():
            st = path.stat()
            require(path.is_dir() and st.st_uid == os.geteuid() and not st.st_mode & 0o022,
                    f"Unsafe directory {path}")
    for path in ss_files():
        safe_file(path)
    require(not any(os.path.lexists(str(Path(d) / SS_NAME))
                    for d in ("/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")),
            "A conflicting systemd unit exists.")
    if not SS_DIR.exists() and not SS_EXEC.exists() and not SS_UNIT.exists():
        return None
    require(all(p.is_file() for p in ss_files()), "Incomplete or unmanaged fscc-ss installation.")
    account = ss_account()
    config_path = SS_DIR / "server.json"
    require(account is not None and config_path.stat().st_gid == account.pw_gid
            and config_path.stat().st_mode & 0o7777 == 0o640
            and SS_DIR.stat().st_gid == account.pw_gid and SS_DIR.stat().st_mode & 0o7777 == 0o750,
            "Unsafe Shadowsocks permissions. Refusing to read the key.")
    try:
        state = json.loads((SS_DIR / SS_MANIFEST).read_text(encoding="ascii"))
        config = json.loads(config_path.read_text(encoding="ascii"))
        host, port = state["host"], state["port"]
        password = config["password"]
        raw = base64.b64decode(password, validate=True)
        valid = (state["owner"] == SS_OWNER and type(port) is int and 1024 <= port <= 65535
                 and isinstance(host, str) and str(ipaddress.ip_address(host)) == host
                 and authority(host, port) and len(raw) == 32
                 and base64.b64encode(raw).decode("ascii") == password
                 and config == ss_config(host, port, password)
                 and isinstance(state["rules"], list)
                 and all(re.fullmatch(r"[A-Za-z0-9_-]+:(runtime|permanent):(tcp|udp)", r)
                         for r in state["rules"]))
        digest = state["digest"]
    except (KeyError, ValueError, TypeError, AttributeError):
        raise ValueError("Invalid fscc-ss configuration.") from None
    require(valid and SS_UNIT.read_bytes() == ss_service()
            and (SS_DIR / "outbound.acl").read_bytes() in (ss_acl(host), ss_legacy_acl(host))
            and hashlib.sha256(SS_EXEC.read_bytes()).hexdigest() == digest,
            "Unmanaged or modified fscc-ss installation. Check files before continuing.")
    return state, config, account


def ss_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("ascii")


def ss_write(path, data, mode, selinux, gid=None):
    with staged(path, data, mode) as tmp:
        if gid is not None:
            os.chown(str(tmp), -1, gid)
        os.replace(tmp, path)
    relabel(path, selinux)


def ss_systemd(check):
    try:
        run("systemctl", check, "--quiet", SS_NAME)
    except RuntimeError:
        return False
    return True


def ss_free(bind, port):
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(family, kind) as sock:
            sock.bind((bind, port))


def ss_listening(config, uid):
    # Check the identity of the bound sockets, not just an open TCP port.
    suffix = "6" if ":" in config["server"] else ""
    endpoint = ("0" * (32 if suffix else 8)) + ":{:04X}".format(config["server_port"])
    for proto, status in (("tcp", "0A"), ("udp", "07")):
        with open("/proc/net/" + proto + suffix, encoding="ascii") as source:
            if not any(len(row) > 7 and row[1] == endpoint and row[3] == status and row[7] == str(uid)
                       for row in (line.split() for line in source)):
                return False
    return True


def ss_start(config, account):
    run("systemctl", "restart", SS_NAME)
    for _ in range(50):
        if ss_listening(config, account.pw_uid):
            run("systemctl", "is-active", "--quiet", SS_NAME)
            return
        time.sleep(0.1)
    raise RuntimeError("fscc-ss did not bind both TCP and UDP. Check systemctl status fscc-ss.")


def ss_repair(previous, selinux, active, deploying=False):
    # Called with the fscc deployment lock and a verified ss_load() result.
    # No credential, binary, systemd, firewall or SSH settings are rewritten.
    state, config, account = previous
    path = SS_DIR / "outbound.acl"
    before = path.read_bytes()
    after = ss_acl(state["host"])
    if before == after:
        return "unchanged"
    require(before == ss_legacy_acl(state["host"]), "Unexpected Shadowsocks ACL. No changes made.")
    note(msg("Repairing the managed Shadowsocks IPv4 outbound ACL.",
             "正在修复 Shadowsocks 的 IPv4 出站规则。"))
    try:
        ss_write(path, after, 0o640, selinux, account.pw_gid)
        if active or deploying:
            ss_start(config, account)
        else:
            note(msg("The service was inactive and remains stopped.", "原服务未运行，仍保持停止。"))
    except BaseException:
        note(msg("Repair failed. Restoring the previous ACL.", "修复失败，正在恢复原出站规则。"))
        ss_write(path, before, 0o640, selinux, account.pw_gid)
        if active:
            ss_start(config, account)
        raise
    return "repaired"


def ss_warn_legacy(host):
    if (SS_DIR / "outbound.acl").read_bytes() == ss_legacy_acl(host):
        note(msg("Legacy ACL blocks IPv4. Run fscc server ss repair on the VPS.",
                 "旧版规则会阻止 IPv4 连接，请在 VPS 上执行 fscc server ss repair。"))


def ss_firewall(zone, scope, protocol, port, add):
    args = ["firewall-cmd", "--zone=" + zone]
    if scope == "permanent":
        args.append("--permanent")
    spec = f"{port}/{protocol}"
    ports = run(*args, "--list-ports").split()
    # Do not claim an existing port range or split one on uninstall.
    for entry in ports:
        span, _, proto = entry.partition("/")
        if protocol == proto and re.fullmatch(r"[0-9]+-[0-9]+", span):
            low, high = map(int, span.split("-"))
            if low <= port <= high:
                return False
    present = spec in ports
    if present == add:
        return False
    run(*args, ("--add-port=" if add else "--remove-port=") + spec)
    return True


def ss_open_ports(port, changes):
    if not shutil.which("firewall-cmd"):
        return
    try:
        run("firewall-cmd", "--state")
    except RuntimeError:
        note("firewalld is inactive. Check your host firewall separately.")
        return
    zone = run("firewall-cmd", "--get-default-zone").strip()
    require(re.fullmatch(r"[A-Za-z0-9_-]+", zone), "Unexpected firewalld zone.")
    for scope in ("runtime", "permanent"):
        for proto in ("tcp", "udp"):
            if ss_firewall(zone, scope, proto, port, True):
                changes.append(f"{zone}:{scope}:{proto}")
    note(f"firewalld zone {zone} allows TCP and UDP port {port}.")


def ss_close_ports(port, rules):
    for entry in reversed(rules):
        ss_firewall(*entry.split(":"), port, False)


def ss_address(args, previous):
    host = args.host
    if not host and previous:
        host = previous[0]["host"]
    if not host:
        conn = os.environ.get("SSH_CONNECTION", "").split()
        host = conn[2] if len(conn) == 4 else None
        if sys.stdin.isatty():
            host = prompt(msg("VPS public IP address", "VPS 的 IP 地址"), host)
    require(host, "Provide the VPS IP with --host.")
    port = args.ss_port or (previous[0]["port"] if previous else SS_DEFAULT_PORT)
    authority(host, port)
    host = str(ipaddress.ip_address(host))
    require(not previous or (host, port) == (previous[0]["host"], previous[0]["port"]),
            "Another SS endpoint is already configured. Use ss show --host to override the export IP "
            "or uninstall the managed SS service before changing the listener.")
    return host, port


def ss_install(args, selinux, previous):
    host, port = ss_address(args, previous)
    require(Path(SHELL).is_file() and shutil.which("useradd"), "Missing nologin or useradd (shadow-utils).")
    ss_archive_spec()
    if previous:
        state, config, account = previous
    else:
        ss_account()
        state = {"owner": SS_OWNER, "host": host, "port": port, "rules": []}
        config = ss_config(host, port, base64.b64encode(os.urandom(32)).decode("ascii"))
    active = bool(previous and ss_systemd("is-active"))
    enabled = bool(previous and ss_systemd("is-enabled"))
    if not active:
        ss_free(config["server"], port)
    else:
        require(ss_listening(config, account.pw_uid), "Managed service is not listening as expected.")
    binary = ss_binary(args.ss_archive) if args.ss_archive or (not previous and not args.check) else None
    if previous and binary is not None:
        require(hashlib.sha256(binary).hexdigest() == state["digest"], "Unexpected ssserver binary.")
    if args.check:
        if previous:
            ss_warn_legacy(host)
        note(f"Shadowsocks preflight passed for TCP/UDP {port}. Service and firewall unchanged.")
        return None
    changes = []
    created = []
    started = False
    try:
        if not previous:
            account = ss_account(create=True)
            require(account is not None, "Unable to verify the fsccss account.")
            SS_DIR.mkdir(mode=0o750)
            os.chown(str(SS_DIR), -1, account.pw_gid)
            SS_DIR.chmod(0o750)
            relabel(SS_DIR, selinux)
            SS_EXEC.parent.mkdir(parents=True, exist_ok=True)
            state["digest"] = hashlib.sha256(binary).hexdigest()
            for path, data, mode, gid in (
                    (SS_EXEC, binary, 0o755, None),
                    (SS_UNIT, ss_service(), 0o644, None),
                    (SS_DIR / "outbound.acl", ss_acl(host), 0o640, account.pw_gid),
                    (SS_DIR / "server.json", ss_json(config), 0o640, account.pw_gid)):
                created.append(path)
                ss_write(path, data, mode, selinux, gid)
            run("systemctl", "daemon-reload")
        if not enabled:
            run("systemctl", "enable", SS_NAME)
        started = not active
        migrated = previous and ss_repair(previous, selinux, active, deploying=True) == "repaired"
        if not active and not migrated:
            ss_start(config, account)
        if not args.no_firewall:
            ss_open_ports(port, changes)
        if changes or not previous:
            state["rules"] = sorted(set(state["rules"] + changes))
            if not previous:
                created.append(SS_DIR / SS_MANIFEST)
            ss_write(SS_DIR / SS_MANIFEST, ss_json(state), 0o600, selinux)
    except BaseException:
        # Roll back only what this invocation changed. Keep the nologin user.
        with contextlib.suppress(*SS_FAILURES):
            ss_close_ports(port, changes)
        if started:
            with contextlib.suppress(*SS_FAILURES):
                run("systemctl", "stop", SS_NAME)
        if not enabled and (previous or created):
            with contextlib.suppress(*SS_FAILURES):
                run("systemctl", "disable", SS_NAME)
        if not previous:
            for path in reversed(created):
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
            with contextlib.suppress(OSError):
                SS_DIR.rmdir()
            if created:
                run("systemctl", "daemon-reload")
        raise
    note(msg(f"Shadowsocks ready. Allow inbound TCP and UDP {port} in your cloud firewall.",
             f"Shadowsocks 已就绪。请确认云安全组允许 TCP 和 UDP 端口 {port}。"))
    return ss_output(host, config)


def ss_rotate(config, account, selinux):
    path = SS_DIR / "server.json"
    changed = dict(config, password=base64.b64encode(os.urandom(32)).decode("ascii"))
    try:
        ss_write(path, ss_json(changed), 0o640, selinux, account.pw_gid)
        ss_start(changed, account)
    except BaseException:
        ss_write(path, ss_json(config), 0o640, selinux, account.pw_gid)
        ss_start(config, account)
        raise
    note("Old clients must update their password. Run fscc server ss show --surge.")
    return "rotated"


def ss_remove(state):
    # Refuse to discard ownership records if the firewall cannot be cleaned up.
    ss_close_ports(state["port"], state["rules"])
    run("systemctl", "stop", SS_NAME)
    run("systemctl", "disable", SS_NAME)
    for path in ss_files():
        path.unlink()
    with contextlib.suppress(OSError):
        SS_DIR.rmdir()
    run("systemctl", "daemon-reload")
    return "uninstalled"


def ss_manage(args, selinux):
    previous = ss_load()
    action = args.ss_action
    if action == "deploy":
        return ss_install(args, selinux, previous)
    if action == "status":
        if not previous:
            return "not installed"
        state, config, account = previous
        ss_warn_legacy(state["host"])
        note(f"Shadowsocks {SS_METHOD} TCP/UDP {state['port']}")
        return "active" if ss_systemd("is-active") and ss_listening(config, account.pw_uid) else "inactive"
    require(previous, "No managed Shadowsocks service. Run fscc server ss deploy first.")
    state, config, account = previous
    if action == "repair":
        active = ss_systemd("is-active")
        require(active or not ss_listening(config, account.pw_uid),
                "Shadowsocks listeners found without an active systemd unit. Check fscc-ss.service.")
        return ss_repair(previous, selinux, active)
    if action == "show":
        ss_warn_legacy(state["host"])
        return ss_output(args.host or state["host"], config, args.uri)
    require(args.yes, "Confirm with --yes.")
    if action == "rotate":
        return ss_rotate(config, account, selinux)
    if action == "uninstall":
        return ss_remove(state)
    raise ValueError("Unknown Shadowsocks command.")


def shadowrocket_uri(host, config):
    # Shadowrocket may treat %2B, %2F and %3D as literal password characters.
    # Limit this compatibility encoding to its own exports. Keep --uri as SIP002.
    credentials = (SS_METHOD + ":" + config["password"]).encode("ascii")
    userinfo = base64.urlsafe_b64encode(credentials).decode("ascii").rstrip("=")
    return "ss://{}@{}#FSCC-SS".format(userinfo, authority(host, config["server_port"]))


# QR Model 2, version 9, error correction M, byte mode. Its 180-byte capacity
# covers the longest supported single-key link, including bracketed IPv6.
# A fixed symbol size avoids external generators or installing packages as root.
def qr_words(payload):
    require(0 < len(payload) <= 180, "Unsupported Shadowrocket link length.")
    # Four mode bits, eight length bits, byte data and four terminator bits.
    framed = bytes.fromhex("4{:02x}{}0".format(len(payload), payload.hex()))
    data = (framed + b"\xec\x11" * 91)[:182]
    blocks = [data[i:j] for i, j in ((0, 36), (36, 72), (72, 108), (108, 145), (145, 182))]

    # Each block carries 22 Reed-Solomon parity bytes over the QR field.
    def mul(a, b):
        product = 0
        while b:
            if b & 1:
                product ^= a
            a = (a << 1) ^ (0x11d if a & 128 else 0)
            b >>= 1
        return product

    generator = [1]
    root = 1
    for _ in range(22):
        shifted = [0] + [mul(v, root) for v in generator]
        generator = [a ^ b for a, b in zip(generator + [0], shifted)]
        root = mul(root, 2)

    def parity(block):
        remainder = [0] * 22
        for v in block:
            lead = remainder[0] ^ v
            remainder = [x ^ mul(lead, y) for x, y in zip(remainder[1:] + [0], generator[1:])]
        return remainder

    def interleave(parts):
        return bytes(block[i] for i in range(max(map(len, parts))) for block in parts if i < len(block))

    return interleave(blocks) + interleave([parity(block) for block in blocks])


def qr_penalty(matrix):
    # Prefer short runs and balanced symbols. Penalize solid squares and
    # patterns that can be mistaken for a fourth finder by a phone camera.
    size = len(matrix)
    score = 10 * (abs(20 * sum(map(sum, matrix)) - 10 * size * size) // (size * size))
    for row in list(matrix) + list(zip(*matrix)):
        bits = "".join("1" if bit else "0" for bit in row)
        score += sum(len(run) - 2 for run in re.findall("0{5,}|1{5,}", bits))
        score += 40 * (bits.count("00001011101") + bits.count("10111010000"))
    for top, bottom in zip(matrix, matrix[1:]):
        score += 3 * sum(top[i] == top[i+1] == bottom[i] == bottom[i+1] for i in range(size-1))
    return score


def qr_matrix(payload):
    size = 53
    grid = [[None] * size for _ in range(size)]
    for i in range(size):
        grid[6][i] = grid[i][6] = i % 2 == 0

    def target(x, y, radius, white_rings):
        for row in range(max(0, y-radius), min(size, y+radius+1)):
            for col in range(max(0, x-radius), min(size, x+radius+1)):
                grid[row][col] = max(abs(col-x), abs(row-y)) not in white_rings

    for x, y in ((3, 3), (49, 3), (3, 49)):
        target(x, y, 4, (2, 4))
    for x, y in ((6, 26), (26, 6), (26, 26), (26, 46), (46, 26), (46, 46)):
        target(x, y, 2, (1,))
    for i in range(18):
        x, y = size - 11 + i % 3, i // 3
        grid[y][x] = grid[x][y] = (0x09a99 >> i) & 1  # Version 9 information
    grid[size-8][8] = True

    # Each of the 15 format bits appears twice. Reserve both copies before
    # traversing data columns from the lower right, skipping the timing column.
    fmt_a = [(8, i) for i in (0, 1, 2, 3, 4, 5, 7, 8)] + [(i, 8) for i in (7, 5, 4, 3, 2, 1, 0)]
    fmt_b = [(size-1-i, 8) for i in range(8)] + [(8, size-7+i) for i in range(7)]
    for x, y in fmt_a + fmt_b:
        grid[y][x] = False
    coords = []
    for pair, right in enumerate(range(size-1, 0, -2)):
        if right <= 6:
            right -= 1
        for y in (range(size) if pair % 2 else reversed(range(size))):
            coords.extend((x, y) for x in (right, right-1) if grid[y][x] is None)
    bits = "".join("{:08b}".format(word) for word in qr_words(payload))
    require(len(bits) == len(coords), "Invalid QR symbol size.")

    masks = (lambda x, y: (x+y) % 2, lambda x, y: y % 2, lambda x, y: x % 3,
             lambda x, y: (x+y) % 3, lambda x, y: (y//2+x//3) % 2,
             lambda x, y: (x*y) % 2 + (x*y) % 3, lambda x, y: ((x*y) % 2 + (x*y) % 3) % 2,
             lambda x, y: ((x+y) % 2 + (x*y) % 3) % 2)
    # Format codewords for level M and mask indices 0..7.
    formats = (0x5412, 0x5125, 0x5e7c, 0x5b4b, 0x45f9, 0x40ce, 0x4f97, 0x4aa0)

    def masked(mask, fmt):
        matrix = [row[:] for row in grid]
        for i, ((x, y), (u, v)) in enumerate(zip(fmt_a, fmt_b)):
            matrix[y][x] = matrix[v][u] = (fmt >> i) & 1
        for (x, y), bit in zip(coords, bits):
            matrix[y][x] = (bit == "1") ^ (mask(x, y) == 0)
        return matrix

    return min((masked(mask, fmt) for mask, fmt in zip(masks, formats)), key=qr_penalty)


def qr_png(payload):
    # Grayscale, nearest-neighbor scaling and four clear modules on every side.
    matrix = qr_matrix(payload)
    scale, border = 10, 4
    width = (len(matrix) + 2 * border) * scale
    margin = b"\xff" * (scale * border)
    blank = (b"\0" + b"\xff" * width) * (border * scale)
    rows = bytearray(blank)
    for row in matrix:
        pixels = b"".join((b"\0" if bit else b"\xff") * scale for bit in row)
        rows.extend((b"\0" + margin + pixels + margin) * scale)
    rows.extend(blank)

    def chunk(name, data):
        return struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))

    header = struct.pack(">IIBBBBB", width, width, 8, 0, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header)
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


def client_files(uri, host, config):
    link = shadowrocket_uri(host, config).encode("ascii")
    # Export only the client settings. server.json also contains the bind address and ACL.
    client = {"server": host, "server_port": config["server_port"],
              "method": SS_METHOD, "password": config["password"],
              "mode": "tcp_and_udp", "local_address": "127.0.0.1", "local_port": 1080}
    return {
        "fscc.txt": (uri + "\n").encode("ascii"),
        "shadowsocks.json": ss_json(client),
        "shadowrocket.txt": link + b"\n",
        "shadowrocket.png": qr_png(link),
        "surge.conf": ("[Proxy]\n" + ss_output(host, config) + "\n\n[Rule]\nFINAL,FSCC-SS\n").encode("ascii"),
    }


def existing_bundle(args, unit, selinux):
    # Hold the deployment lock only while taking the snapshot, never during delivery.
    installing = args.action == "ss" and args.ss_action == "deploy"
    previous = ss_load()
    require(previous or installing, msg("Missing Shadowsocks. Run fscc server ss deploy --wecom-zip.",
                                       "缺少 Shadowsocks。请运行 fscc server ss deploy --wecom-zip。"))
    if previous and args.host is None:
        args.host = previous[0]["host"]
    # Verify SSH first so a failed prerequisite cannot trigger a new SS installation.
    uri = show(args, unit)
    host = urlsplit(uri).hostname
    if installing:
        args.host = host
        require(urlsplit(uri).port != (args.ss_port or (previous[0]["port"] if previous else SS_DEFAULT_PORT)),
                "SSH and Shadowsocks require different ports.")
        ss_install(args, selinux, previous)
        previous = ss_load()
        require(previous, "Missing Shadowsocks configuration after deployment.")
    return client_files(uri, host, previous[1])


def zip_option(group):
    group.add_argument("--wecom-zip", action="store_true",
                       help=msg("Send fscc, Shadowsocks, Surge and Shadowrocket in an encrypted ZIP",
                                "将 fscc、Shadowsocks、Surge 和小火箭配置打包成加密 ZIP 发送到企业微信"))


def address_options(parser, legacy=False):
    notify = parser.add_mutually_exclusive_group()
    if not legacy:
        zip_option(notify)
    notify.add_argument("--wecom", action="store_true",
                        help=msg("Send only the public hostkey to WeCom (hidden webhook prompt)",
                                 "只发送 hostkey 到企业微信，机器人地址在提示时输入"))
    notify.add_argument("--wecom-uri", action="store_true",
                        help=msg("Send the full import URI including IP and port to WeCom",
                                 "将包含 IP 和端口的完整导入地址发送到企业微信"))
    parser.add_argument("--lang", choices=("en", "zh"), default="en",
                        help=msg("Prompt language (default en for ASCII consoles)", "提示语言，默认英文"))
    parser.add_argument("--host",
                        help=msg("VPS IP address as seen by the Mac",
                                 "Mac 访问 VPS 的数字 IP，省略时从 SSH 会话获取或交互输入"))
    parser.add_argument("--port", type=int,
                        help=msg("External SSH port (defaults to the active connection or sshd settings)",
                                 "对外 SSH 端口，省略时读取当前 SSH 会话或 sshd 配置"))


def ss_deploy_options(parser):
    parser.add_argument("--ss-port", type=int,
                        help=msg("Shadowsocks TCP and UDP port (default 8388 or current port)",
                                 "Shadowsocks 的 TCP 和 UDP 端口，默认沿用已部署端口或使用 8388"))
    parser.add_argument("--ss-archive", metavar="FILE",
                        help=msg("Use a local pinned shadowsocks-rust .tar.xz archive",
                                 "使用本机已下载的指定版本 shadowsocks-rust .tar.xz 包"))
    parser.add_argument("--no-firewall", action="store_true",
                        help=msg("Do not add any firewalld rules", "不修改 firewalld"))


def ss_options(actions):
    desc = msg("Manage Shadowsocks for Surge independently of SSH", "独立管理供 Surge 使用的 Shadowsocks 服务")
    ss = actions.add_parser("ss", description=desc, help=desc, allow_abbrev=False)
    sub = ss.add_subparsers(dest="ss_action")
    labels = {"deploy": "Install or verify Shadowsocks", "show": "Print Surge configuration or an ss:// URI",
              "status": "Check both TCP and UDP listeners",
              "repair": "Fix the legacy outbound IPv4 ACL and restart active SS only if needed",
              "rotate": "Revoke the old password",
              "uninstall": "Stop and remove the managed Shadowsocks service"}
    for action in SS_METHODS:
        parser = sub.add_parser(action, help=labels[action], description=labels[action], allow_abbrev=False)
        parser.add_argument("--lang", choices=("en", "zh"), default="en")
        if action in ("deploy", "show"):
            parser.add_argument("--host", help="Public VPS IP for Surge")
            parser.add_argument("--port", type=int, help="External SSH port for --wecom-zip only")
            choice = parser.add_mutually_exclusive_group()
            zip_option(choice)
            choice.add_argument("--surge", action="store_true", help="Print a Surge [Proxy] line (default)")
            if action == "show":
                choice.add_argument("--uri", action="store_true", help="Print a SIP002 ss:// URI instead")
            choice.add_argument("--wecom-surge", "--wecom", dest="wecom_surge", action="store_true",
                                help="Send the Surge line WITH PASSWORD to a trusted WeCom group only")
        if action == "deploy":
            ss_deploy_options(parser)
            parser.add_argument("--check", action="store_true", help="Preflight only")
        if action in ("rotate", "uninstall"):
            parser.add_argument("--yes", action="store_true", required=True,
                                help="Confirm this operation will invalidate existing clients")


def deploy_options(parser, legacy=False):
    address_options(parser, legacy)
    parser.add_argument("--key-file",
                        help=msg("Path to the Mac public key (.pub). Use - for standard input.",
                                 "Mac 的 .pub 文件路径，传 - 读取标准输入"))
    parser.add_argument("--replace-key", action="store_true",
                        help=msg("Revoke and replace the previously authorized Mac public key",
                                 "明确替换之前由本脚本授权的 Mac 公钥"))
    parser.add_argument("--check", action="store_true",
                        help=msg("Validate settings without deploying or printing a node URI",
                                 "仅检查配置，不部署或输出地址"))
    if legacy:
        parser.set_defaults(ssh_only=True)
    else:
        ss_deploy_options(parser)
        parser.add_argument("--ssh-only", action="store_true",
                            help=msg("Deploy only the restricted SSH node", "只部署 SSH 节点"))
        parser.add_argument("--wecom-surge", action="store_true",
                            help=msg("Send Surge configuration WITH PASSWORD to a trusted WeCom group",
                                     "向可信企业微信群发送包含密码的 Surge 配置"))


def parse_args():
    global LANGUAGE
    language = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    flags = ("--wecom", "--wecom-uri", "--wecom-surge", "--wecom-zip")
    for i, arg in enumerate(sys.argv[1:], 1):
        if arg.startswith(("--zip-password", "--password", "--webhook", "--wecom-key")):
            language.error("Enter credentials only at the hidden prompts.")
        if (arg.startswith(tuple(flag + "=" for flag in flags)) or WECOM_PATH in arg or
                (arg in flags and i + 1 < len(sys.argv)
                 and not sys.argv[i + 1].startswith("-"))):
            language.error("Enter credentials only at the hidden prompts.")
    language.add_argument("--lang", choices=("en", "zh"), default="en")
    LANGUAGE = language.parse_known_args()[0].lang
    prog = Path(sys.argv[0]).name
    legacy = prog == "deploy-server.py" and sys.argv[1:2] != ["server"]
    description = (msg("Set up a restricted SSH forwarding account.", "部署受限 SSH 转发账号。") if legacy else
                   msg("Deploy restricted SSH and Shadowsocks for Surge. Opens TCP/UDP 8388 by default.",
                       "同时部署受限 SSH 和 Shadowsocks，默认放行 TCP/UDP 8388 端口。"))
    parser = argparse.ArgumentParser(prog=prog, description=description, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"fscc {VERSION}")
    parser.set_defaults(host=None, port=None, wecom=False, wecom_uri=False, wecom_surge=False, wecom_zip=False,
                        ssh_only=False, ss_port=None, ss_archive=None, no_firewall=False, check=False)
    if legacy:
        deploy_options(parser, legacy=True)
    else:
        server = parser.add_subparsers(dest="group").add_parser(
            "server", help=msg("Manage the Linux server", "管理 Linux 服务端"), allow_abbrev=False)
        actions = server.add_subparsers(dest="action")
        deploy_options(actions.add_parser("deploy", help=description, description=description,
                                          allow_abbrev=False))
        show_help = msg("Print the current SSH node URI without changing the server.",
                        "重新显示当前 SSH 节点地址，不修改服务器配置。")
        address_options(actions.add_parser("show", help=show_help, description=show_help,
                                           allow_abbrev=False))
        ss_options(actions)
    args = parser.parse_args()
    if not legacy and getattr(args, "action", None) not in ("deploy", "show", "ss"):
        parser.error(f"Run {prog} server -h for help.")
    if getattr(args, "action", None) == "ss" and not getattr(args, "ss_action", None):
        parser.error(f"Run {prog} server ss -h for help.")
    if getattr(args, "action", None) == "ss" and args.port is not None and not args.wecom_zip:
        parser.error("Use --ss-port for Shadowsocks. --port is the SSH port for --wecom-zip.")
    if args.wecom_surge and (args.wecom or args.wecom_uri or args.wecom_zip):
        parser.error("Choose a single WeCom message format.")
    if args.check and (args.wecom or args.wecom_uri or args.wecom_surge or args.wecom_zip):
        parser.error(msg("--check cannot send notifications.", "--check 预检不能发送消息。"))
    if args.ssh_only and (args.ss_port is not None or args.ss_archive or args.no_firewall
                          or args.wecom_surge or args.wecom_zip):
        parser.error("--ssh-only cannot be used with Shadowsocks options.")
    if args.ss_port is not None and not 1024 <= args.ss_port <= 65535:
        parser.error("--ss-port must be between 1024 and 65535.")
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error(msg("--port must be between 1 and 65535.", "--port 应为 1 至 65535"))
    if getattr(args, "key_file", None) == "" or args.ss_archive == "":
        parser.error("Provide a valid file path.")
    if args.host is not None:
        try:
            authority(args.host, 22)
            args.host = str(ipaddress.ip_address(args.host))
        except ValueError:
            parser.error(msg("--host requires a unicast VPS IP address reachable from your Mac.",
                             "--host 需要 Mac 可以访问的 VPS 单播 IP"))
    return args


def deploy_as_root(args):
    require(sys.platform.startswith("linux") and os.geteuid() == 0,
            msg("Run as root on AlmaLinux, Ubuntu or Debian with systemd.",
                "请在使用 systemd 的 AlmaLinux、Ubuntu 或 Debian VPS 上以 root 身份执行"))
    os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    os.environ["LC_ALL"] = "C"
    unit, selinux = platform_settings()
    action = getattr(args, "action", "deploy")
    if action != "ss" or args.wecom_zip:
        require(Path(SHELL).is_file() and Path(SSHD).is_file() and Path("/usr/bin/ssh-keygen").is_file(),
                msg("Missing nologin, OpenSSH server or ssh-keygen.", "缺少 nologin、OpenSSH Server 或 ssh-keygen"))
    if not args.wecom_zip and action == "show":
        return show(args, unit)
    if not args.wecom_zip and action == "ss" and args.ss_action in ("show", "status"):
        return ss_manage(args, selinux)
    with open("/run/fscc-deploy.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.wecom_zip and action in ("ss", "show"):
            return existing_bundle(args, unit, selinux)
        if action == "ss":
            return ss_manage(args, selinux)
        if not args.ssh_only:
            note(msg("Deploying SSH and Shadowsocks (TCP + UDP). Use --ssh-only for SSH alone.",
                     "本次将部署 SSH 与 Shadowsocks（TCP 和 UDP）。只需要 SSH 时请使用 --ssh-only。"))
        uri = deploy(args, unit, selinux)
        if not args.ssh_only:
            # The public SSH address has already been confirmed, including any NAT mapping.
            host, _, port = args.ssh_endpoint.rpartition(":")
            args.host = host.strip("[]")
            try:
                previous = ss_load()
                ss_port = args.ss_port or (previous[0]["port"] if previous else SS_DEFAULT_PORT)
                require(int(port) != ss_port, "SSH and Shadowsocks require different ports.")
                args.surge_line = ss_install(args, selinux, previous)
                if args.wecom_zip:
                    current = ss_load()
                    require(current, "Missing Shadowsocks configuration after deployment.")
                    return client_files(uri, args.host, current[1])
            except SS_FAILURES as error:
                if args.check:
                    raise
                note(msg(f"SSH is ready. Shadowsocks failed. {error}",
                         f"SSH 已部署，Shadowsocks 部署失败。{error}"))
                note("Retry just Shadowsocks with fscc server ss deploy.")
                args.ss_failed = True
        return uri


def main():
    args = parse_args()
    result = deploy_as_root(args)
    if not result:
        return
    if args.wecom_zip:
        if getattr(args, "ss_failed", False):
            sys.exit(4)
        notify_wecom_zip(result)
        return
    if getattr(args, "action", None) == "ss":
        if args.wecom_surge:
            notify_wecom(result, False, surge=True)
        else:
            print(result, flush=True)
        return
    if sys.argv[0] != "-c":  # Mac imports the SSH URI from stdout.
        note(msg("Keep SSH open. On your Mac run fscc add vps, then fscc doctor vps.",
                 "请保留管理连接，在 Mac 运行 fscc add vps 导入后，用 fscc doctor vps 验证。"))
        note(msg("=== COPY THE ENTIRE NODE URI BELOW ===", "=== 请复制下方完整节点地址 ==="))
    print(result, flush=True)
    if getattr(args, "ss_failed", False):
        sys.exit(4)
    if getattr(args, "surge_line", None):
        note("Surge (includes password): fscc server ss show --surge")
        note("Send encrypted settings to WeCom: fscc server show --wecom-zip")
    if args.wecom_surge:
        notify_wecom(args.surge_line, False, surge=True)
    elif args.wecom or args.wecom_uri:
        notify_wecom(result, args.wecom_uri)


if __name__ == "__main__":
    try:
        main()
    except SS_FAILURES as error:
        sys.exit(msg(f"Command failed. {error}", f"操作失败。{error}"))
