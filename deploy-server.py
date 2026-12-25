#!/usr/bin/python3 -I
"""AlmaLinux, Debian and Ubuntu with systemd and OpenSSH. Stdout is the fscc URI."""
import argparse
import base64
import contextlib
import fcntl
import getpass
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import warnings

VERSION = "0.3.2"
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


def send_wecom(key, content):
    # A fixed HTTPS endpoint avoids forwarding the key via redirects or
    # proxy environment variables. Never log the path, response or exception.
    body = json.dumps({"msgtype": "text", "text": {"content": content}}).encode("utf-8")
    conn = http.client.HTTPSConnection(WECOM_HOST, timeout=10, context=ssl.create_default_context())
    with contextlib.closing(conn):
        conn.request("POST", WECOM_PATH + key, body=body,
                     headers={"Content-Type": "application/json; charset=utf-8"})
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


def notify_wecom(uri, full_uri):
    if full_uri:
        note(msg("The WeCom group will see the full URI, including the VPS IP, port and public host key.",
                 "企业微信群将收到完整节点地址，包括 VPS 的 IP、端口和主机公钥。"))
    else:
        note(msg("The WeCom group will receive only the public hostkey value.",
                 "企业微信群将只收到 hostkey 公钥值。"))
    try:
        key = read_wecom_key()
        send_wecom(key, uri if full_uri else uri.split("?hostkey=", 1)[1])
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
    note(msg(f"Node ready. Check the group before retrying with fscc server show {flag}.",
             f"节点已就绪。请先检查群消息，需要时用 fscc server show {flag} 重发。"))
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


def address_options(parser):
    notify = parser.add_mutually_exclusive_group()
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


def deploy_options(parser):
    address_options(parser)
    parser.add_argument("--key-file",
                        help=msg("Path to the Mac public key (.pub). Use - for standard input.",
                                 "Mac 的 .pub 文件路径，传 - 读取标准输入"))
    parser.add_argument("--replace-key", action="store_true",
                        help=msg("Revoke and replace the previously authorized Mac public key",
                                 "明确替换之前由本脚本授权的 Mac 公钥"))
    parser.add_argument("--check", action="store_true",
                        help=msg("Validate settings without deploying or printing a node URI",
                                 "仅检查候选配置，不部署或输出地址"))


def parse_args():
    # Select the language before argparse builds help text, including --help.
    global LANGUAGE
    language = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    # Reject common mistakes before argparse can repeat credentials in stderr.
    for i, arg in enumerate(sys.argv[1:], 1):
        if (arg.startswith(("--wecom=", "--wecom-uri=")) or WECOM_PATH in arg or
                (arg in ("--wecom", "--wecom-uri") and i + 1 < len(sys.argv)
                 and not sys.argv[i + 1].startswith("-"))):
            language.error("Enter the robot URL or key only at the hidden prompt.")
    language.add_argument("--lang", choices=("en", "zh"), default="en")
    LANGUAGE = language.parse_known_args()[0].lang
    prog = Path(sys.argv[0]).name
    description = msg("Set up a restricted SSH forwarding account without opening a public SOCKS port.",
                      "为 fscc 配置独立 SSH 转发账号，不开放 SOCKS 公网端口")
    parser = argparse.ArgumentParser(prog=prog, description=description, allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"fscc {VERSION}")
    # The historical script name is the only entry point supporting bare flags.
    legacy = prog == "deploy-server.py" and sys.argv[1:2] != ["server"]
    if legacy:
        deploy_options(parser)
    else:
        server = parser.add_subparsers(dest="group").add_parser(
            "server", help=msg("Manage the Linux server", "管理 Linux 服务端"), allow_abbrev=False)
        actions = server.add_subparsers(dest="action")
        deploy_parser = actions.add_parser(
            "deploy", help=description, description=description, allow_abbrev=False)
        deploy_options(deploy_parser)
        show_help = msg("Print the current node URI without changing the server.",
                        "重新显示当前节点地址，不修改服务器配置。")
        address_options(actions.add_parser("show", help=show_help, description=show_help,
                                           allow_abbrev=False))
    args = parser.parse_args()
    # Python 3.6 does not support required=True on add_subparsers.
    if not legacy and getattr(args, "action", None) not in ("deploy", "show"):
        parser.error(msg(f"Run {prog} server deploy or use -h for help.",
                         f"请使用 {prog} server deploy，或添加 -h 查看帮助"))
    if getattr(args, "check", False) and (args.wecom or args.wecom_uri):
        parser.error(msg("--check cannot send notifications.", "--check 预检不能发送消息。"))
    if args.port is not None and not 1 <= args.port <= 65535:
        parser.error(msg("--port must be between 1 and 65535.", "--port 应为 1 至 65535"))
    if getattr(args, "key_file", None) == "":
        parser.error(msg("--key-file requires a public key path or -.", "--key-file 需要公钥文件路径或 -"))
    if args.host is not None:
        try:
            authority(args.host, 22)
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
    require(Path(SHELL).is_file() and Path(SSHD).is_file() and Path("/usr/bin/ssh-keygen").is_file(),
            msg("Missing nologin, OpenSSH server or ssh-keygen.", "缺少 nologin、OpenSSH Server 或 ssh-keygen"))
    if getattr(args, "action", None) == "show":
        return show(args, unit)
    with open("/run/fscc-deploy.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return deploy(args, unit, selinux)


def main():
    args = parse_args()
    result = deploy_as_root(args)
    if result:
        if sys.argv[0] != "-c":  # A remote Mac deployment imports the URI itself.
            note(msg("Keep SSH open. On your Mac run fscc add vps, then fscc doctor vps.",
                     "请保留管理连接，在 Mac 运行 fscc add vps 导入后，用 fscc doctor vps 验证。"))
            note(msg("=== COPY THE ENTIRE NODE URI BELOW ===", "=== 请复制下方完整节点地址 ==="))
        print(result, flush=True)
        if args.wecom or args.wecom_uri:
            notify_wecom(result, args.wecom_uri)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, EOFError, RuntimeError, subprocess.TimeoutExpired) as error:
        sys.exit(msg(f"Deployment failed. {error}", f"部署失败：{error}"))
