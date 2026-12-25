#!/usr/bin/python3 -I
"""Only executed as <temporary home>/claude by e2e.rs. All sockets use loopback."""
import base64
import errno
import json
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
from urllib.parse import urlsplit


def require_denied(port):
    try:
        with socket.socket() as stream:
            stream.settimeout(2)
            stream.connect(("127.0.0.1", port))
    except PermissionError as exc:
        assert exc.errno in (errno.EPERM, errno.EACCES)
        return
    raise AssertionError("unrelated loopback port was reachable")


def main():
    home = Path(__file__).parent
    (home / "started").touch()
    assert sys.argv[-1] == "--version"
    settings = Path(sys.argv[sys.argv.index("--settings") + 1])
    (home / "settings-path").write_text(str(settings))
    assert stat.S_IMODE(settings.stat().st_mode) == 0o600
    data = settings.read_text()
    env = json.loads(data)["env"]
    for secret in ("socks-test-user", "socks-test-pass", "old-hicc-pass"):
        assert secret not in data and secret not in str(os.environ)
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        assert env[name] == os.environ[name] == os.environ["HTTPS_PROXY"]
    for name in ("no_proxy", "NO_PROXY"):
        assert env[name] == os.environ[name] == ""
    assert "CLAUDE_CC_CONFIG" not in os.environ
    assert "all_proxy" not in os.environ
    for name in ("CLAUDE_CODE_DISABLE_AGENT_VIEW", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"):
        assert env[name] == os.environ[name] == "1"
    proxy = urlsplit(env["HTTPS_PROXY"])
    assert proxy.scheme == "http" and proxy.hostname == "127.0.0.1"
    assert proxy.username == "fscc" and proxy.password and proxy.port
    auth = base64.b64encode(("fscc:" + proxy.password).encode())

    try:
        (home / "proxies.json").read_bytes()
    except PermissionError:
        pass
    else:
        raise AssertionError("saved SOCKS credentials were accessible")

    # A missing route table is preferable to exposing the Mac's interfaces.
    try:
        interfaces = socket.if_nameindex()
    except PermissionError:
        pass
    else:
        assert not interfaces
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        try:
            udp.connect(("127.0.0.1", proxy.port))
        except PermissionError:
            pass
        else:
            raise AssertionError("UDP bypass allowed")

    port = int((home / "target-port").read_text())
    require_denied(port)
    subprocess.run([sys.executable, "-I", __file__, "nested", str(port)],
                   check=True, timeout=4)

    def tunnel(target, status, echo=False):
        with socket.socket() as stream:
            stream.settimeout(3)
            stream.connect(("127.0.0.1", proxy.port))
            stream.sendall(b"CONNECT " + target + b" HTTP/1.1\r\n"
                           b"Proxy-Authorization: Basic " + auth + b"\r\n\r\n")
            with stream.makefile("rb") as response:
                assert response.readline(512).split()[1] == status
                for _ in range(20):
                    if response.readline(512) == b"\r\n":
                        break
                else:
                    raise AssertionError("incomplete HTTP headers")
                if echo:
                    stream.sendall(b"ping")
                    assert response.read(4) == b"pong"

    tunnel(b"test.invalid:443", b"200", echo=True)
    # The mock SOCKS5 server closed its listener before returning pong.
    tunnel(("127.0.0.1:%d" % port).encode(), b"502")
    require_denied(port)
    print("fake-claude-ok")


if __name__ == "__main__":
    if sys.argv[1:2] == ["nested"]:
        require_denied(int(sys.argv[2]))
    else:
        main()
