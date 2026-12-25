#!/usr/bin/python3 -I
"""Disposable AlmaLinux --network none test with real ssserver and sslocal.

Run before alma_container.py. Never use on a host. No external destinations,
credentials or systemd are needed. The release archive must already be present.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pwd
import socket
import subprocess
import sys
import tempfile
import time
import traceback
from urllib.parse import urlsplit, unquote

ARCHIVE = "/tmp/ss.tar.xz"
BINARY = Path("/usr/local/bin/fscc-ssserver")
CONFIG = Path("/etc/fscc-ss/server.json")
UNIT = Path("/etc/systemd/system/fscc-ss.service")
HOST, PORT = "203.0.113.9", 18388
LO = "127.0.0.1"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def guard():
    check(Path(__file__).resolve() == Path("/src/tests/ss_container.py"), "Docker test tree only")
    version = load("alma", "/src/tests/alma_container.py").guard()
    check_clean_paths()
    check(all(p.pw_name != "fsccss" for p in pwd.getpwall()), "unexpected existing SS account")
    return version


def check_clean_paths():
    # Also called by the subsequent SSH + SS test. The disabled system user is
    # deliberately retained on uninstall, but no installation may remain.
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        mount = line.split()[4]
        check(mount.split("/")[1] != "usr", "unexpected host mount under /usr")
    for path in (BINARY, CONFIG.parent, UNIT):
        check(not os.path.lexists(str(path)), "unexpected existing SS deployment")
    check(Path(ARCHIVE).is_file(), "missing offline archive")


def stop(proc):
    if proc and proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def as_service_user():
    account = pwd.getpwnam("fsccss")
    os.chdir("/")
    os.setgroups([])
    os.setgid(account.pw_gid)
    os.setuid(account.pw_uid)


def start(binary, config, port, service=False):
    proc = subprocess.Popen([str(binary), "-c", str(config)], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            preexec_fn=as_service_user if service else None)
    try:
        for _ in range(100):
            check(proc.poll() is None, "test process exited")
            try:
                with socket.create_connection((LO, port), timeout=1):
                    return proc
            except ConnectionRefusedError:
                time.sleep(0.05)
        raise RuntimeError("test process startup timeout")
    except BaseException:
        stop(proc)
        raise


def datagram_test(socks, blocked):
    with contextlib.ExitStack() as stack:
        control = stack.enter_context(socket.create_connection((LO, socks), timeout=5))
        reader = stack.enter_context(control.makefile("rb"))
        target, client = (stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                          for _ in range(2))
        for sock in (target, client):
            sock.bind((LO, 0))
            sock.settimeout(2 if blocked else 5)

        def addr(sock):
            return b"\x01" + socket.inet_aton(LO) + sock.getsockname()[1].to_bytes(2, "big")

        control.sendall(b"\x05\x01\x00")
        check(reader.read(2) == b"\x05\x00", "UDP control negotiation failed")
        control.sendall(b"\x05\x03\x00" + addr(client))
        reply = reader.read(10)
        check(len(reply) == 10 and reply[:4] == b"\x05\x00\x00\x01", "UDP associate failed")
        port = int.from_bytes(reply[-2:], "big")
        header = b"\x00\x00\x00" + addr(target)
        client.sendto(header + b"udp-ping", (LO, port))
        try:
            request, peer = target.recvfrom(256)
        except socket.timeout:
            if blocked:
                return
            raise
        check(not blocked, "deployed ACL allowed a UDP loopback target")
        check(request == b"udp-ping", "unexpected UDP payload")
        target.sendto(b"udp-pong", peer)
        check(client.recv(256) == header + b"udp-pong", "missing UDP reply")


def roundtrip(tmp, config, local, blocked, replica=False):
    port = (18390 if blocked else 18392) if replica else PORT
    socks = port + 1
    with contextlib.ExitStack() as stack:
        upstream = None
        if replica:
            # The isolated network has no public IP. Simulate one by removing
            # only the explicit IPv4 loopback rule from a copy of the real ACL.
            lines = Path(config["acl"]).read_bytes().splitlines(keepends=True)
            lines.remove(b"127.0.0.0/8\n")
            acl = tmp / "replica.acl"
            acl.write_bytes(b"".join(lines))
            path = tmp / "replica.json"
            path.write_text(json.dumps(dict(config, server=LO, server_port=port, acl=str(acl))))
            upstream = start(BINARY, path, port)
            stack.callback(stop, upstream)
        path = tmp / "client.json"
        path.write_text(json.dumps(dict(server=LO, server_port=port, local_address=LO,
                                        local_port=socks, method=config["method"],
                                        password=config["password"], mode="tcp_and_udp")))
        downstream = start(local, path, socks)
        stack.callback(stop, downstream)
        datagram_test(socks, blocked)
        listener = stack.enter_context(socket.socket())
        listener.bind((LO, 0))
        listener.listen(1)
        listener.settimeout(2 if blocked else 5)
        client = stack.enter_context(socket.create_connection((LO, socks), timeout=5))
        stream = stack.enter_context(client.makefile("rb"))
        client.sendall(b"\x05\x01\x00")
        check(stream.read(2) == b"\x05\x00", "SOCKS negotiation failed")
        target = socket.inet_aton(LO) + listener.getsockname()[1].to_bytes(2, "big")
        client.sendall(b"\x05\x01\x00\x01" + target + b"ping")
        try:
            conn, _ = listener.accept()
        except socket.timeout:
            if blocked:
                check(downstream.poll() is None and (upstream is None or upstream.poll() is None),
                      "a test process exited instead of enforcing the ACL")
                return
            raise
        with conn:
            check(not blocked, "deployed ACL allowed a loopback target")
            conn.settimeout(5)
            with conn.makefile("rb") as incoming:
                check(incoming.read(4) == b"ping", "missing forwarded request")
            conn.sendall(b"pong")
            reply = stream.read(4)
            check(reply[:2] == b"\x05\x00", "SOCKS CONNECT failed")
            stream.read({1: 4, 4: 16}[reply[3]] + 2)
            check(stream.read(4) == b"pong", "missing forwarded response")


class Service:
    """Stand in for systemd while running the installed server as fsccss."""

    def __init__(self, port):
        self.port = port
        self.daemon = None
        self.enabled = False

    def dispatch(self, action, *args):
        if action == "daemon-reload" and not args:
            return ""
        check(args[-1] == UNIT.name, "unexpected systemd unit")
        if action in ("enable", "disable"):
            self.enabled = action == "enable"
        elif action == "restart":
            stop(self.daemon)
            self.daemon = start(BINARY, CONFIG, self.port, service=True)
        elif action == "stop":
            stop(self.daemon)
        elif action == "is-active":
            check(self.daemon and self.daemon.poll() is None, "inactive")
        elif action == "is-enabled":
            check(self.enabled, "disabled")
        else:
            raise RuntimeError("unexpected systemctl request")
        return ""


def capture(server, *args):
    sys.argv = ["fscc", "server"] + list(args)
    output = io.StringIO()
    with contextlib.redirect_stdout(output), contextlib.redirect_stderr(io.StringIO()):
        server.main()
    return output.getvalue()


def run_test(tmp):
    server = load("server", "/src/deploy-server.py")
    real_run = server.run
    service = Service(PORT)

    def dispatch(*args):
        if args[0] == "systemctl":
            return service.dispatch(*args[1:])
        return real_run(*args)

    def cli(*args):
        return capture(server, "ss", *args).strip()

    server.run = dispatch
    deploy = ("deploy", "--host", HOST, "--ss-port", str(PORT), "--ss-archive", ARCHIVE,
              "--no-firewall")
    try:
        deployed = cli(*deploy)
        original = service.daemon
        check(original and original.poll() is None and service.enabled and UNIT.is_file(), "deploy failed")
        config = json.loads(CONFIG.read_text())
        check(config["server_port"] == PORT and config["mode"] == "tcp_and_udp", "wrong config")
        check(CONFIG.stat().st_mode & 0o007 == 0, "world-accessible credentials")
        first = cli("show", "--uri")
        surge = cli("show", "--surge")
        uri = urlsplit(first)
        check(uri.scheme == "ss" and uri.hostname == HOST and uri.port == PORT
              and uri.username == config["method"] and unquote(uri.password) == config["password"],
              "wrong SS URI")
        check(deployed == surge and HOST in surge and str(PORT) in surge
              and config["password"] in surge, "wrong Surge output")
        check(cli(*deploy) == surge and json.loads(CONFIG.read_text()) == config
              and service.daemon is original, "second deploy changed node or restarted service")
        check(cli("status") == "active", "status did not report active")
        local = tmp / "sslocal"
        local.write_bytes(server.ss_binary(ARCHIVE, member="sslocal"))
        local.chmod(0o700)
        roundtrip(tmp, config, local, blocked=True)
        check(original.poll() is None, "installed server exited during ACL test")

        # Recreate the legacy managed ACL in this disposable container. Its
        # IPv4-mapped IPv6 rule also rejects ordinary IPv4 destinations.
        acl = CONFIG.with_name("outbound.acl")
        check(str(acl) == config["acl"] and not acl.is_symlink(), "unexpected ACL path")
        current = acl.read_bytes()
        check(b"::ffff:0:0/96" not in current and current.count(b"::1/128\n") == 1,
              "unexpected installed IPv6 rules")
        acl.write_bytes(current.replace(b"::1/128\n", b"::1/128\n::ffff:0:0/96\n"))
        service.dispatch("restart", UNIT.name)
        legacy = service.daemon
        roundtrip(tmp, config, local, blocked=True, replica=True)
        check(legacy.poll() is None and cli("repair") == "repaired", "legacy repair failed")
        repaired = service.daemon
        check(repaired is not legacy and legacy.poll() is not None and repaired.poll() is None,
              "repair did not replace the running daemon")
        check(acl.read_bytes() == current and json.loads(CONFIG.read_text()) == config
              and cli("show", "--uri") == first, "repair changed credentials or policy")
        check(cli("repair") == "unchanged" and service.daemon is repaired and cli("status") == "active",
              "repeated repair restarted or stopped the service")
        roundtrip(tmp, config, local, blocked=False, replica=True)
        cli("rotate", "--yes")
        check(service.daemon is not repaired and service.daemon.poll() is None and repaired.poll() is not None,
              "rotation did not restart the service")
        check(json.loads(CONFIG.read_text())["password"] != config["password"]
              and cli("show", "--uri") != first, "rotation did not change credentials")
        cli("uninstall", "--yes")
        check(not service.enabled and service.daemon.poll() is not None, "service still running")
        check(not any(path.exists() for path in (BINARY, CONFIG.parent, UNIT))
              and cli("status") == "not installed", "uninstall incomplete")
    finally:
        stop(service.daemon)


if __name__ == "__main__":
    version = guard()
    try:
        with tempfile.TemporaryDirectory(dir="/tmp") as work:
            run_test(Path(work))
    except (Exception, SystemExit) as error:
        # Keep generated passwords, subscription URIs and child output out of CI logs.
        frames = traceback.extract_tb(error.__traceback__)
        lines = " -> ".join("{}:{}".format(f.name, f.lineno) for f in frames)
        sys.exit("SS container test failed: {} at {}".format(type(error).__name__, lines))
    print("AlmaLinux {}: SS lifecycle, ACL repair and TCP/UDP forwarding passed".format(version))
