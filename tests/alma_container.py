#!/usr/bin/python3 -I
"""Destructive, one-shot AlmaLinux image test. Requires Docker --rm --network none,
/src mounted read-only, FSCC_DISPOSABLE_ALMA=1, /tmp/ss.tar.xz and fresh host keys.
Only systemctl is replaced. No real machine or long-lived container is a test target.
"""
import base64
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
import threading
import time

PORT = "22422"
SS_PORT = 8388
HOST = "api.anthropic.com"


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def guard():
    # Never rely on assert for the safety checks (python -O).
    check(sys.platform == "linux" and os.environ.get("FSCC_DISPOSABLE_ALMA") == "1"
          and os.geteuid() == 0 and Path("/.dockerenv").is_file(), "disposable Docker only")
    check(Path(__file__).resolve() == Path("/src/tests/alma_container.py")
          and os.statvfs("/src").f_flag & os.ST_RDONLY, "mount the test tree read-only at /src")
    release = Path("/etc/os-release").read_text().splitlines()
    fields = {k: v.strip('"') for k, v in (s.split("=", 1) for s in release if "=" in s)}
    check(fields["ID"] == "almalinux" and fields["VERSION_ID"].split(".")[0] in ("8", "9", "10"),
          "expected AlmaLinux 8, 9 or 10")
    check(os.listdir("/sys/class/net") == ["lo"] and not Path("/run/systemd/system").exists(),
          "requires --network none and no systemd")
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        source, mount = line.split()[3:5]
        if mount == "/etc/hosts":
            check("/containers/" in source and source.endswith("/hosts"), "unexpected hosts mount")
        elif mount not in ("/etc/hostname", "/etc/resolv.conf"):
            check(mount.split("/")[1] not in ("etc", "root", "home", "run", "var"),
                  "unexpected host data mount: " + mount)
    for account in pwd.getpwall():
        check(account.pw_name != "fsccproxy" and not 1000 <= account.pw_uid < 65534,
              "not a clean image")
    for path in ("/root/.ssh", "/etc/ssh/fsccproxy.keys", "/run/sshd.pid"):
        check(not os.path.lexists(path), "unexpected existing state: " + path)
    check(not any(Path("/home").iterdir()), "nonempty /home")
    check("fsccproxy" not in Path("/etc/ssh/sshd_config").read_text(), "already deployed")
    check(HOST not in Path("/etc/hosts").read_text(), "unexpected target mapping")
    return fields["VERSION_ID"]


def run_test(tmp):
    spec = importlib.util.spec_from_file_location("ss", "/src/tests/ss_container.py")
    ss = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ss)
    ss.check_clean_paths()
    service = ss.Service(SS_PORT)
    server = ss.load("server", "/src/deploy-server.py")
    real_run = server.run
    Path("/run/sshd").mkdir(mode=0o755, exist_ok=True)
    with open("/etc/hosts", "a") as hosts:
        hosts.write("\n127.0.0.1 " + HOST + "\n")
    check(socket.gethostbyname(HOST) == "127.0.0.1", "test service must be loopback")
    key = str(tmp / "client")
    real_run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
    algo, public = Path("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()[:2]
    pin = base64.urlsafe_b64encode(base64.b64decode(public)).decode().rstrip("=")
    expected = "fscc+ssh://fsccproxy@203.0.113.1:" + PORT + "?hostkey=" + pin + "\n"
    known = tmp / "known_hosts"
    known.write_text("[127.0.0.1]:{} {} {}\n".format(PORT, algo, public))
    daemon = None

    def restart():
        nonlocal daemon
        ss.stop(daemon)
        daemon = subprocess.Popen([server.SSHD, "-D", "-e", "-p", PORT, "-o", "ListenAddress=127.0.0.1",
                                   "-o", "PidFile=" + str(tmp / "sshd.pid")])
        for _ in range(80):
            check(daemon.poll() is None, "test sshd exited")
            try:
                with socket.create_connection(("127.0.0.1", int(PORT)), timeout=1):
                    return
            except ConnectionRefusedError:
                time.sleep(0.05)
        raise RuntimeError("sshd startup timeout")

    def dispatch(*args):
        if args[0] != "systemctl":
            return real_run(*args)
        if args[-1] != "sshd.service":
            return service.dispatch(*args[1:])
        if args[1:] == ("reload", "sshd.service"):
            restart()
        else:
            check(args[1:] == ("is-active", "--quiet", "sshd.service")
                  and daemon.poll() is None, "unexpected systemctl request or dead sshd")
        return ""

    server.run = dispatch
    os.environ.pop("SSH_CONNECTION", None)
    deploy = ["deploy", "--host", "203.0.113.1", "--port", PORT, "--key-file", key + ".pub"]
    sys.argv = ["fscc", "server"] + deploy + ["--ssh-only"]
    try:
        restart()
        for _ in range(2):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                server.main()
            check(output.getvalue() == expected, "incorrect CLI output or pinned key")
        check(server.existing_account() and server.KEYS.stat().st_mode & 0o777 == 0o644,
              "incorrect account or key permissions")
        check(service.daemon is None and not ss.CONFIG.exists(), "--ssh-only installed SS")

        def snapshot(path):
            # Include inode and timestamps to catch rewrites with identical content.
            stat = path.stat()
            return stat.st_ino, stat.st_mtime_ns, stat.st_ctime_ns, path.read_bytes()

        deployed_uri = output.getvalue()
        original_daemon = daemon
        before = snapshot(server.CONFIG), snapshot(server.KEYS)
        for flags in ([], ["--lang", "en"], ["--lang", "zh"]):
            sys.argv = ["fscc", "server", "show", "--host", "203.0.113.1", "--port", PORT] + flags
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                server.main()
            check(output.getvalue() == deployed_uri, "server show did not reproduce the deployed URI")
            check((snapshot(server.CONFIG), snapshot(server.KEYS)) == before,
                  "server show changed sshd config or authorized keys")
            check(daemon is original_daemon and daemon.poll() is None, "server show restarted or stopped sshd")

        ssh = ["/usr/bin/ssh", "-F", "/dev/null", "-p", PORT, "-i", key, "-o", "BatchMode=yes",
               "-o", "IdentitiesOnly=yes", "-o", "HostKeyAlgorithms=ssh-ed25519",
               "-o", "StrictHostKeyChecking=yes", "-o", "GlobalKnownHostsFile=/dev/null",
               "-o", "UserKnownHostsFile=" + str(known), "-l", "fsccproxy"]

        def connect(args):
            return subprocess.run(ssh + args, input=b"ping\n", stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=10)

        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 443))
            listener.listen(1)
            listener.settimeout(10)

            def echo():
                with listener.accept()[0] as conn:
                    conn.settimeout(5)
                    if conn.recv(5, socket.MSG_WAITALL) == b"ping\n":
                        conn.sendall(b"pong\n")

            threading.Thread(target=echo, daemon=True).start()
            allowed = connect(["-W", HOST + ":443", "127.0.0.1"])
            check(allowed.returncode == 0 and allowed.stdout == b"pong\n", allowed.stderr)
            for target in ("127.0.0.1:443", HOST + ":" + PORT):
                result = connect(["-W", target, "127.0.0.1"])
                check(result.returncode != 0 and b"administratively prohibited" in result.stderr,
                      "missing explicit forwarding refusal for {}: {!r}".format(target, result.stderr))
        shell = connect(["127.0.0.1", "echo shell-enabled"])
        check(shell.returncode != 0 and b"shell-enabled" not in shell.stdout, "shell allowed")

        # Default deploy adds SS to the existing SSH installation. Omit
        # --ss-port so a change in the advertised default is caught here.
        combined = ss.capture(server, *deploy, "--ss-archive", ss.ARCHIVE, "--no-firewall")
        check(combined == deployed_uri, "joint deploy changed the SSH URI")
        check(daemon is original_daemon and daemon.poll() is None, "joint deploy restarted sshd")
        check(service.enabled and ss.capture(server, "ss", "status").strip() == "active",
              "joint deploy did not activate SS")
        surge = ss.capture(server, "ss", "show", "--surge")
        check(", 203.0.113.1, {}, ".format(SS_PORT) in surge, "incorrect joint Surge endpoint")
        # Capture only ciphertext. Keep all five client files inside this test.
        reader = ss.load("zip_memory", "/src/tests/zip_memory.py")
        sent = []
        server.read_wecom_key = lambda: "mock-robot-only"
        server.read_zip_password = lambda: "mock-password-only"
        server.send_wecom_zip = lambda key, data: sent.append(data)
        public = ("--host", "203.0.113.1", "--port", PORT)
        for action in [("show",) + public, tuple(deploy),
                       ("ss", "show") + public, ("ss", "deploy", "--no-firewall") + public]:
            output = ss.capture(server, *action, "--wecom-zip")
            check(not output and len(sent) == 1, "incorrect ZIP delivery count or unexpected stdout")
            files = reader.read_memory(sent.pop(), "mock-password-only")
            check(set(files) == {"fscc.txt", "shadowsocks.json", "surge.conf", "shadowrocket.txt",
                                 "shadowrocket.png"}, "unexpected ZIP members")
            check(files["fscc.txt"].decode() == deployed_uri, "wrong fscc import URI")
            settings = json.loads(files["shadowsocks.json"])
            check(settings["server"] == "203.0.113.1" and settings["server_port"] == SS_PORT
                  and settings["local_address"] == ss.LO and settings["method"] == server.SS_METHOD
                  and settings["password"] == json.loads(ss.CONFIG.read_text())["password"]
                  and "acl" not in settings, "wrong SS client settings")
            check(files["surge.conf"].decode() == "[Proxy]\n" + surge + "\n[Rule]\nFINAL,FSCC-SS\n",
                  "wrong Surge settings")
            credentials = (settings["method"] + ":" + settings["password"]).encode("ascii")
            userinfo = base64.urlsafe_b64encode(credentials).rstrip(b"=")
            endpoint = ("@203.0.113.1:%d#FSCC-SS\n" % SS_PORT).encode("ascii")
            check(files["shadowrocket.txt"] == b"ss://" + userinfo + endpoint,
                  "wrong Shadowrocket link")
            check(files["shadowrocket.png"].startswith(b"\x89PNG\r\n\x1a\n"),
                  "missing Shadowrocket QR image")
        local = tmp / "sslocal"
        local.write_bytes(server.ss_binary(ss.ARCHIVE, member="sslocal"))
        local.chmod(0o700)
        client = tmp / "shadowsocks.json"
        client.write_bytes(files["shadowsocks.json"])
        client.chmod(0o600)
        ss.stop(ss.start(local, client, settings["local_port"]))
        check(daemon is original_daemon and daemon.poll() is None, "ZIP delivery restarted sshd")
        with socket.create_connection((ss.LO, int(PORT)), timeout=3) as ssh_conn, \
                socket.create_connection((ss.LO, SS_PORT), timeout=3):
            check(ssh_conn.recv(4, socket.MSG_WAITALL) == b"SSH-", "missing SSH banner")
    finally:
        ss.stop(service.daemon)
        ss.stop(daemon)


if __name__ == "__main__":
    version = guard()
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        run_test(Path(work))
    print("AlmaLinux {}: SSH-only, read-only show, forwarding, refusals and SSH + SS passed".format(version))
