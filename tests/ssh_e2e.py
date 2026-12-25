#!/usr/bin/env python3
"""Offline macOS SSH smoke test. Requires Xcode CLT and Homebrew libssh.

Run python3 tests/ssh_e2e.py [path/to/fscc]. The throwaway server only
acknowledges two direct-tcpip requests. It never resolves or dials a target.
"""
import argparse
import base64
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile


# Link against libssh's server API. A real sshd would require a system account
# and, worse, would try to open the requested remote destinations.
SERVER = r"""
#include <libssh/server.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define REQUIRE(x) do { if (!(x)) { fprintf(stderr, "mock SSH failed at line %d\n", __LINE__); return 1; } } while (0)
int main(int argc, char **argv) {
    alarm(15);
    ssh_bind bind = ssh_bind_new();
    ssh_session session = ssh_new();
    ssh_key client = NULL;
    int config = 0, authenticated = 0, count = 0;
    REQUIRE(bind && session);
    REQUIRE(!ssh_bind_options_set(bind, SSH_BIND_OPTIONS_PROCESS_CONFIG, &config));
    REQUIRE(!ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, "server"));
    REQUIRE(!ssh_pki_import_pubkey_file(".ssh/fscc_vps.pub", &client));
    int fd = accept(atoi(argv[1]), NULL, NULL);
    REQUIRE(fd >= 0 && !ssh_bind_accept_fd(bind, session, fd));
    if (ssh_handle_key_exchange(session) != SSH_OK) {
        puts("key-exchange-closed");
        return 0;
    }
    ssh_set_auth_methods(session, SSH_AUTH_METHOD_PUBLICKEY);
    ssh_message m;
    while ((m = ssh_message_get(session))) {
        int type = ssh_message_type(m), kind = ssh_message_subtype(m);
        if (type == SSH_REQUEST_SERVICE) {
            REQUIRE(!ssh_message_service_reply_success(m));
        } else if (type == SSH_REQUEST_AUTH && kind == SSH_AUTH_METHOD_PUBLICKEY) {
            REQUIRE(!strcmp(ssh_message_auth_user(m), "fsccproxy"));
            REQUIRE(!ssh_key_cmp(ssh_message_auth_pubkey(m), client, SSH_KEY_CMP_PUBLIC));
            if (ssh_message_auth_publickey_state(m) == SSH_PUBLICKEY_STATE_NONE) {
                REQUIRE(!ssh_message_auth_reply_pk_ok_simple(m));
            } else {
                REQUIRE(ssh_message_auth_publickey_state(m) == SSH_PUBLICKEY_STATE_VALID);
                REQUIRE(!ssh_message_auth_reply_success(m, 0));
                authenticated = 1;
                puts("authenticated"); fflush(stdout);
            }
        } else if (type == SSH_REQUEST_CHANNEL_OPEN && kind == SSH_CHANNEL_DIRECT_TCPIP) {
            REQUIRE(authenticated && count < 2);
            REQUIRE(ssh_message_channel_request_open_destination_port(m) == 443);
            const char *dest = ssh_message_channel_request_open_destination(m);
            REQUIRE(!strcmp(dest, count ? "test.invalid" : "api.anthropic.com"));
            ssh_channel channel = ssh_message_channel_request_open_reply_accept(m);
            REQUIRE(channel);
            if (count++) {
                char buf[4];
                REQUIRE(ssh_channel_read_timeout(channel, buf, 4, 0, 3000) == 4);
                REQUIRE(!memcmp(buf, "ping", 4));
                REQUIRE(ssh_channel_write(channel, "pong", 4) == 4);
            }
            puts(dest); fflush(stdout);
            ssh_channel_send_eof(channel);
            ssh_channel_close(channel);
            ssh_channel_free(channel);
        } else {
            REQUIRE(!ssh_message_reply_default(m));
        }
        ssh_message_free(m);
    }
    return 0;
}
"""

FAKE = r'''#!/usr/bin/python3 -I
import base64
import os
from pathlib import Path
import socket
import sys
from urllib.parse import urlsplit

Path("started").touch()
assert sys.argv[-1] == "--version"
try:
    Path(".ssh/fscc_vps").read_bytes()
except PermissionError:
    pass
else:
    raise AssertionError("sandbox exposed the SSH private key")
proxy = urlsplit(os.environ["HTTPS_PROXY"])
assert proxy.hostname == "127.0.0.1" and proxy.username == "fscc"
auth = base64.b64encode((proxy.username + ":" + proxy.password).encode())
with socket.socket() as s:
    s.settimeout(3)
    s.connect((proxy.hostname, proxy.port))
    s.sendall(b"CONNECT test.invalid:443 HTTP/1.1\r\nProxy-Authorization: Basic " + auth + b"\r\n\r\n")
    with s.makefile("rb") as f:
        assert f.readline().split()[1] == b"200"
        while f.readline() not in (b"\r\n", b""):
            pass
        s.sendall(b"ping")
        assert f.read(4) == b"pong"
print("fake-claude-ok")
'''


def setup(home, env):
    prefix = next((Path(p) for p in ("/opt/homebrew", "/usr/local")
                   if (Path(p) / "include/libssh/server.h").exists()), None)
    if not prefix:
        raise SystemExit("This optional smoke test requires Homebrew libssh.")
    subprocess.run(["/usr/bin/clang", "-x", "c", "-", "-Wno-deprecated-declarations",
                    "-I", prefix / "include", "-L", prefix / "lib", "-lssh", "-o", "mock"],
                   input=SERVER, text=True, cwd=home, env=env, timeout=12, check=True)
    (home / ".ssh").mkdir(mode=0o700)
    for key in ("server", "different", ".ssh/fscc_vps"):
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "",
                        "-C", "fscc-test", "-f", key],
                       cwd=home, env=env, timeout=5, check=True)
    (home / ".ssh/fscc_vps").chmod(0o600)
    (home / "claude").write_text(FAKE)
    (home / "claude").chmod(0o700)


def attempt(home, env, binary, valid):
    marker = home / "started"
    marker.unlink(missing_ok=True)
    key_file = home / ("server.pub" if valid else "different.pub")
    blob = base64.b64decode(key_file.read_text().split()[1])
    pin = base64.urlsafe_b64encode(blob).rstrip(b"=").decode()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        uri = f"fscc+ssh://fsccproxy@127.0.0.1:{port}?hostkey={pin}"
        subprocess.run([binary, "add", "temp", "--stdin", "--replace"],
                       input=uri+"\n", text=True, check=True, timeout=4, cwd=home, env=env)
        fd = listener.fileno()
        with subprocess.Popen([home / "mock", str(fd)], cwd=home, env=env, text=True,
                              pass_fds=(fd,), stdout=subprocess.PIPE) as server:
            try:
                with subprocess.Popen([binary, "run", "temp", "--", "--version"],
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, text=True, cwd=home, env=env,
                                      start_new_session=True) as run:
                    try:
                        out, error = run.communicate(timeout=10)
                    finally:
                        if run.poll() is None:
                            os.killpg(run.pid, signal.SIGKILL)
                log, _ = server.communicate(timeout=3)
            finally:
                if server.poll() is None:
                    server.kill()
    if valid:
        assert run.returncode == 0 and "fake-claude-ok" in out and marker.exists(), error
        assert log.splitlines() == ["authenticated", "api.anthropic.com", "test.invalid"], log
    else:
        assert run.returncode != 0 and not marker.exists(), error
        assert "Host key verification failed" in error, error
        assert log.strip() in ("", "key-exchange-closed"), log


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, nargs="?",
                        default=Path(__file__).resolve().parents[1] / "target/release/fscc")
    binary = parser.parse_args().binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="fscc-test-") as tmp:
        home = Path(tmp)
        env = {"HOME": tmp, "PATH": tmp + ":/usr/bin:/bin", "TMPDIR": tmp,
               "LANG": "en_US.UTF-8", "CLAUDE_CC_CONFIG": str(home / "proxies.json")}
        setup(home, env)
        attempt(home, env, binary, True)
        attempt(home, env, binary, False)
    print("OK: pinned SSH, remote DNS, sandboxed HTTP CONNECT and wrong-host-key rejection")


if __name__ == "__main__":
    main()
