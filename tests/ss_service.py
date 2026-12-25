"""Isolated filesystem tests for the Linux SS service. No users, network or daemons."""
import base64
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("deployment", PROJECT / "deploy-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class ServiceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.args = SimpleNamespace(ss_action="deploy", host="203.0.113.8", ss_port=8388,
                                    ss_archive=None, check=False, no_firewall=False, uri=False, yes=True)
        self.original = {("runtime", "443/tcp"), ("runtime", "8388/udp"), ("permanent", "8388/tcp")}
        self.ports = self.original.copy()
        self.commands = []
        self.restarts = []
        self.fail_once = None
        self.account = SimpleNamespace(pw_uid=12345, pw_gid=root.stat().st_gid)
        shell = root / "nologin"
        shell.touch()
        for mock in [
            patch.multiple(server, SS_DIR=root / "etc", SS_UNIT=root / server.SS_NAME,
                           SS_EXEC=root / "bin" / "ssserver", SHELL=str(shell),
                           run=self.command, note=lambda *_: None),
            patch.object(server.os.path, "lexists", return_value=False),
            patch.object(server.os, "chown"),
            patch.object(server.shutil, "which", return_value="/mock"),
            patch.object(server, "ss_archive_spec", return_value=("unused", "unused")),
            patch.object(server, "ss_binary", return_value=b"\x7fELFmock"),
            patch.object(server, "ss_account", return_value=self.account),
            patch.object(server, "ss_free"),
            patch.object(server, "ss_listening", return_value=True),
        ]:
            mock.start()
            self.addCleanup(mock.stop)
        self.config = server.SS_DIR / "server.json"

    def command(self, program, *args):
        self.commands.append((program,) + args)
        if program == "systemctl" and args[0] == "restart":
            self.restarts.append(self.config.read_bytes())
        if self.fail_once in args:
            self.fail_once = None
            raise RuntimeError("simulated failure")
        if program == "systemctl":
            return ""
        self.assertEqual(program, "firewall-cmd")
        if args == ("--state",):
            return "running\n"
        if args == ("--get-default-zone",):
            return "public\n"
        self.assertEqual(args[0], "--zone=public")
        scope = "permanent" if "--permanent" in args else "runtime"
        if args[-1] == "--list-ports":
            return " ".join(port for category, port in self.ports if category == scope)
        verb, port = args[-1].split("=")
        entry = (scope, port)
        self.assertNotIn(entry, self.original, "must not modify an existing firewall rule")
        if verb == "--add-port":
            self.ports.add(entry)
        else:
            self.assertEqual(verb, "--remove-port")
            self.ports.remove(entry)
        return ""

    def manage(self, action="deploy"):
        self.args.ss_action = action
        return server.ss_manage(self.args, False)

    def test_preflight_no_mutation_or_download(self):
        self.args.check = True
        self.assertIsNone(self.manage())
        server.ss_free.assert_called_once_with("0.0.0.0", 8388)
        server.ss_binary.assert_not_called()
        server.ss_account.assert_called_once_with()
        self.assertFalse(self.commands or server.SS_DIR.exists())
        self.assertFalse(any(path.exists() for path in server.ss_files()))

    def test_unmanaged_files_are_preserved(self):
        for path in (server.SS_UNIT, server.SS_EXEC, self.config):
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(b"unmanaged")
            with self.assertRaises(ValueError):
                self.manage()
            self.assertEqual(path.read_bytes(), b"unmanaged")
            path.unlink()
        self.assertFalse(self.commands)
        server.ss_binary.assert_not_called()

    def test_idempotence_permissions_and_firewall_ownership(self):
        output = self.manage()
        state, config, _ = server.ss_load()
        self.assertEqual(set(state["rules"]), {"public:runtime:tcp", "public:permanent:udp"})
        self.assertEqual(self.ports, self.original | {("runtime", "8388/tcp"), ("permanent", "8388/udp")})
        self.assertEqual(len(base64.b64decode(config["password"], validate=True)), 32)
        self.assertNotIn(config["password"], server.SS_UNIT.read_text())
        for path, expected in [(server.SS_DIR, 0o750), (server.SS_UNIT, 0o644), (server.SS_EXEC, 0o755),
                               (self.config, 0o640), (server.SS_DIR / "outbound.acl", 0o640),
                               (server.SS_DIR / server.SS_MANIFEST, 0o600)]:
            self.assertEqual(path.stat().st_mode & 0o7777, expected)
        self.assertEqual(self.manage(), output)
        self.assertEqual(len(self.restarts), 1)
        server.ss_binary.assert_called_once_with(None)
        self.config.chmod(0o644)
        with self.assertRaises(ValueError):
            self.manage("show")
        self.config.chmod(0o640)
        self.assertEqual(self.manage("uninstall"), "uninstalled")
        self.assertEqual(self.ports, self.original)
        self.assertFalse(any(path.exists() for path in server.ss_files()))

    def test_respect_existing_port_ranges(self):
        self.original.update({("runtime", "8300-8500/tcp"), ("permanent", "8387-8390/udp")})
        self.ports = self.original.copy()
        self.manage()
        self.assertEqual(server.ss_load()[0]["rules"], [])
        self.manage("uninstall")
        self.assertEqual(self.ports, self.original)
        self.assertFalse(any("--add-port=" in cmd[-1] or "--remove-port=" in cmd[-1]
                             for cmd in self.commands))

    def test_partial_firewall_failure_rolls_back_new_service_only(self):
        self.fail_once = "--add-port=8388/udp"
        with self.assertRaisesRegex(RuntimeError, "simulated failure"):
            self.manage()
        self.assertEqual(self.ports, self.original)
        self.assertIn(("systemctl", "stop", server.SS_NAME), self.commands)
        self.assertIn(("systemctl", "disable", server.SS_NAME), self.commands)
        self.assertFalse(server.SS_DIR.exists())
        self.assertFalse(any(path.exists() for path in server.ss_files()))

    def test_failed_rotation_restarts_previous_configuration(self):
        self.args.no_firewall = True
        self.manage()
        original = self.config.read_bytes()
        self.fail_once = "restart"
        with self.assertRaisesRegex(RuntimeError, "simulated failure"):
            self.manage("rotate")
        self.assertNotEqual(self.restarts[-2], original)
        self.assertEqual(self.restarts[-1], original)
        self.assertEqual(self.config.read_bytes(), original)
        self.assertEqual(server.ss_load()[1], json.loads(original.decode("ascii")))
        self.assertFalse(any(cmd[0] == "firewall-cmd" for cmd in self.commands))

    def legacy(self):
        self.manage()
        self.acl = server.SS_DIR / "outbound.acl"
        self.current = self.acl.read_bytes()
        self.assertNotIn(b"::ffff:0:0/96", self.current)
        self.assertIn(b"127.0.0.0/8\n", self.current)
        self.assertIn(b"169.254.0.0/16\n", self.current)
        self.assertIn(b"::1/128\n", self.current)
        self.old = self.current.replace(b"::1/128\n", b"::1/128\n::ffff:0:0/96\n")
        self.acl.write_bytes(self.old)
        self.commands.clear()
        self.restarts.clear()

    def test_repair_is_scoped_and_repeatable(self):
        self.legacy()
        original = {p: (p.stat().st_ino, p.read_bytes()) for p in server.ss_files() if p != self.acl}
        self.assertEqual(self.manage("repair"), "repaired")
        self.assertEqual(self.acl.read_bytes(), self.current)
        self.assertEqual(self.acl.stat().st_mode & 0o777, 0o640)
        repaired_inode = self.acl.stat().st_ino
        self.assertEqual(self.manage("repair"), "unchanged")
        self.assertEqual(self.acl.stat().st_ino, repaired_inode)
        self.assertEqual(original, {p: (p.stat().st_ino, p.read_bytes()) for p in original})
        self.assertEqual(self.restarts, [self.config.read_bytes()])
        self.assertTrue(all(cmd[0] == "systemctl" and cmd[1] in ("is-active", "restart")
                            and cmd[-1] == server.SS_NAME for cmd in self.commands))
        server.ss_binary.assert_called_once_with(None)

    def test_repair_rejects_modified_policy(self):
        self.legacy()
        custom = self.old + b"example.org\n"
        self.acl.write_bytes(custom)
        for action in ("repair", "deploy"):
            with self.assertRaisesRegex(ValueError, "modified"):
                self.manage(action)
        self.assertEqual(self.acl.read_bytes(), custom)
        self.assertFalse(self.commands)

    def test_failed_repair_restores_legacy_acl_and_restarts(self):
        self.legacy()
        self.fail_once = "restart"
        with self.assertRaisesRegex(RuntimeError, "simulated failure"):
            self.manage("repair")
        self.assertEqual(self.acl.read_bytes(), self.old)
        self.assertEqual(self.restarts, [self.config.read_bytes()] * 2)
        self.assertEqual(self.manage("repair"), "repaired")

    def test_read_only_actions_do_not_repair_but_deploy_does(self):
        self.legacy()
        self.assertEqual(self.manage("status"), "active")
        self.manage("show")
        self.args.check = True
        self.manage("deploy")
        self.assertEqual(self.acl.read_bytes(), self.old)
        self.assertFalse(self.restarts)
        self.args.check = False
        self.manage("deploy")
        self.assertEqual(self.acl.read_bytes(), self.current)
        self.assertEqual(self.restarts, [self.config.read_bytes()])

    def test_repair_preserves_inactive_service(self):
        self.legacy()
        with patch.object(server, "ss_systemd", return_value=False):
            server.ss_listening.return_value = False
            self.assertEqual(self.manage("repair"), "repaired")
        self.assertEqual(self.acl.read_bytes(), self.current)
        self.assertFalse(self.restarts)

    def test_ipv6_and_sip002_reserved_characters(self):
        host, password = "2001:db8::1", "+/8="
        config = server.ss_config(host, 8388, password)
        self.assertEqual(config["server"], "::")
        self.assertEqual(config["mode"], "tcp_and_udp")
        self.assertEqual(server.ss_output(host, config, uri=True),
                         "ss://2022-blake3-aes-256-gcm:%2B%2F8%3D@[2001:db8::1]:8388#FSCC-SS")


if __name__ == "__main__":
    unittest.main()
