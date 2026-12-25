"""Offline tests with real OpenSSH config parsing and simulated service/user management."""
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("deployment", PROJECT / "deploy-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)


class CommandTest(unittest.TestCase):
    def cli_exit(self, argv, code):
        output = io.StringIO()
        with patch.object(server.sys, "argv", argv), patch("sys.stdout", output), \
                patch("sys.stderr", io.StringIO()), patch.object(server, "deploy_as_root") as admin:
            with self.assertRaises(SystemExit) as caught:
                server.main()
            self.assertEqual(caught.exception.code, code, argv)
            admin.assert_not_called()
        return output.getvalue()

    def test_help_and_version_do_not_require_root(self):
        self.assertEqual(self.cli_exit(["/tmp/fscc", "--version"], 0), "fscc 0.6.1\n")
        for command, expected in [([], "server"), (["server"], "deploy"),
                                  (["server", "deploy"], "--replace-key")]:
            help_text = self.cli_exit(["fscc"] + command + ["-h"], 0)
            self.assertIn(expected, help_text)
            self.assertNotRegex(help_text, r"[^\x00-\x7f]|\*")

    def test_deploy_help_language_is_selected_before_help(self):
        deploy = ["fscc", "server", "deploy"]
        chinese = self.cli_exit(deploy + ["--lang", "zh", "--help"], 0)
        self.assertRegex(chinese, r"[\u4e00-\u9fff]")
        self.assertIn("--key-file", chinese)
        for flags in ([], ["--lang", "en"]):
            english = self.cli_exit(deploy + flags + ["--help"], 0)
            self.assertNotRegex(english, r"[^\x00-\x7f]|\*")
            self.assertIn("--lang", english)
            self.assertIn("--key-file", english)
        self.cli_exit(deploy + ["--lang", "invalid"], 2)

    def test_show_has_no_mutating_flags(self):
        command = ["fscc", "server", "show"]
        self.assertIn("--port", self.cli_exit(command + ["--help"], 0))
        for flags in [["--replace-key"], ["--key-file", "x"], ["--check"]]:
            self.cli_exit(command + flags, 2)

    def test_wecom_conflicts_are_rejected_before_deploy(self):
        with patch.object(server, "read_wecom_key") as read, patch.object(server, "send_wecom") as send:
            for action in ("deploy", "show"):
                self.cli_exit(["fscc", "server", action, "--wecom", "--wecom-uri"], 2)
            for flag in ("--wecom", "--wecom-uri"):
                self.cli_exit(["fscc", "server", "deploy", "--check", flag], 2)
            read.assert_not_called()
            send.assert_not_called()

    def test_wecom_is_opt_in_and_sends_exactly_the_selected_value(self):
        pin = "Ab_-" * 17
        uri = "fscc+ssh://fsccproxy@203.0.113.1:22?hostkey=" + pin
        for action in ("deploy", "show"):
            for flags, expected in [([], None), (["--wecom"], pin), (["--wecom-uri"], uri)]:
                argv = ["fscc", "server", action] + flags
                output = io.StringIO()

                def key_prompt():
                    self.assertEqual(output.getvalue(), uri + "\n")
                    return "mock-webhook-key"

                with self.subTest(argv=argv), patch.object(server.sys, "argv", argv), \
                        patch("sys.stdout", output), patch("sys.stderr", io.StringIO()), \
                        patch.object(server, "deploy_as_root", return_value=uri), \
                        patch.object(server, "read_wecom_key", side_effect=key_prompt) as read, \
                        patch.object(server, "send_wecom", return_value=None) as send:
                    server.main()
                    self.assertEqual(output.getvalue(), uri + "\n")
                    if expected is None:
                        read.assert_not_called()
                        send.assert_not_called()
                    else:
                        read.assert_called_once_with()
                        send.assert_called_once_with("mock-webhook-key", expected)

    def test_wecom_failure_keeps_uri_and_suggests_show_without_exposing_key(self):
        uri = "fscc+ssh://fsccproxy@203.0.113.1:22?hostkey=" + "A" * 68
        argv = ["fscc", "server", "deploy", "--wecom-uri"]
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(server.sys, "argv", argv), patch("sys.stdout", output), \
                patch("sys.stderr", errors), patch.object(server, "deploy_as_root", return_value=uri), \
                patch.object(server, "read_wecom_key", return_value="mock-webhook-key"), \
                patch.object(server, "send_wecom", side_effect=RuntimeError("mock-webhook-key")) as send, \
                self.assertRaises(SystemExit) as caught:
            server.main()
        self.assertEqual(caught.exception.code, 3)
        self.assertEqual(output.getvalue(), uri + "\n")
        send.assert_called_once_with("mock-webhook-key", uri)
        self.assertIn("fscc server show", errors.getvalue())
        self.assertNotIn("mock-webhook-key", errors.getvalue())

    def test_no_implicit_deployment_for_release_or_malformed_commands(self):
        for command in [[], ["server"], ["deploy"], ["--check"], ["server", "--check"],
                        ["server", "deploy", "--rep"], ["server", "deploy", "--port", "0"],
                        ["server", "deploy", "--host", "bad.example"],
                        ["server", "deploy", "--key-file"], ["server", "deploy", "--key-file", ""]]:
            self.cli_exit(["fscc"] + command, 2)
        self.cli_exit(["fscc-linux", "--host", "203.0.113.1"], 2)

    def test_legacy_and_release_share_the_same_deploy_options(self):
        flags = ["--check", "--host", "203.0.113.13", "--port", "2244",
                 "--key-file", "-", "--replace-key"]
        for prefix in [["/tmp/deploy-server.py"], ["/tmp/fscc", "server", "deploy"]]:
            with patch.object(server.sys, "argv", prefix + flags):
                args = server.parse_args()
            self.assertTrue(args.check and args.replace_key)
            self.assertEqual((args.host, args.port, args.key_file), ("203.0.113.13", 2244, "-"))


class DeployTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.root = Path(self.work.name)
        self.host = self.root / "server"
        self.key = self.root / "client"
        self.sshd = self.root / "sshd_config"
        self.authorized = self.root / "authorized"
        self.initial = f"Port 2222\nHostKey {self.host}\nUsePAM yes\n# custom user config".encode()
        self.sshd.write_bytes(self.initial)
        for name in [self.host, self.key]:
            server.run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-C", "test", "-N", "", "-f", name)
        self.args = types.SimpleNamespace(host="203.0.113.8", port=None, key_file=self.key.with_suffix(".pub"),
                                          replace_key=False, check=False)
        self.account = False
        self.reloads = 0
        self.reject_reload = False
        self.operations = []
        self.release = self.root / "os-release"
        self.selinux = self.root / "enforce"
        self.fips = self.root / "fips_enabled"
        real_run = server.run

        def simulated(*args):
            self.operations.append(tuple(map(str, args)))
            if args[0] in ("restorecon", "matchpathcon"):
                self.assertIn(args[-1], (str(self.sshd), str(self.authorized)))
                self.assertTrue(Path(args[-1]).is_file())
                return ""
            if args[0] == "useradd":
                self.assertFalse(self.account)
                self.account = True
                return ""
            if args[0] == "systemctl":
                if args[1] == "reload":
                    self.reloads += 1
                    if self.reject_reload and self.reloads == 1:
                        raise RuntimeError("simulated failure")
                return ""
            self.assertIn(args[0], [server.SSHD, "/usr/bin/ssh-keygen"])
            return real_run(*args)

        patches = [
            patch.multiple(server, CONFIG=self.sshd, KEYS=self.authorized, OS_RELEASE=self.release,
                           SELINUX_FLAG=self.selinux, FIPS_FLAG=self.fips,
                           run=simulated, existing_account=lambda: self.account),
            patch.dict(os.environ, {"SSH_CONNECTION": ""}),
            patch("sys.stdin", io.StringIO()),
            patch("sys.stderr", io.StringIO()),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def alma(self, major="9"):
        self.release.write_text(f'NAME="AlmaLinux"\nID="almalinux"\nVERSION_ID="{major}.1"\nID_LIKE="rhel centos fedora"\n')
        self.selinux.write_text("1\n")
        self.fips.write_text("0\n")

    def test_os_detection_and_fips(self):
        for distro in ("ubuntu", "debian"):
            self.release.write_text(f"ID={distro}\n")
            self.assertEqual(server.platform_settings(), ("ssh.service", False))
        self.release.write_text("ID=unknown\nID_LIKE=debian\n")
        with self.assertRaisesRegex(ValueError, "AlmaLinux"):
            server.platform_settings()
        for major in ("8", "9", "10"):
            self.alma(major)
            with patch.object(server.shutil, "which", return_value="/usr/sbin/restorecon"):
                self.assertEqual(server.platform_settings(), ("sshd.service", True))
        with patch.object(server.shutil, "which", return_value=None):
            with self.assertRaisesRegex(ValueError, "restorecon"):
                server.platform_settings()
        self.fips.write_text("1\n")
        with self.assertRaisesRegex(ValueError, "FIPS"):
            server.platform_settings()
        self.assertFalse(self.operations)
        self.assertEqual(self.sshd.read_bytes(), self.initial)

    def test_alma_check_and_deploy(self):
        self.alma()
        with patch.object(server.shutil, "which", side_effect=lambda name: "/usr/sbin/" + name):
            self.args.check = True
            self.assertIsNone(server.deploy(self.args, *server.platform_settings()))
            self.assertFalse(any(cmd[0] in ("restorecon", "matchpathcon", "useradd")
                                 for cmd in self.operations))
            self.assertFalse(self.reloads or self.authorized.exists())
            self.args.check = False
            uri = server.deploy(self.args, *server.platform_settings())
            self.assertEqual(server.deploy(self.args, *server.platform_settings()), uri)
        self.assertEqual(self.reloads, 1)
        self.assertTrue(all(op[-1] == "sshd.service" for op in self.operations if op[0] == "systemctl"))
        reload_index = self.operations.index(("systemctl", "reload", "sshd.service"))
        self.assertLess(self.operations.index(("restorecon", str(self.sshd))), reload_index)
        self.assertLess(self.operations.index(("matchpathcon", "-V", str(self.sshd))), reload_index)
        self.assertIn(("restorecon", str(self.authorized)), self.operations)
        self.assertIn(("matchpathcon", "-V", str(self.authorized)), self.operations)
        self.assertEqual(self.sshd.read_bytes().count(server.START.encode()), 1)
        self.assertEqual(len(list(self.root.glob("sshd_config.fscc-backup-*"))), 1)

    def test_alma_rollback_restores_context_before_reload(self):
        self.alma()
        self.reject_reload = True
        with patch.object(server.shutil, "which", return_value="available"):
            with self.assertRaisesRegex(RuntimeError, "simulated"):
                server.deploy(self.args, *server.platform_settings())
        self.assertEqual(self.reloads, 2)
        relevant = [op for op in self.operations if op[0] == "restorecon" or op[:2] == ("systemctl", "reload")]
        self.assertEqual(relevant, [("restorecon", str(self.sshd)), ("systemctl", "reload", "sshd.service")] * 2)
        self.assertEqual(self.sshd.read_bytes(), self.initial)
        self.assertFalse(self.authorized.exists())

    def test_older_openssh_key_setting_is_checked(self):
        self.sshd.write_bytes(server.candidate(self.initial))
        values = server.effective(self.sshd, "127.0.0.1")
        values["pubkeyacceptedkeytypes"] = values.pop("pubkeyacceptedalgorithms", ["ssh-ed25519"])
        server.validate(values)
        values["pubkeyacceptedkeytypes"] = ["rsa-sha2-512"]
        with self.assertRaisesRegex(ValueError, "Ed25519"):
            server.validate(values)

    def test_deploy_and_repair(self):
        uri = server.deploy(self.args)
        self.assertTrue(uri.startswith("fscc+ssh://fsccproxy@203.0.113.8:2222?hostkey="))
        self.assertTrue(self.sshd.read_bytes().startswith(self.initial))
        self.assertEqual(self.authorized.stat().st_mode & 0o777, 0o644)
        self.assertIn('permitopen="api.anthropic.com:443"', self.authorized.read_text())
        self.assertNotIn("PRIVATE", uri + self.authorized.read_text())
        admin = server.run(server.SSHD, "-T", "-f", self.sshd, "-C", "user=root,host=localhost,addr=127.0.0.1")
        self.assertNotIn("maxsessions 0\n", admin)
        self.assertNotIn(str(self.authorized), admin)
        self.authorized.chmod(0o600)
        self.assertEqual(server.deploy(self.args), uri)
        self.assertEqual(self.authorized.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.reloads, 1)
        self.assertEqual(self.sshd.read_text().count(server.START), 1)
        self.args.port = 443
        self.args.host = "2001:db8::1"
        self.assertIn("@[2001:db8::1]:443?", server.deploy(self.args))

    @unittest.skipUnless(sys.platform == "darwin", "Mac-only import test")
    def test_import_on_mac(self):
        uri = server.deploy(self.args)
        home = self.root / "home"
        home.mkdir()
        binary = PROJECT / "target/release/fscc"
        env = {"HOME": str(home), "PATH": "/usr/bin:/bin"}
        subprocess.run([str(binary), "add", "demo", "--stdin"], input=uri + "\n",
                       universal_newlines=True, env=env, check=True, timeout=5)
        self.assertEqual(subprocess.check_output([str(binary), "list"], env=env,
                                                 universal_newlines=True).strip(), "demo")

    def run_cli(self, flags, answers, interactive):
        stdin = io.StringIO(answers)
        stdin.isatty = lambda: interactive
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(server.sys, "argv", ["fscc", "server", "deploy"] + flags), \
                patch("sys.stdin", stdin), patch("sys.stdout", stdout), \
                patch("sys.stderr", stderr), \
                patch.object(server, "deploy_as_root", server.deploy):
            server.main()
        return stdout.getvalue(), stderr.getvalue()

    def test_language_affects_prompts_but_not_import_uri(self):
        os.environ["SSH_CONNECTION"] = "192.0.2.2 50123 203.0.113.8 2222"
        answers = "\n\n" + self.key.with_suffix(".pub").read_text()
        uris = []
        for flags in ([], ["--lang", "en"], ["--lang", "zh"]):
            with self.subTest(flags=flags):
                stdout, preflight = self.run_cli(flags + ["--check"], answers, True)
                self.assertEqual(stdout, "")
                uri, success = self.run_cli(flags, answers, True)
                self.assertRegex(uri, r"^fscc\+ssh://fsccproxy@203\.0\.113\.8:2222\?hostkey=[\w-]{68}\n\Z")
                uris.append(uri)
                for messages in (preflight, success):
                    self.assertIn("[203.0.113.8]", messages)
                    self.assertIn("[2222]", messages)
                    self.assertIn("ssh-ed25519", messages)
                    if "zh" in flags:
                        self.assertIn("端口", messages)
                        self.assertIn("公钥", messages)
                    else:
                        self.assertNotRegex(messages, r"[^\x00-\x7f]|\*")
                        self.assertRegex(messages, r"(?i)\bIP\b")
                        self.assertRegex(messages, r"(?i)\bport\b")
                        self.assertRegex(messages, r"(?i)public key")
                if "zh" not in flags:
                    self.assertRegex(preflight, r"(?i)check|preflight|validat")
                    self.assertIn("fscc doctor", success)
        self.assertEqual(len(set(uris)), 1)

    def test_show_only_prints_a_configured_node(self):
        with patch.object(server.sys, "argv", ["fscc", "server", "show", "--host", self.args.host]):
            args = server.parse_args()
        with self.assertRaisesRegex(ValueError, "fscc server deploy"):
            server.show(args, "sshd.service")
        self.assertFalse(self.operations or self.account or self.authorized.exists())
        uri = server.deploy(self.args)
        self.operations.clear()
        self.assertEqual(server.show(args, "sshd.service"), uri)
        self.assertTrue(all(op[0] in (server.SSHD, "/usr/bin/ssh-keygen") or
                            op[:2] == ("systemctl", "is-active") for op in self.operations))
        self.authorized.write_bytes(b"")
        with self.assertRaises(ValueError):
            server.show(args, "sshd.service")

    def test_interactive_ssh_defaults_and_nat_override(self):
        os.environ["SSH_CONNECTION"] = "192.0.2.2 50123 10.0.0.7 2222"
        pub = self.key.with_suffix(".pub").read_text()
        uri, messages = self.run_cli([], "\n\n" + pub, True)
        self.assertIn("[10.0.0.7]", messages)
        self.assertIn("[2222]", messages)
        self.assertIn("ssh-ed25519", messages)
        self.assertIn("@10.0.0.7:2222?", uri)
        uri, _ = self.run_cli([], "203.0.113.8\n443\n" + pub, True)
        self.assertIn("@203.0.113.8:443?", uri)
        self.assertEqual(len(uri.splitlines()), 1)

    def test_interactive_without_ssh_or_with_explicit_flags(self):
        pub = self.key.with_suffix(".pub").read_text()
        uri, messages = self.run_cli([], "203.0.113.8\n\n" + pub, True)
        self.assertIn("[2222]", messages)
        self.assertIn("@203.0.113.8:2222?", uri)
        uri, _ = self.run_cli(["--host", "203.0.113.9", "--port", "2200", "--key-file",
                               str(self.key.with_suffix(".pub"))], "", True)
        self.assertIn("@203.0.113.9:2200?", uri)

    def test_machine_input_and_stdout(self):
        os.environ["SSH_CONNECTION"] = "192.0.2.2 50123 203.0.113.13 2022"
        pub = self.key.with_suffix(".pub").read_text()
        stdout, _ = self.run_cli(["--key-file", "-", "--check"], pub, False)
        self.assertEqual(stdout, "")
        self.assertFalse(self.account or self.authorized.exists())
        stdout, _ = self.run_cli(["--key-file", "-"], pub, False)
        self.assertRegex(stdout, r"^fscc\+ssh://fsccproxy@203\.0\.113\.13:2022\?hostkey=[\w-]{68}\n\Z")

    def test_check_mode_and_malformed_block(self):
        self.args.check = True
        self.assertIsNone(server.deploy(self.args))
        self.assertEqual(self.sshd.read_bytes(), self.initial)
        self.assertFalse(self.account or self.authorized.exists() or self.reloads)
        for partial in [server.START, server.END, server.START + "\n" + server.END + "\nOther"]:
            with self.assertRaises(ValueError):
                server.candidate(partial.encode())

    def test_rollback(self):
        self.reject_reload = True
        with self.assertRaisesRegex(RuntimeError, "simulated"):
            server.deploy(self.args)
        self.assertEqual(self.sshd.read_bytes(), self.initial)
        self.assertFalse(self.authorized.exists())
        self.assertEqual(self.reloads, 2)
        self.assertTrue(server.deploy(self.args))

    def test_key_replacement_is_explicit(self):
        uri = server.deploy(self.args)
        old = self.authorized.read_bytes()
        replacement = self.root / "next"
        server.run("/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", replacement)
        self.args.key_file = replacement.with_suffix(".pub")
        with self.assertRaises(ValueError):
            server.deploy(self.args)
        self.assertEqual(self.authorized.read_bytes(), old)
        self.args.replace_key = True
        self.assertEqual(server.deploy(self.args), uri)
        self.assertNotEqual(self.authorized.read_bytes(), old)

    def test_other_match_cannot_weaken_policy(self):
        original = self.initial + b"\nMatch User fsccproxy\n    AllowTcpForwarding yes\n"
        self.sshd.write_bytes(original)
        with self.assertRaisesRegex(ValueError, "AllowTcpForwarding"):
            server.deploy(self.args)
        self.assertEqual(self.sshd.read_bytes(), original)
        self.assertFalse(self.authorized.exists() or self.account or self.reloads)


if __name__ == "__main__":
    unittest.main()
