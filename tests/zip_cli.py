"""Synthetic ZIP CLI tests. Never use a real VPS or Webhook."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("deployment", Path(__file__).resolve().parents[1] / "deploy-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
HOST = "203.0.113.8"
URI = "fscc+ssh://fsccproxy@" + HOST + ":2222?hostkey=TEST"
CONFIG = server.ss_config(HOST, 18443, "test-not-a-real-key")
PREVIOUS = ({"host": HOST, "port": 18443}, CONFIG, None)


class ZipCli(unittest.TestCase):
    def setUp(self):
        for method in ("notify_wecom_zip", "notify_wecom", "ss_install", "ss_load", "show"):
            p = patch.object(server, method)
            self.addCleanup(p.stop)
            setattr(self, method, p.start())
        self.show.return_value = URI
        self.ss_load.return_value = PREVIOUS

    def parse(self, *args):
        with patch("sys.argv", ["fscc", "server"] + list(args)):
            return server.parse_args()

    def test_exclusive_mode_and_never_echo_secrets(self):
        for flags in (["show", "--wecom"], ["show", "--wecom-uri"], ["deploy", "--ssh-only"],
                      ["deploy", "--wecom-surge"], ["deploy", "--check"], ["ss", "show", "--uri"],
                      ["ss", "deploy", "--surge"], ["ss", "show", "--wecom"], ["ss", "deploy", "--check"],
                      ["ss", "status"], ["ss", "rotate", "--yes"], ["ss", "uninstall", "--yes"],
                      ["show", "--zip-password", "mock-secret"], ["deploy", "--webhook=mock-secret"]):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()) as output, \
                    self.assertRaises(SystemExit) as caught:
                self.parse(*flags, "--wecom-zip")
            self.assertEqual(caught.exception.code, 2)
            self.assertNotIn("mock-secret", output.getvalue())
        for args in (["show", "--wecom-zip=mock-secret"], ["ss", "deploy", "--wecom-zip", "mock-secret"]):
            with contextlib.redirect_stderr(io.StringIO()) as output, self.assertRaises(SystemExit):
                self.parse(*args)
            self.assertNotIn("mock-secret", output.getvalue())

    def test_exports_only_client_fields_and_ssh_pin(self):
        for prefix in (["show"], ["ss", "show"]):
            args = self.parse(*prefix, "--port", "2222", "--wecom-zip")
            files = server.existing_bundle(args, "sshd.service", False)
            self.assertEqual((args.host, args.port), (HOST, 2222))
            self.assertEqual(set(files), {"fscc.txt", "shadowsocks.json", "surge.conf"})
            self.assertEqual(files["fscc.txt"], (URI + "\n").encode())
            self.assertEqual(json.loads(files["shadowsocks.json"]),
                             dict(server=HOST, server_port=18443, password=CONFIG["password"],
                                  method=server.SS_METHOD, local_address="127.0.0.1", local_port=1080,
                                  mode="tcp_and_udp"))
            self.assertEqual(files["surge.conf"].decode(),
                             "[Proxy]\n" + server.ss_output(HOST, CONFIG) + "\n\n[Rule]\nFINAL,FSCC-SS\n")
        self.ss_install.assert_not_called()

    def test_missing_deployments_never_trigger_an_incomplete_bundle(self):
        self.ss_load.return_value = None
        args = self.parse("show", "--wecom-zip")
        with self.assertRaisesRegex(ValueError, "Shadowsocks"):
            server.existing_bundle(args, "sshd.service", False)
        self.show.assert_not_called()
        self.show.side_effect = ValueError("missing SSH")
        args = self.parse("ss", "deploy", "--wecom-zip")
        with self.assertRaisesRegex(ValueError, "missing SSH"):
            server.existing_bundle(args, "sshd.service", False)
        self.ss_install.assert_not_called()

    def test_first_ss_deploy_matches_verified_ssh_address(self):
        self.ss_load.side_effect = [None, PREVIOUS]
        args = self.parse("ss", "deploy", "--ss-port", "18443", "--wecom-zip")
        result = server.existing_bundle(args, "sshd.service", False)
        self.assertEqual(args.host, HOST)
        self.ss_install.assert_called_once_with(args, False, None)
        self.assertEqual(result["fscc.txt"], (URI + "\n").encode())

    def test_zip_modes_do_not_print_or_send_plaintext(self):
        for action in (["deploy"], ["show"], ["ss", "deploy"], ["ss", "show"]):
            self.notify_wecom_zip.reset_mock()
            files = server.client_files(URI, HOST, CONFIG)
            with patch("sys.argv", ["fscc", "server"] + action + ["--wecom-zip"]), \
                    patch.object(server, "deploy_as_root", return_value=files), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                server.main()
            self.notify_wecom_zip.assert_called_once_with(files)
            self.assertEqual(output.getvalue(), "")
        self.notify_wecom.assert_not_called()

    def test_partial_deployment_never_sends_or_prints_the_ssh_uri(self):
        def partial(args):
            args.ss_failed = True
            return URI

        with patch("sys.argv", ["fscc", "server", "deploy", "--wecom-zip"]), \
                patch.object(server, "deploy_as_root", side_effect=partial), \
                contextlib.redirect_stdout(io.StringIO()) as output, \
                self.assertRaises(SystemExit) as caught:
            server.main()
        self.assertEqual(caught.exception.code, 4)
        self.assertEqual(output.getvalue(), "")
        self.notify_wecom.assert_not_called()
        self.notify_wecom_zip.assert_not_called()


if __name__ == "__main__":
    unittest.main()
