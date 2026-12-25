"""Synthetic ZIP CLI tests. Never use a real VPS or Webhook."""
import base64
import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import struct
import unittest
from urllib.parse import urlsplit
import zlib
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
            self.assertEqual(set(files), {"fscc.txt", "shadowsocks.json", "surge.conf",
                                          "shadowrocket.txt", "shadowrocket.png"})
            self.assertEqual(files["fscc.txt"], (URI + "\n").encode())
            self.assertEqual(json.loads(files["shadowsocks.json"]),
                             dict(server=HOST, server_port=18443, password=CONFIG["password"],
                                  method=server.SS_METHOD, local_address="127.0.0.1", local_port=1080,
                                  mode="tcp_and_udp"))
            self.assertEqual(files["surge.conf"].decode(),
                             "[Proxy]\n" + server.ss_output(HOST, CONFIG) + "\n\n[Rule]\nFINAL,FSCC-SS\n")
        self.ss_install.assert_not_called()

    def test_shadowrocket_link_round_trips_the_inner_base64_key(self):
        password = base64.b64encode(b"\xfb\xff" * 16).decode("ascii")
        self.assertTrue(set("+/=").issubset(password))
        for host, port in (("203.0.113.1", 8388), ("2001:db8:abce:ffff:affe:dbab:eeee:ffff", 65535)):
            config = server.ss_config(host, port, password)
            files = server.client_files(URI, host, config)
            text = files["shadowrocket.txt"].decode("ascii")
            self.assertRegex(text, r"\Ass://[A-Za-z0-9_-]+@[^ \n]+#FSCC-SS\n\Z")
            parsed = urlsplit(text[:-1])
            self.assertEqual((parsed.hostname, parsed.port), (host, port))
            credentials = base64.urlsafe_b64decode(parsed.username + "===")
            self.assertEqual(credentials.decode("ascii"), "2022-blake3-aes-256-gcm:" + password)
            self.assertIn("%3D@", server.ss_output(host, config, uri=True))
            self.assertNotEqual(text[:-1], server.ss_output(host, config, uri=True))

    def test_png_matches_reference_symbols(self):
        # Compare the unscaled PNG modules with independent python-qrcode 7.4.2
        # byte-mode symbols (version 9, level M, mask 2) without a CI dependency.
        password = base64.b64encode(b"\xfb\xff" * 16).decode("ascii")
        samples = [
            ("203.0.113.1", "96e729e26ba0d6648e7cef593093e3953d23f1d16c75871e090aafc6637cf5a9"),
            ("2001:db8:abce:ffff:affe:dbab:eeee:ffff", "d084f9de750a913c31362b247db735480bbcc8ad8bf04462e2b7c9b615616b73"),
        ]
        for host, expected in samples:
            png = server.client_files(URI, host, server.ss_config(host, 65535, password))["shadowrocket.png"]
            self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")
            self.assertEqual(struct.unpack(">II", png[16:24]), (610, 610))
            size = int.from_bytes(png[33:37], "big")
            self.assertEqual(png[37:41], b"IDAT")
            raw = zlib.decompress(png[41:41 + size])
            self.assertEqual(len(raw), 611 * 610)
            points = range(45, 570, 10)
            bits = bytes(raw[y * 611 + 1 + x] == 0 for y in points for x in points)
            self.assertEqual(hashlib.sha256(bits).hexdigest(), expected)
        with self.assertRaises(ValueError):
            server.qr_png(b"x" * 181)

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
