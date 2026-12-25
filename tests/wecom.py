"""Test the WeCom notifier offline. Never contact a real webhook."""
import contextlib
import getpass
import importlib.util
import io
import json
from pathlib import Path
import ssl
import unittest
from unittest.mock import patch
import warnings

SPEC = importlib.util.spec_from_file_location("server", Path(__file__).resolve().parents[1] / "deploy-server.py")
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)
KEY = "dummy-test-key-no-secret"
PREFIX = "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key="
PIN = "A" * 68
URI = "fscc+ssh://fsccproxy@203.0.113.7:22?hostkey=" + PIN


class WeComTest(unittest.TestCase):
    def setUp(self):
        # Patch the connection constructor in every case, even for input errors.
        mock = patch.object(server.http.client, "HTTPSConnection")
        self.https = mock.start()
        self.addCleanup(mock.stop)
        self.conn = self.https.return_value
        self.response = self.conn.getresponse.return_value
        self.response.status = 200
        self.response.read.return_value = b'{"errcode":0,"errmsg":"ok"}'
        tty = patch("sys.stdin", io.StringIO())
        tty.start().isatty = lambda: True
        self.addCleanup(tty.stop)
        password = patch.object(server.getpass, "getpass", return_value=PREFIX + KEY)
        self.prompt = password.start()
        self.addCleanup(password.stop)

    def test_only_standard_robot_url_or_bare_key(self):
        for value in (KEY, PREFIX + KEY, " " + PREFIX + KEY + "\n"):
            self.prompt.return_value = value
            self.assertEqual(server.read_wecom_key(), KEY)
        for value in ("", "short", PREFIX, PREFIX.replace("https:", "http:") + KEY,
                      PREFIX.replace(".com/", ".com.example.org/") + KEY,
                      PREFIX + KEY + "#x", PREFIX + KEY + "&next=x", KEY + "\r\nX: y",
                      PREFIX.replace("send", "upload_media") + KEY):
            self.prompt.return_value = value
            with self.assertRaises(server.WeComError) as error:
                server.read_wecom_key()
            self.assertNotIn(KEY, str(error.exception))
        self.https.assert_not_called()

    def test_post_is_one_plain_text_message_with_verified_tls(self):
        server.send_wecom(KEY, URI)
        args, kwargs = self.https.call_args
        self.assertEqual(args, ("qyapi.weixin.qq.com",))
        self.assertTrue(0 < kwargs["timeout"] <= 15)
        self.assertTrue(kwargs["context"].check_hostname)
        self.assertEqual(kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        args, kwargs = self.conn.request.call_args
        self.assertEqual(args, ("POST", "/cgi-bin/webhook/send?key=" + KEY))
        self.assertEqual(json.loads(kwargs["body"]), {"msgtype": "text", "text": {"content": URI}})
        self.assertTrue(kwargs["headers"]["Content-Type"].startswith("application/json"))
        self.response.read.assert_called_once_with(16385)
        self.conn.close.assert_called_once_with()

    def failed_delivery(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as stopped:
            server.notify_wecom(URI, False)
        self.assertEqual(stopped.exception.code, 3)
        text = stderr.getvalue()
        for secret in (KEY, PREFIX, PIN, URI):
            self.assertNotIn(secret, text)
        self.assertIn("fscc server show --wecom", text)
        return text

    def test_non_terminal_and_getpass_fallback_do_not_send(self):
        with patch("sys.stdin", io.StringIO()):
            self.failed_delivery()
        self.prompt.assert_not_called()

        def fallback(prompt):
            warnings.warn("cannot disable echo", getpass.GetPassWarning)
            self.fail("Refuse input before getpass falls back")

        self.prompt.side_effect = fallback
        self.failed_delivery()
        self.https.assert_not_called()

    def test_reject_redirects_and_redact_failed_responses_and_exceptions(self):
        for status, body in [(302, b""), (500, b""), (200, b"x" * 16385),
                             (200, b'{"errcode":false}'), (200, b"null"),
                             (200, b'{"errcode":"0"}'), (200, b"bad json")]:
            self.response.status = status
            self.response.read.return_value = body
            self.failed_delivery()
        self.response.read.return_value = json.dumps({"errcode": 93000, "errmsg": PREFIX + KEY}).encode()
        self.assertIn("93000", self.failed_delivery())
        for error in (OSError(PREFIX + KEY), TimeoutError(PREFIX + KEY), ssl.SSLError(PREFIX + KEY)):
            self.conn.request.side_effect = error
            self.failed_delivery()
        self.assertEqual(self.conn.request.call_count, 11)
        self.assertEqual(self.conn.close.call_count, 11)

    def test_accidental_webhook_argument_is_never_repeated_by_argparse(self):
        for flags in [["--wecom", PREFIX + KEY], ["--wecom-uri=" + KEY], ["--wecom", KEY]]:
            output = io.StringIO()
            with patch("sys.argv", ["fscc", "server", "show"] + flags), \
                    contextlib.redirect_stderr(output), self.assertRaises(SystemExit) as caught:
                server.parse_args()
            self.assertEqual(caught.exception.code, 2)
            self.assertNotIn(KEY, output.getvalue())
        self.https.assert_not_called()


if __name__ == "__main__":
    unittest.main()
