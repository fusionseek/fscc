"""Offline tests for encrypted ZIP delivery. No robot, credentials or archive tools needed."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import socket
import ssl
import unittest
from unittest.mock import Mock, call, patch
import warnings

SPEC = importlib.util.spec_from_file_location("server", Path(__file__).resolve().parents[1] / "deploy-server.py")
server = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(server)

KEY = "dummy-zip-webhook-key"
PASSWORD = "dummy-archive-password"
MEDIA = "dummy-uploaded-media-id"
FILES = {"node.txt": b"private-node-data", "surge.txt": b"private-proxy-data"}
BLOB = b"PK\x03\x04\x00\xff\r\ndummy-ciphertext\x00"
UPLOAD = "/cgi-bin/webhook/upload_media?key=" + KEY + "&type=file"
SEND = "/cgi-bin/webhook/send?key=" + KEY
LEAK = "untrusted-api-message " + KEY + " " + PASSWORD + " " + MEDIA


class WeComZipTest(unittest.TestCase):
    def setUp(self):
        def replace(target, attribute, **kwargs):
            p = patch.object(target, attribute, **kwargs)
            self.addCleanup(p.stop)
            return p.start()

        # Guard against accidental real connections even if the HTTP helper changes.
        deny = AssertionError("network access is forbidden in this test")
        replace(socket, "create_connection", side_effect=deny)
        replace(socket, "getaddrinfo", side_effect=deny)
        self.https = replace(server.http.client, "HTTPSConnection")
        self.real_password_prompt = server.read_zip_password
        self.steps = Mock()
        for name, value in (("read_zip_password", PASSWORD), ("encrypted_zip", BLOB),
                            ("read_wecom_key", KEY)):
            self.steps.attach_mock(replace(server, name, return_value=value), name)
        self.default_responses()

    def default_responses(self):
        self.https.reset_mock()
        self.connections = [Mock(), Mock()]
        self.https.side_effect = self.connections
        for conn, payload in zip(self.connections, ({"type": "file", "media_id": MEDIA}, {})):
            response = conn.getresponse.return_value
            response.status = 200
            response.read.return_value = json.dumps(dict(payload, errcode=0)).encode()

    def notify(self, requests=2, success=False):
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            if success:
                server.notify_wecom_zip(FILES)
            else:
                with self.assertRaises(SystemExit) as stopped:
                    server.notify_wecom_zip(FILES)
                self.assertEqual(stopped.exception.code, 3)
                self.assertIn("fscc server show --wecom-zip", stderr.getvalue())
                self.assertEqual("Encrypted ZIP uploaded" in stderr.getvalue(), requests == 2)
                self.assertNotIn("WeCom accepted", stderr.getvalue())
        for secret in (KEY, PASSWORD, MEDIA, "untrusted-api-message", "dummy-ciphertext",
                       "private-node-data", "private-proxy-data"):
            self.assertNotIn(secret, stdout.getvalue() + stderr.getvalue())
        self.assertEqual(self.https.call_count, requests)
        for index, conn in enumerate(self.connections):
            if index >= requests:
                conn.request.assert_not_called()
                continue
            conn.request.assert_called_once()
            conn.close.assert_called_once_with()
            args, kwargs = conn.request.call_args
            self.assertEqual(args[:2], ("POST", (UPLOAD, SEND)[index]))
            body = kwargs["body"] if "body" in kwargs else args[2]
            for secret in (KEY.encode(), PASSWORD.encode(), *FILES.values()):
                self.assertNotIn(secret, body)
            if index == 0:
                self.assertIn(BLOB, body)
            else:
                self.assertEqual(json.loads(body), {"msgtype": "file", "file": {"media_id": MEDIA}})

    def test_binary_upload_then_file_message_on_same_robot(self):
        self.notify(success=True)
        self.assertEqual(self.steps.mock_calls, [
            call.read_zip_password(), call.encrypted_zip(FILES, PASSWORD), call.read_wecom_key()
        ])
        for args, kwargs in self.https.call_args_list:
            self.assertEqual(args, ("qyapi.weixin.qq.com",))
            self.assertGreater(kwargs["timeout"], 0)
            self.assertTrue(kwargs["context"].check_hostname)
            self.assertEqual(kwargs["context"].verify_mode, ssl.CERT_REQUIRED)
        for conn in self.connections:
            conn.getresponse.return_value.read.assert_called_once_with(16385)
        upload, send = self.connections
        args, kwargs = upload.request.call_args
        headers = kwargs["headers"] if "headers" in kwargs else args[3]
        body = kwargs["body"] if "body" in kwargs else args[2]
        match = re.fullmatch(r'multipart/form-data;\s*boundary="?([^"\s;]+)"?', headers["Content-Type"])
        self.assertIsNotNone(match)
        boundary = b"--" + match.group(1).encode("ascii")
        first, rest = body.split(b"\r\n", 1)
        self.assertEqual(first, boundary)
        part, data = rest.split(b"\r\n\r\n", 1)
        self.assertEqual(data, BLOB + b"\r\n" + boundary + b"--\r\n")
        self.assertIn(b"Content-Type: application/octet-stream", part.split(b"\r\n"))
        self.assertRegex(part, rb'Content-Disposition: form-data;\s*name="media";\s*'
                               rb'filename="fscc\.zip";\s*filelength=' + str(len(BLOB)).encode()
                               + rb'(?:\r\n|$)')
        if "Content-Length" in headers:
            self.assertEqual(int(headers["Content-Length"]), len(body))
        args, kwargs = send.request.call_args
        headers = kwargs["headers"] if "headers" in kwargs else args[3]
        self.assertTrue(headers["Content-Type"].startswith("application/json"))

    def test_invalid_size_never_opens_a_connection(self):
        for size in (5, 20 * 1024 * 1024 + 1):
            with self.assertRaises(server.WeComError):
                server.send_wecom_zip(KEY, b"x" * size)
        self.https.assert_not_called()

    def test_missing_or_invalid_media_id_never_sends(self):
        for payload in ({}, {"media_id": ""}, {"media_id": None}, {"media_id": 42},
                        {"media_id": MEDIA + "\n"}, {"media_id": MEDIA, "type": "voice"}):
            with self.subTest(payload=payload):
                self.default_responses()
                response = self.connections[0].getresponse.return_value
                response.read.return_value = json.dumps(dict(payload, errcode=0)).encode()
                self.notify(requests=1)

    def test_each_stage_fails_closed_without_retries_or_secret_output(self):
        failure = json.dumps({"errcode": 93000, "errmsg": LEAK, "media_id": MEDIA}).encode()
        for stage in (0, 1):
            for status, body in ((302, b""), (503, b""), (200, b"x" * 16385),
                                 (200, b"not JSON"), (200, failure), (200, b'{"errcode":false}')):
                with self.subTest(stage=stage, status=status, size=len(body)):
                    self.default_responses()
                    response = self.connections[stage].getresponse.return_value
                    response.status, response.read.return_value = status, body
                    self.notify(requests=stage + 1)
            self.default_responses()
            self.connections[stage].request.side_effect = TimeoutError(LEAK)
            self.notify(requests=stage + 1)

    def test_cancelled_input_or_failed_encryption_never_uploads(self):
        for name, error in (("read_zip_password", EOFError(LEAK)),
                            ("encrypted_zip", RuntimeError(LEAK)),
                            ("read_wecom_key", KeyboardInterrupt())):
            with self.subTest(name=name), patch.object(server, name, side_effect=error):
                self.notify(requests=0)

    def test_zip_password_must_be_hidden_and_confirmed_before_encryption(self):
        terminal = io.StringIO()
        terminal.isatty = lambda: True

        def fallback(prompt):
            warnings.warn(LEAK, server.getpass.GetPassWarning)
            self.fail("getpass fell back to visible input")

        with patch.object(server, "read_zip_password", self.real_password_prompt), \
                patch.object(server.getpass, "getpass") as prompt:
            with patch("sys.stdin", io.StringIO()):
                self.notify(requests=0)
            prompt.assert_not_called()
            with patch("sys.stdin", terminal):
                for answers in ([""], ["  "], ["bad\x00input"], [PASSWORD, "another-password"], fallback):
                    prompt.side_effect = answers
                    self.notify(requests=0)
                self.steps.encrypted_zip.assert_not_called()
                self.steps.read_wecom_key.assert_not_called()
                prompt.side_effect = [PASSWORD, PASSWORD]
                self.notify(success=True)
                self.steps.encrypted_zip.assert_called_once_with(FILES, PASSWORD)


if __name__ == "__main__":
    unittest.main()
