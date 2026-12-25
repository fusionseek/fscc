"""CLI contract and notification tests. No server, network or credentials needed."""
import contextlib
import importlib.util
import io
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("deployment", Path(__file__).resolve().parents[1] / "deploy-server.py")
server = importlib.util.module_from_spec(spec)
spec.loader.exec_module(server)
URI = "fscc+ssh://fsccproxy@203.0.113.1:22?hostkey=PUBLIC"
PASSWORD = "fake+ss/password="
SURGE = server.ss_output("203.0.113.1", server.ss_config("203.0.113.1", 8388, PASSWORD))
ROBOT = "example-robot-key"


class CliTest(unittest.TestCase):
    def setUp(self):
        root = patch.object(server, "deploy_as_root", side_effect=self.deploy)
        self.root = root.start()
        self.addCleanup(root.stop)
        prompt = patch.object(server, "read_wecom_key", return_value=ROBOT)
        self.prompt = prompt.start()
        self.addCleanup(prompt.stop)
        message = patch.object(server, "send_wecom")
        self.send = message.start()
        self.addCleanup(message.stop)
        self.failure = False

    def deploy(self, args):
        if args.check:
            return None
        if args.action == "ss":
            return SURGE
        if args.action == "deploy" and not args.ssh_only:
            if self.failure:
                args.ss_failed = True
            else:
                args.surge_line = SURGE
        return URI

    def cli(self, *args, exit_code=0):
        out, err = io.StringIO(), io.StringIO()
        with patch("sys.argv", ["fscc", "server"] + list(args)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if exit_code:
                with self.assertRaises(SystemExit) as stopped:
                    server.main()
                self.assertEqual(stopped.exception.code, exit_code)
            else:
                server.main()
        self.assertNotIn(PASSWORD, err.getvalue())
        self.assertNotIn(ROBOT, out.getvalue() + err.getvalue())
        self.error = err.getvalue()
        return out.getvalue()

    def test_combined_default_single_uri_and_ssh_only_opt_out(self):
        self.assertEqual(self.cli("deploy"), URI + "\n")
        self.assertIn("ss show --surge", self.error)
        self.assertEqual(self.cli("deploy", "--ssh-only"), URI + "\n")
        self.assertNotIn("ss show", self.error)
        with patch("sys.argv", ["deploy-server.py", "--check"]):
            self.assertTrue(server.parse_args().ssh_only)
        self.assertEqual(self.cli("ss", "show", "--surge"), SURGE + "\n")
        self.assertEqual(self.cli("ss", "deploy", "--check"), "")
        self.prompt.assert_not_called()
        self.send.assert_not_called()

    def test_standalone_delivery_never_prints_password(self):
        for action in ("deploy", "show"):
            for flag in ("--wecom-surge", "--wecom"):
                self.send.reset_mock()
                self.assertEqual(self.cli("ss", action, flag), "")
                self.send.assert_called_once_with(ROBOT, SURGE)
                self.assertIn("PASSWORD", self.error)

    def test_combined_sends_only_selected_field(self):
        for flag, expected in (("--wecom", "PUBLIC"), ("--wecom-uri", URI), ("--wecom-surge", SURGE)):
            self.send.reset_mock()
            self.assertEqual(self.cli("deploy", flag), URI + "\n")
            self.send.assert_called_once_with(ROBOT, expected)

    def test_partial_failure_keeps_ssh_and_skips_notification(self):
        self.failure = True
        self.assertEqual(self.cli("deploy", "--wecom-surge", exit_code=4), URI + "\n")
        self.prompt.assert_not_called()
        self.send.assert_not_called()

    def test_webhook_failure_shows_retry_only(self):
        self.send.side_effect = OSError(SURGE + ROBOT)
        self.assertEqual(self.cli("ss", "deploy", "--wecom-surge", exit_code=3), "")
        self.assertIn("fscc server ss show --wecom-surge", self.error)
        self.assertEqual(self.cli("deploy", "--wecom-surge", exit_code=3), URI + "\n")
        self.assertIn("fscc server ss show --wecom-surge", self.error)

    def test_invalid_combinations_are_rejected_before_deployment(self):
        for args in (["deploy", "--ssh-only", "--wecom-surge"], ["deploy", "--ssh-only", "--ss-port", "1234"],
                     ["deploy", "--wecom", "--wecom-surge"], ["deploy", "--ss-port", "65536"],
                     ["ss", "deploy", "--ss-port", "22"], ["ss", "deploy", "--check", "--wecom"],
                     ["ss", "show", "--uri", "--wecom-surge"], ["ss", "rotate"], ["ss", "uninstall"], ["ss"],
                     ["ss", "show", "--wecom-surge", ROBOT], ["deploy", "--wecom-surge=" + ROBOT]):
            self.assertEqual(self.cli(*args, exit_code=2), "")
        self.root.assert_not_called()
        self.prompt.assert_not_called()
        self.send.assert_not_called()


if __name__ == "__main__":
    unittest.main()
