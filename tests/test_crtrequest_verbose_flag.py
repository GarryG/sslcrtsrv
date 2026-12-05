"""Tests for crtrequest.py's --verbose/-v flag - added so the console is
errors-only by default (crtrequest.log/syslog keep full detail regardless,
via common/logging_utils.py's setup_tool_logging() console_level parameter -
see tests/test_logging_utils.py for that part), with --verbose restoring the
full step-by-step console output crtrequest.py always showed before.

Run with:
    python3 -m unittest discover -s tests -v
from the repository root (with the project installed, or PYTHONPATH=src set).
"""
import unittest
from unittest import mock

from sslcrtsrv.crtrequest import parse_arguments


class TestVerboseFlag(unittest.TestCase):
    def test_defaults_to_false(self):
        with mock.patch("sys.argv", ["crtrequest.py"]):
            args = parse_arguments()
        self.assertFalse(args.verbose)

    def test_long_form_sets_it(self):
        with mock.patch("sys.argv", ["crtrequest.py", "--verbose"]):
            args = parse_arguments()
        self.assertTrue(args.verbose)

    def test_short_form_sets_it(self):
        with mock.patch("sys.argv", ["crtrequest.py", "-v"]):
            args = parse_arguments()
        self.assertTrue(args.verbose)


class TestAdmintuiBridgePassesVerbose(unittest.TestCase):
    """admintui's live progress modals shell out to crtrequest.py and depend
    on seeing its full output - they must always pass --verbose now that
    crtrequest.py's own console default is errors-only, or they'd go nearly
    silent. See admintui/actions/crtrequest_bridge.py's docstrings."""

    def _captured_cmd(self, coro_factory):
        captured = {}

        async def fake_stream(cmd, on_line=None):
            captured["cmd"] = cmd
            return True, ""

        with mock.patch("sslcrtsrv.admintui.actions.crtrequest_bridge._stream_crtrequest_command",
                         side_effect=fake_stream):
            import asyncio
            asyncio.run(coro_factory())
        return captured["cmd"]

    def test_stream_crtrequest_includes_verbose(self):
        from sslcrtsrv.admintui.actions.crtrequest_bridge import stream_crtrequest
        cmd = self._captured_cmd(lambda: stream_crtrequest("example.com"))
        self.assertIn("--verbose", cmd)

    def test_stream_check_dns_includes_verbose(self):
        from sslcrtsrv.admintui.actions.crtrequest_bridge import stream_check_dns
        cmd = self._captured_cmd(lambda: stream_check_dns("example.com"))
        self.assertIn("--verbose", cmd)


if __name__ == "__main__":
    unittest.main()
