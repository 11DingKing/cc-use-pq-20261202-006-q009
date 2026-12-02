"""从实际回环接口检查正常身份、私有文件和请求边界。"""

from http.client import HTTPConnection
from threading import Thread
from unittest.mock import patch

from channelguard import localfiles, terminal
from channelguard.types import parse
from channelguard.wire import LocalServer

from fixture import Bench


class TerminalTests(Bench):
    def setUp(self):
        super().setUp()
        self.server = LocalServer(0, self.app)
        self.worker = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.worker.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.worker.join(timeout=2)
        self.server.server_close()

    def arguments(self, ticket, *args):
        return terminal.options().parse_args(["--port", str(self.server.server_port), "--session", str(ticket), *args])

    def test_terminal_exclusive_evidence_retry_and_signout(self):
        tags = self.moved("item-one")
        session = self.path / "cashier.json"
        person = "east-clerk"
        with patch("channelguard.terminal.ask", return_value=self.passwords[person]):
            login = terminal.operate(self.arguments(session, "login", person))
            self.assertEqual(login["principal"], person)
            fresh = terminal.operate(self.arguments(session, "recheck"))
        self.assertGreater(fresh["until"], self.at)
        stored = terminal.session_file(session, self.server.server_port)
        source = self.path / "scan.json"
        localfiles.write_json(source, {"tag": tags["item-one"], "channel": "onsite"})
        target = self.path / "receipt.json"
        args = ("confirm-use", "same-cashier-request", str(source), str(target))
        receipt = terminal.operate(self.arguments(session, *args))
        self.assertTrue(receipt["accepted"])
        original = localfiles.read_json(target)
        self.assertTrue(self.app.verify(original)["valid"])
        self.assert_error("file_exists", terminal.operate, self.arguments(session, *args))
        new_target = self.path / "receipt-retry.json"
        args_again = args[:-1] + (str(new_target),)
        self.assertEqual(terminal.operate(self.arguments(session, *args_again))["receipt"], receipt["receipt"])
        self.assertEqual(localfiles.read_json(new_target), original)
        self.assertEqual(self.count("checks"), 1)
        terminal.operate(self.arguments(session, "signout"))
        self.assertFalse(session.exists())
        client = terminal.Client(self.server.server_port, stored.token)
        self.assert_error("authentication", client.call, "profile", "closed-session", {})

    def test_rejected_input_returns_structured_error_without_state_change(self):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)
        self.addCleanup(conn.close)
        conn.request("POST", "/session", b'{"principal":"east-clerk","principal":"west-clerk","password":"example"}',
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        self.assertEqual(response.status, 400)
        self.assertEqual(response.getheader("Cache-Control"), "no-store")
        self.assertEqual(parse(response.read())["error"]["code"], "json")
        self.assertEqual(self.count("sessions"), 0)
        conn.request("GET", "/call")
        response = conn.getresponse()
        self.assertEqual(response.status, 405)
        self.assertEqual(response.getheader("Allow"), "POST")
        self.assertEqual(parse(response.read())["error"]["code"], "method")
