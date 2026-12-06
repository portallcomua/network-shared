import threading
import unittest
from pairing_gate import PairingGate


class PairingGateTests(unittest.TestCase):
    def test_approval_persists_trust(self):
        gate = PairingGate()
        gate._trusted.clear()
        gate._save()
        result = []
        def waiter():
            item = None
            while item is None:
                item = gate.next_request()
            result.append(item["address"])
            gate.approve(item["address"], True)
        thread = threading.Thread(target=waiter)
        thread.start()
        # Exercise middleware request without a real socket.
        captured = {}
        def start_response(status, headers):
            captured["status"] = status
        def app(environ, start_response):
            start_response("200 OK", [])
            return [b"ok"]
        wrapped = gate.middleware(app)
        output = wrapped({"REMOTE_ADDR": "192.0.2.44"}, start_response)
        thread.join(2)
        self.assertEqual(output, [b"ok"])
        self.assertIn("192.0.2.44", gate.trusted_addresses())
        gate.revoke("192.0.2.44")

    def test_loopback_bypasses_pairing(self):
        gate = PairingGate()
        called = []
        def app(environ, start_response):
            called.append(True)
            return [b"ok"]
        self.assertEqual(gate.middleware(app)({"REMOTE_ADDR":"127.0.0.1"}, lambda *_:None), [b"ok"])
        self.assertTrue(called)


if __name__ == "__main__":
    unittest.main()
