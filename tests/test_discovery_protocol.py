import unittest

from discovery_protocol import normalize_discovery_peer


class DiscoveryProtocolTests(unittest.TestCase):
    def message(self, **overrides):
        data = {
            "app": "network-shared",
            "id": "device-123",
            "group_id": "11111111-1111-4111-8111-111111111111",
            "name": "Office PC",
            "ip": "203.0.113.55",
            "port": 8080,
            "sharing": True,
            "auth_required": True,
            "share": "Shared",
            "version": "2.5.1",
        }
        data.update(overrides)
        return data

    def test_accepts_peer_with_active_share_and_uses_packet_source_ip(self):
        peer = normalize_discovery_peer(
            self.message(), ("192.168.1.20", 37020), "local-device", now=123.5
        )
        self.assertEqual(peer["ip"], "192.168.1.20")
        self.assertTrue(peer["sharing"])
        self.assertEqual(peer["share"], "Shared")
        self.assertEqual(peer["last_seen"], 123.5)
        self.assertEqual(peer["group_id"], "11111111-1111-4111-8111-111111111111")

    def test_discovers_running_app_before_share_is_opened(self):
        peer = normalize_discovery_peer(
            self.message(sharing=False, share=""), ("10.0.0.4", 37020), "local-device"
        )
        self.assertIsNotNone(peer)
        self.assertFalse(peer["sharing"])
        self.assertEqual(peer["share"], "")

    def test_invalid_group_id_is_not_trusted(self):
        peer = normalize_discovery_peer(
            self.message(group_id="../other"), ("192.168.1.20", 37020), "local-device"
        )
        self.assertEqual(peer["group_id"], "")

    def test_ignores_other_apps(self):
        self.assertIsNone(normalize_discovery_peer(
            self.message(app="other"), ("192.168.1.20", 37020), "local-device"
        ))

    def test_ignores_self(self):
        self.assertIsNone(normalize_discovery_peer(
            self.message(id="local-device"), ("192.168.1.20", 37020), "local-device"
        ))

    def test_rejects_invalid_or_out_of_range_ports(self):
        for port in (None, True, "bad", 80, 8100, 65535):
            with self.subTest(port=port):
                self.assertIsNone(normalize_discovery_peer(
                    self.message(port=port), ("192.168.1.20", 37020), "local-device"
                ))

    def test_rejects_invalid_source_address(self):
        self.assertIsNone(normalize_discovery_peer(
            self.message(), ("not-an-ip", 37020), "local-device"
        ))

    def test_untrusted_payload_ip_is_never_used(self):
        peer = normalize_discovery_peer(
            self.message(ip="127.0.0.1"), ("192.168.1.20", 37020), "local-device"
        )
        self.assertEqual(peer["ip"], "192.168.1.20")


if __name__ == "__main__":
    unittest.main()
