import unittest
from unittest.mock import patch

from network_features import (
    create_privat_payment_request,
    register_network_device,
    fetch_project_license_status,
    fetch_project_offer,
)


class FakeResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code
        self.ok = 200 <= status_code < 400
        self.text = ""

    def json(self):
        return self._payload

    def raise_for_status(self):
        if not self.ok:
            raise RuntimeError("HTTP error")


class PayBoxIntegrationTests(unittest.TestCase):
    def test_offer_exposes_freemius_and_privat_configuration(self):
        payload = {
            "name": "Network Shared PRO",
            "price": "1 000 грн",
            "price_usd": 25,
            "price_uah": 1000,
            "checkout_url": "https://checkout.example/pay",
            "privat_enabled": True,
            "privat_url": "https://privat.example/pay",
            "privat_identity": "email",
            "privat_block_russian": True,
        }
        with patch("requests.get", return_value=FakeResponse(payload)) as get:
            offer = fetch_project_offer("https://uaserver.pp.ua", email="buyer@example.com")
        self.assertTrue(offer["configured"])
        self.assertEqual(offer["checkout_url"], payload["checkout_url"])
        self.assertTrue(offer["privat_enabled"])
        self.assertTrue(offer["privat_block_russian"])
        self.assertIn("service=network-shared", get.call_args.args[0])

    def test_privat_request_uses_public_pay_box_endpoint(self):
        payload = {"ok": True, "payment_url": "https://privat.example/pay", "comment": "buyer@example.com"}
        with patch("requests.post", return_value=FakeResponse(payload)) as post:
            result = create_privat_payment_request(
                "https://uaserver.pp.ua",
                email="buyer@example.com",
                identity="buyer@example.com",
                crimea="ukrainian",
            )
        self.assertTrue(result["ok"])
        self.assertTrue(post.call_args.args[0].endswith("/wp-json/upb/v1/privat/request"))
        self.assertEqual(post.call_args.kwargs["json"]["crimea"], "ukrainian")

    def test_register_device_posts_stable_ids_to_pay_box(self):
        payload = {"success": True, "allowed": True, "device_count": 2, "device_limit": 2}
        with patch("requests.post", return_value=FakeResponse(payload)) as post:
            result = register_network_device(
                "https://uaserver.pp.ua",
                "network-shared",
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
                device_name="Office PC",
                app_version="2.6.0",
                email="buyer@example.com",
            )
        self.assertTrue(result["allowed"])
        self.assertTrue(post.call_args.args[0].endswith("/wp-json/upb/v1/device/register"))
        body = post.call_args.kwargs["json"]
        self.assertEqual(body["device_id"], "11111111-1111-4111-8111-111111111111")
        self.assertEqual(body["group_id"], "22222222-2222-4222-8222-222222222222")

    def test_pro_status_supports_domain_identity(self):
        with patch("requests.get", return_value=FakeResponse({"premium": True, "state": "unlimited"})) as get:
            result = fetch_project_license_status(
                "https://uaserver.pp.ua", domain="example.com"
            )
        self.assertTrue(result["premium"])
        self.assertIn("domain=example.com", get.call_args.args[0])

    def test_pro_status_supports_email_identity(self):
        with patch("requests.get", return_value=FakeResponse({"premium": True, "state": "unlimited"})) as get:
            result = fetch_project_license_status(
                "https://uaserver.pp.ua", email="buyer@example.com"
            )
        self.assertTrue(result["premium"])
        self.assertIn("email=buyer%40example.com", get.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
