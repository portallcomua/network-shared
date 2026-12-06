import unittest
import requests
from phone_portal import PhonePortal


class PhonePortalReadOnlyTests(unittest.TestCase):
    def test_read_only_hides_write_forms_and_rejects_post(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "sample.txt").write_text("hello", encoding="utf-8")
            portal = PhonePortal(folder, port_start=18170, port_end=18180, read_only=True)
            try:
                port = portal.start()
                session = requests.Session()
                response = session.get("http://127.0.0.1:{}/?t={}".format(port, portal.token), allow_redirects=False, timeout=5)
                self.assertEqual(response.status_code, 303)
                page = session.get("http://127.0.0.1:{}/".format(port), timeout=5)
                self.assertEqual(page.status_code, 200)
                self.assertNotIn("Завантажити файли з телефона", page.text)
                denied = session.post("http://127.0.0.1:{}/action".format(port), data={"op":"mkdir","path":"","name":"blocked"}, timeout=5)
                self.assertEqual(denied.status_code, 403)
                self.assertFalse(Path(folder, "blocked").exists())
            finally:
                portal.stop()


if __name__ == "__main__":
    unittest.main()
