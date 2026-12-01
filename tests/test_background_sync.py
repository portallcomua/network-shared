import os
import tempfile
import unittest
from unittest.mock import patch

from background_sync import BackgroundSyncManager


class BackgroundSyncManagerTests(unittest.TestCase):
    def make_manager(self):
        with patch("background_sync.load_settings", return_value={}):
            return BackgroundSyncManager(
                get_peers=lambda: [],
                get_password=lambda _peer_id: None,
                sync_function=lambda *_args: 0,
                interval=15,
            )

    def test_clean_profiles_discards_invalid_and_duplicate_entries(self):
        with tempfile.TemporaryDirectory() as folder:
            cleaned = BackgroundSyncManager._clean_profiles([
                None,
                {},
                {"peer_id": "pc-1", "local_folder": folder},
                {"peer_id": "pc-1", "local_folder": folder},
                {"peer_id": "", "local_folder": folder},
            ])
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(cleaned[0]["peer_id"], "pc-1")
        self.assertEqual(cleaned[0]["mode"], "two-way")

    def test_add_and_remove_profile(self):
        with tempfile.TemporaryDirectory() as folder, patch("background_sync.save_setting"):
            manager = self.make_manager()
            added = manager.add_profile("pc-2", folder)
            self.assertEqual(added["peer_id"], "pc-2")
            self.assertTrue(manager.has_profile("pc-2", folder))
            self.assertEqual(manager.profiles("pc-2")[0]["remote_subfolder"], os.path.basename(folder))
            self.assertEqual(manager.remove_profiles("pc-2", folder), 1)
            self.assertFalse(manager.has_profile("pc-2", folder))

    def test_does_not_add_missing_folder(self):
        with tempfile.TemporaryDirectory() as folder, patch("background_sync.save_setting"):
            missing = os.path.join(folder, "missing")
            manager = self.make_manager()
            with self.assertRaises(ValueError):
                manager.add_profile("pc-2", missing)

    def test_rejects_invalid_windows_remote_folder_names(self):
        with tempfile.TemporaryDirectory() as folder, patch("background_sync.save_setting"):
            manager = self.make_manager()
            for name in ("../escape", "CON", "bad:name", "trailing."):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    manager.add_profile("pc-2", folder, name)

    def test_rejects_duplicate_remote_folder_names_for_same_peer(self):
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second, patch("background_sync.save_setting"):
            manager = self.make_manager()
            manager.add_profile("pc-2", first, "Documents")
            with self.assertRaises(ValueError):
                manager.add_profile("pc-2", second, "Documents")

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI is required")
    def test_peer_password_is_encrypted_and_round_trips(self):
        with tempfile.TemporaryDirectory() as folder, patch.dict(os.environ, {"APPDATA": folder}), patch("background_sync.save_setting"):
            manager = self.make_manager()
            manager.set_password("peer-private-id", "correct horse battery")
            credential_file = manager._credential_file("peer-private-id")
            self.assertTrue(credential_file.is_file())
            self.assertNotIn(b"correct horse battery", credential_file.read_bytes())
            manager._credentials.clear()
            self.assertEqual(manager.get_peer_password("peer-private-id"), "correct horse battery")

    def test_runs_sync_when_peer_and_share_are_available(self):
        calls = []
        with tempfile.TemporaryDirectory() as folder, patch("background_sync.save_setting"), patch("background_sync.load_settings", return_value={}):
            manager = BackgroundSyncManager(
                get_peers=lambda: [{"id": "pc-2", "sharing": True, "auth_required": False}],
                get_password=lambda _peer_id: None,
                sync_function=lambda *args: calls.append(args) or 3,
            )
            manager.add_profile("pc-2", folder)
            manager.run_once()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][0]["id"], "pc-2")
            self.assertEqual(calls[0][0]["remote_subfolder"], os.path.basename(folder))
            self.assertTrue(os.path.samefile(calls[0][2], folder))

    def test_two_way_sync_waits_until_peer_share_is_available(self):
        statuses = []
        calls = []
        with tempfile.TemporaryDirectory() as folder, patch("background_sync.save_setting"), patch("background_sync.load_settings", return_value={}):
            manager = BackgroundSyncManager(
                get_peers=lambda: [{"id": "pc-2", "sharing": False}],
                get_password=lambda _peer_id: None,
                on_status=statuses.append,
                sync_function=lambda *args: calls.append(args) or 1,
            )
            manager.add_profile("pc-2", folder)
            manager.run_once()
        self.assertEqual(calls, [])
        self.assertTrue(any("очікуємо" in item for item in statuses))


if __name__ == "__main__":
    unittest.main()
