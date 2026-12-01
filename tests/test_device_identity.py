import unittest

from device_identity import get_stable_device_id, get_stable_group_id


class DeviceIdentityTests(unittest.TestCase):
    def test_creates_and_persists_identity_once(self):
        settings = {}
        writes = []
        def save(key, value):
            settings[key] = value
            writes.append((key, value))
        first = get_stable_device_id(lambda: settings, save)
        second = get_stable_device_id(lambda: settings, save)
        self.assertEqual(first, second)
        self.assertEqual(len(writes), 1)

    def test_creates_and_persists_network_group_id(self):
        settings = {}
        writes = []
        def save(key, value):
            settings[key] = value
            writes.append((key, value))
        first = get_stable_group_id(lambda: settings, save)
        second = get_stable_group_id(lambda: settings, save)
        self.assertEqual(first, second)
        self.assertEqual(len(writes), 1)

    def test_replaces_invalid_identity(self):
        settings = {"device_id": "not-a-uuid"}
        writes = []
        value = get_stable_device_id(
            lambda: settings,
            lambda key, item: writes.append((key, item)),
        )
        self.assertEqual(writes[0], ("device_id", value))
        self.assertNotEqual(value, "not-a-uuid")


if __name__ == "__main__":
    unittest.main()
