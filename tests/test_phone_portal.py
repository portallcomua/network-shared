import unittest

from phone_portal import parse_byte_range


class PhonePortalRangeTests(unittest.TestCase):
    def test_full_file_range(self):
        self.assertEqual(parse_byte_range(None, 1000), (0, 999))

    def test_explicit_range(self):
        self.assertEqual(parse_byte_range("bytes=100-199", 1000), (100, 199))

    def test_open_ended_range(self):
        self.assertEqual(parse_byte_range("bytes=500-", 1000), (500, 999))

    def test_suffix_range(self):
        self.assertEqual(parse_byte_range("bytes=-200", 1000), (800, 999))

    def test_range_end_is_clamped_to_file_size(self):
        self.assertEqual(parse_byte_range("bytes=900-2000", 1000), (900, 999))

    def test_invalid_or_multiple_ranges_are_rejected(self):
        for header in ("items=0-1", "bytes=1000-", "bytes=5-2", "bytes=0-1,4-5", "bytes=x-y"):
            with self.subTest(header=header):
                self.assertIsNone(parse_byte_range(header, 1000))

    def test_empty_file(self):
        self.assertEqual(parse_byte_range(None, 0), (0, -1))
        self.assertIsNone(parse_byte_range("bytes=0-", 0))


if __name__ == "__main__":
    unittest.main()
