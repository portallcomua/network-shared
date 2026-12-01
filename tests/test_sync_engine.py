import unittest
from unittest.mock import patch

from network_features import _remote_tree


class FakeResponse:
    def __init__(self, body):
        self.content = body.encode("utf-8")

    def raise_for_status(self):
        return None


def dav_response(entries):
    rows = []
    for href, is_dir, size in entries:
        resource_type = "<d:collection/>" if is_dir else ""
        rows.append(
            "<d:response><d:href>" + href + "</d:href>"
            "<d:propstat><d:prop><d:resourcetype>" + resource_type
            + "</d:resourcetype><d:getcontentlength>" + str(size)
            + "</d:getcontentlength><d:getlastmodified>Wed, 21 Oct 2015 07:28:00 GMT"
            + "</d:getlastmodified></d:prop></d:propstat></d:response>"
        )
    return "<d:multistatus xmlns:d='DAV:'>" + "".join(rows) + "</d:multistatus>"


class RemoteTreeTests(unittest.TestCase):
    def test_subfolder_root_is_not_returned_as_a_child(self):
        root = FakeResponse(dav_response([
            ("/Docs/", True, 0),
            ("/Docs/notes.txt", False, 5),
        ]))
        with patch("requests.request", return_value=root) as request:
            tree = _remote_tree("http://127.0.0.1:8080/Docs/", None)
        self.assertEqual(set(tree), {"notes.txt"})
        self.assertFalse(tree["notes.txt"]["is_dir"])
        self.assertEqual(tree["notes.txt"]["size"], 5)
        self.assertIn("/Docs/", request.call_args.args[1])

    def test_nested_subfolders_are_traversed_relative_to_sync_root(self):
        first = FakeResponse(dav_response([
            ("/Docs/", True, 0),
            ("/Docs/Projects/", True, 0),
        ]))
        second = FakeResponse(dav_response([
            ("/Docs/Projects/", True, 0),
            ("/Docs/Projects/plan.txt", False, 4),
        ]))
        with patch("requests.request", side_effect=[first, second]):
            tree = _remote_tree("http://127.0.0.1:8080/Docs/", None)
        self.assertEqual(set(tree), {"Projects", "Projects/plan.txt"})


if __name__ == "__main__":
    unittest.main()
