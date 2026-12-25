import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from epicscan import integrity, provider, validate


class IntegrityTests(unittest.TestCase):
    def test_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "z").write_text("one")
            (root / "a").write_text("two")
            first, count, problems = integrity.tree_digest(tmp)
            self.assertEqual((count, problems), (2, []))
            self.assertEqual(integrity.tree_digest(tmp)[0], first)
            (root / "z").write_text("changed")
            self.assertNotEqual(first, integrity.tree_digest(tmp)[0])

    def test_missing_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertTrue(integrity.tree_digest(Path(tmp) / "missing")[2])

    @unittest.skipIf(os.name == "nt", "requires Unix symlinks")
    def test_reject_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            (root / "other").write_text("outside")
            (data / "file").symlink_to(root / "other")
            (data / "parent").symlink_to(root, target_is_directory=True)
            _, count, problems = integrity.tree_digest(data)
            self.assertEqual(count, 0)
            self.assertEqual(len(problems), 2)
            self.assertIsNone(validate._find_source(data, "file"))


class ProviderTests(unittest.TestCase):
    def test_normalize(self):
        system, turns = provider.split_messages([
            {"role": "system", "content": "Context"},
            {"role": "user", "content": "A"}, {"role": "user", "content": "B"},
            {"role": "assistant", "content": "C"}])
        self.assertEqual(system, "Context")
        self.assertEqual(turns[0]["content"], "A\n\nB")
        self.assertEqual(turns[-1]["role"], "user")

    def test_ping_with_fake_client(self):
        client = Mock()
        client.messages.create.return_value = SimpleNamespace(
            model="example", stop_reason="end_turn",
            content=[SimpleNamespace(type="text", text="pong")],
            usage=SimpleNamespace(input_tokens=2, output_tokens=1))
        self.assertEqual(provider.ping(client, "example")["reply"], "pong")
        client.messages.create.assert_called_once()
