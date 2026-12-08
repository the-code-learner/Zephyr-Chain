"""Offline security checks for the Zephyr-only Modal image source roster.

Extract and run the actual manifest function from its source AST, without
importing/modal-deploying the app or requiring a provider token.
"""
import ast
import hashlib
from pathlib import Path
import tempfile
import unittest

APP_SOURCE = Path(__file__).with_name("zephyr_cpu_lab.py")


def load_production_manifest():
    parsed = ast.parse(APP_SOURCE.read_text(encoding="utf-8"), filename=str(APP_SOURCE))
    extracted = []
    for node in parsed.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id == "SOURCE_FILES" for t in node.targets
        ):
            extracted.append(node)
        if isinstance(node, ast.FunctionDef) and node.name == "manifest":
            extracted.append(node)
    if len(extracted) != 2:
        raise AssertionError("Modal source manifest definition changed")
    module = ast.fix_missing_locations(ast.Module(body=extracted, type_ignores=[]))
    scope = {"hashlib": hashlib, "Path": Path}
    exec(compile(module, str(APP_SOURCE), "exec"), scope)
    return scope["manifest"], scope["SOURCE_FILES"]


manifest, source_files = load_production_manifest()


class ModalSourceManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        for relative in source_files:
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(("fixture:" + relative).encode("utf-8"))

    def tearDown(self):
        self.temp.cleanup()

    def test_exact_roster_hash_is_stable_and_content_bound(self):
        self.assertIn("experiments/pq-go127/pqwire/evidence_fuzz_test.go", source_files)
        digest = manifest(self.root)
        self.assertEqual(len(digest), 64)
        self.assertEqual(digest, manifest(self.root))
        (self.root / source_files[0]).write_bytes(b"changed")
        self.assertNotEqual(digest, manifest(self.root))

    def test_missing_approved_source_fails_closed(self):
        (self.root / source_files[0]).unlink()
        with self.assertRaises(RuntimeError):
            manifest(self.root)

    def test_unreviewed_go_or_python_file_fails_closed(self):
        for relative in ("experiments/pq-go127/pqwire/backdoor.go",
                         "scripts/experiments/extra.py"):
            with self.subTest(relative=relative):
                added = self.root / relative
                added.write_text("unreviewed", encoding="utf-8")
                with self.assertRaisesRegex(RuntimeError, "source file roster"):
                    manifest(self.root)
                added.unlink()

    def test_unreviewed_nested_file_and_symlinks_fail_closed(self):
        extra = self.root / "scripts/experiments/new/helper.go"
        extra.parent.mkdir(parents=True)
        extra.write_text("injected", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            manifest(self.root)
        extra.unlink()
        (self.root / "experiments/pq-go127/pqwire/evidence.go").unlink()
        (self.root / "experiments/pq-go127/pqwire/evidence.go").symlink_to(
            self.root / "experiments/pq-go127/main.go")
        with self.assertRaises(RuntimeError):
            manifest(self.root)

    def test_exact_image_cache_ignores_do_not_change_manifest(self):
        original = manifest(self.root)
        cache = self.root / "scripts/experiments/__pycache__"
        cache.mkdir()
        (cache / "example.cpython-313.pyc").write_bytes(b"cache only")
        self.assertEqual(original, manifest(self.root))


if __name__ == "__main__":
    unittest.main()
