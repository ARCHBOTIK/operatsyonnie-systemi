import json
from pathlib import Path
import runpy
import unittest

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2] / "documents/sync"


class RuntimeContract(unittest.TestCase):
    def test_runtime_matches_generator_and_resolves_all_references(self):
        spec = json.loads((ROOT / "openapi.runtime.json").read_text(encoding="utf-8"))
        self.assertEqual(spec, runpy.run_path(str(ROOT / "render_runtime_contract.py"))["render"]())

        def visit(value):
            if isinstance(value, dict):
                if "$ref" in value:
                    pointer = value["$ref"]
                    self.assertTrue(pointer.startswith("#/"))
                    target = spec
                    for part in pointer[2:].split("/"):
                        target = target[part.replace("~1", "/").replace("~0", "~")]
                    self.assertIsInstance(target, dict)
                for child in value.values():
                    visit(child)
            elif isinstance(value, list):
                for child in value:
                    visit(child)

        visit(spec)

    def test_profile_writer_bounds(self):
        spec = json.loads((ROOT / "openapi.nonce.json").read_text(encoding="utf-8"))
        writers = [s["properties"]["writer"] for s in spec["components"]["schemas"].values()
                   if "writer" in s.get("properties", {})]
        self.assertEqual(len(writers), 3)
        for schema in writers:
            validator = Draft202012Validator(schema)
            for value in (0, 1, 256, 257):
                self.assertEqual(validator.is_valid(value), value in (1, 256))
