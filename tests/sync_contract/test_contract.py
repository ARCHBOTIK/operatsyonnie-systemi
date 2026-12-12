"""Local SP-004 shape linter, request generator and synthetic contract checks."""
from pathlib import Path
import re
import types
import unittest
from urllib.parse import quote, urlencode

from jsonschema import Draft202012Validator
import yaml

SPEC = yaml.safe_load(
    (Path(__file__).resolve().parents[2] / "documents/sync/openapi.yaml").read_text(
        encoding="utf-8"
    )
)
SCHEMAS = SPEC["components"]["schemas"]
IDENT = "00000000-0000-4000-8000-000000000001"
METHODS = {"get", "post"}


def deref(node):
    if isinstance(node, dict):
        if "$ref" in node:
            assert len(node) == 1
            pointer = node["$ref"]
            assert pointer.startswith("#/")
            target = SPEC
            for key in pointer[2:].split("/"):
                target = target[key]
            return deref(target)
        return {key: deref(value) for key, value in node.items()}
    if isinstance(node, list):
        return [deref(value) for value in node]
    return node


def check_schema(node):
    Draft202012Validator.check_schema(deref(node))


def validate(instance, node):
    Draft202012Validator(deref(node)).validate(instance)


def generate_client():
    """Generate an importable transport-injected Python fixture from operationIds."""
    module = types.ModuleType("generated_sync_fixture")
    module.__dict__.update(quote=quote, urlencode=urlencode)
    for path, path_entry in SPEC["paths"].items():
        for method in METHODS & path_entry.keys():
            operation = path_entry[method]
            name = operation["operationId"]
            if not name.isidentifier():
                raise ValueError(f"Bad operationId: {name}")
            params = {p["name"]: p for p in deref(
                path_entry.get("parameters", []) + operation.get("parameters", []))}
            path_params = tuple(k for k, p in params.items() if p["in"] == "path")
            query_params = tuple(k for k, p in params.items() if p["in"] == "query")
            header_params = tuple(k for k, p in params.items() if p["in"] == "header")
            source = f"""def {name}(transport, *, path_values=None, query=None, headers=None, body=None):
    path_values = path_values or {{}}
    query = query or {{}}
    headers = headers or {{}}
    if set(path_values) != set({path_params!r}) or set(query) - set({query_params!r}):
        raise ValueError("unexpected path or query parameters")
    path = {path!r}.format(**{{key: quote(str(path_values[key]), safe="") for key in {path_params!r}}})
    if query:
        path += "?" + urlencode(query)
    return transport({method.upper()!r}, path, headers, body)
"""
            if set(header_params) & {"authorization", "Authorization"}:
                raise ValueError("Authentication must be a security scheme")
            exec(compile(source, f"<fixture:{name}>", "exec"), module.__dict__)
    return module


class ContractTests(unittest.TestCase):
    def test_lint_paths_refs_responses_and_security(self):
        self.assertRegex(SPEC["openapi"], r"^3\.1\.")
        deref(SPEC)  # all local pointers resolve
        for schema in SCHEMAS.values():
            check_schema(schema)
        seen = set()
        for path, entry in SPEC["paths"].items():
            self.assertTrue(path.startswith("/sync/v1/"))
            self.assertNotIn("/admin", path)
            for verb in METHODS & entry.keys():
                op = entry[verb]
                self.assertNotIn(op["operationId"], seen)
                seen.add(op["operationId"])
                params = deref(entry.get("parameters", []) + op.get("parameters", []))
                names = [(x["in"], x["name"]) for x in params]
                self.assertEqual(len(names), len(set(names)))
                self.assertEqual(
                    set(re.findall(r"\{([^}]+)}", path)),
                    {p["name"] for p in params if p["in"] == "path" and p["required"]},
                )
                if verb == "post":
                    if (not op.get("x-enrollment-required") and not op.get("x-rotation-required")) or op["operationId"] == "enrollDevice":
                        self.assertIn(("header", "Idempotency-Key"), names)
                    self.assertTrue(op["requestBody"]["required"])
                self.assertIn("429", op["responses"])
                self.assertIn("default", op["responses"])
                schemes = SPEC["components"]["securitySchemes"]
                for auth in op.get("security", SPEC["security"]):
                    self.assertTrue(set(auth) <= set(schemes))
        self.assertEqual(len(seen), 17)
        self.assertEqual({p.rsplit('/',1)[-1] for p in SPEC['paths'] if p.startswith('/sync/v1/rotation/')},
                         {'current','inspect','begin','publish','packet','receipt','activate'})

    def test_generated_client_routes_local_fixture(self):
        calls = []
        client = generate_client()

        def transport(method, path, headers, body):
            calls.append((method, path, headers, body))
            return 204 if "/acknowledgements" in path else 200

        vals = {"vaultId": IDENT}
        self.assertEqual(client.getCapabilities(transport), 200)
        client.enrollDevice(transport, path_values=vals)
        client.pullChanges(transport, path_values=vals, query={"cursor": "c1", "limit": 1})
        client.pushChanges(transport, path_values=vals, body={"schemaVersion": 1})
        self.assertEqual(client.acknowledgeCursor(transport, path_values=vals), 204)
        self.assertEqual([x[0] for x in calls], ["GET", "POST", "GET", "POST", "POST"])
        self.assertTrue(calls[2][1].endswith("/changes?cursor=c1&limit=1"))
        with self.assertRaises(ValueError):
            client.pullChanges(transport, path_values=vals, query={"extra": "denied"})

    def test_synthetic_mutation_and_limits(self):
        row = dict(operationId=IDENT, recordId=IDENT, revisionId=IDENT,
                   parentRevisions=[], keyEpoch=1, envelope="c3ludGhldGlj")
        batch = dict(schemaVersion=1, changes=[row])
        validate(batch, SCHEMAS["Batch"])
        for invalid in (
            dict(batch, schemaVersion=2),
            dict(batch, changes=[]),
            dict(batch, changes=[row] * 101),
            dict(batch, changes=[dict(row, keyEpoch=0)]),
            dict(batch, changes=[dict(row, unexpectedField="synthetic")]),
            dict(batch, changes=[dict(row, envelope="a" * 349527)]),
            dict(batch, changes=[dict(row, parentRevisions=[IDENT, IDENT])]),
        ):
            self.assertFalse(Draft202012Validator(deref(SCHEMAS["Batch"])).is_valid(invalid))

    def test_pages_acks_and_error_allowlist(self):
        validate(dict(schemaVersion=1, changes=[], cursor="page_1", hasMore=False), SCHEMAS["Page"])
        validate(dict(cursor="page_1"), SCHEMAS["Ack"])
        validate(dict(type="/errors/rate-limited", status=429, code="rate_limited"), SCHEMAS["Problem"])
        self.assertFalse(Draft202012Validator(SCHEMAS["Cursor"]).is_valid("a" * 513))
        problem = Draft202012Validator(SCHEMAS["Problem"])
        self.assertFalse(problem.is_valid(dict(type="/x", status=429, code="other")))
        self.assertFalse(problem.is_valid(dict(type="/x", status=429, code="rate_limited", detail="internal")))

    def test_narrow_enrollment_and_transport_surface(self):
        self.assertEqual(SPEC["paths"]["/sync/v1/vaults/{vaultId}/devices"]["post"]["security"],
                         [{"enrollmentBearer": []}])
        node = Draft202012Validator(deref(SCHEMAS["Enrollment"]))
        body = dict(deviceId=IDENT, deviceBinding="fixture", schemaVersion=1)
        self.assertTrue(node.is_valid(body))
        self.assertFalse(node.is_valid(dict(body, extraCredential="synthetic")))
        self.assertTrue(all(x["url"].endswith(".invalid") for x in SPEC["servers"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
