import hashlib
from pathlib import Path
import runpy
import unittest

review = runpy.run_path(str(Path(__file__).resolve().parents[2] / "scripts/review-rotation.py"))["review"]


class OwnerRegistry(unittest.TestCase):
    def test_dotnet_vector_and_independent_inventory(self):
        owner = dict(id="00000000-0000-4000-8000-000000000002", role="owner",
                     p256=hashlib.sha256(bytes(91)).hexdigest(), x25519=hashlib.sha256(bytes(32)).hexdigest())
        data = dict(vault="00000000-0000-4000-8000-000000000001", epoch=1, version=3, devices=[owner])
        self.assertEqual(review(data, "rotate")[2], "70306ccb53f2d2073ec693ed8838abea002bf9e7bd2ff19957c27794e3e65dfc")
        peer = dict(owner, role="editor", id="00000000-0000-4000-8000-000000000003")
        both = dict(data, devices=[owner, peer])
        self.assertEqual(review(both, "rotate"), review(dict(both, devices=[peer, owner]), "rotate"))
        revoked = review(both, "revoke", target=peer["id"])
        self.assertEqual(revoked[1], review(data, "rotate")[1])
        self.assertNotEqual(revoked[2], review(data, "rotate")[2])
        for operation, target in [("revoke", owner["id"]), ("rotate", peer["id"]), ("recovery", None)]:
            with self.assertRaises(ValueError):
                review(both, operation, target)
        for devices in [[], [owner, owner], [peer], [owner, dict(peer, role="other")], [dict(owner, p256="")]]:
            with self.assertRaises(ValueError):
                review(dict(data, devices=devices), "rotate")
