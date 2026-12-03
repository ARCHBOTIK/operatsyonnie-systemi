from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import yaml
from preflight import validate

ROOT = Path(__file__).resolve().parent

class ConfigChecks(unittest.TestCase):
    def config(self,name):
        return yaml.safe_load((ROOT/name).read_text())

    def test_baseline_no_published_ports_or_admin_token(self):
        config=self.config("compose.yaml")
        self.assertEqual(list(config["services"]),["relay"])
        relay=config["services"]["relay"]
        self.assertNotIn("ports",relay)
        self.assertNotIn("environment",relay)
        self.assertEqual(relay["user"],"1000:1000")
        self.assertTrue(config["networks"]["backend"]["internal"])
        self.assertEqual(relay["volumes"],["relay-state:/data"])

    def test_network_modes_isolated_and_opt_in(self):
        lan=self.config("compose.lan.yaml")["services"]["lan"]
        internet=self.config("compose.internet.yaml")["services"]["internet"]
        self.assertEqual(lan["profiles"],["lan"])
        self.assertEqual(internet["profiles"],["internet"])
        self.assertTrue(lan["ports"][0]["host_ip"].startswith("${LAN_BIND_IP:?"))
        self.assertEqual(internet["ports"][0]["host_ip"],"127.0.0.1")
        for proxy in (lan,internet):
            self.assertEqual(proxy["depends_on"]["relay"]["condition"],"service_healthy")
            self.assertTrue(proxy["read_only"])
            self.assertIn("./transfer-routes:/etc/caddy/transfer-routes:ro",proxy["volumes"])

    def test_proxy_only_exposes_transfer_and_health_routes(self):
        snippet=(ROOT/"transfer-routes").read_text()
        self.assertIn("@public path /health /api/v1/transfers /api/v1/transfers/*/claim",snippet)
        self.assertNotIn("/admin",snippet)
        self.assertNotIn("/sync/",snippet)
        self.assertIn("respond 404",snippet)
        self.assertIn("tls internal",(ROOT/"Caddyfile.lan").read_text())

    def test_preflight_refuses_public_bind_or_unpinned_images(self):
        with tempfile.TemporaryDirectory() as working:
            (Path(working)/"relay.mjs").touch()
            fake="fixture/node@sha256:"+"a"*64
            env={"NODE_IMAGE":fake,"CADDY_IMAGE":fake,"DEPLOY_FILES":str(ROOT),"PILOT_RELAY_ROOT":working,
                 "LAN_BIND_IP":"192.168.10.2","LAN_RELAY_NAME":"relay.home.arpa"}
            with patch("preflight.subprocess.run") as git:
                git.return_value.returncode=0
                validate(env,"lan")
                for ip in ("0.0.0.0","127.0.0.1","8.8.8.8","::"):
                    with self.assertRaises(ValueError):
                        validate({**env,"LAN_BIND_IP":ip},"lan")
                with self.assertRaises(ValueError):
                    validate({**env,"NODE_IMAGE":"node:24"},"base")
                git.return_value.returncode=1
                with self.assertRaises(ValueError):
                    validate(env,"base")
