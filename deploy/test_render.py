"""Rejection paths of render.py: python3 -m unittest discover -s deploy"""

import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import render

SRC = Path(__file__).resolve().parent


class RenderTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        for f in ("gateway.env", "config.tmpl.json", "grants.example.json"):
            shutil.copy(SRC / f, self.dir / f)
        self.addCleanup(shutil.rmtree, self.dir)
        patcher = mock.patch.object(render, "HERE", self.dir)
        patcher.start()
        self.addCleanup(patcher.stop)
        # These tests render the static grants file by default; the dynamic
        # tests switch the property key back on.
        self.set_env("GRANTS_PROPERTY_KEY=fullsend.gateway.grant", "GRANTS_PROPERTY_KEY=")
        self.set_env("CLOUD_ID=00000000-0000-0000-0000-000000000000", "CLOUD_ID=")
        self.grants = self.dir / "grants.example.json"

    def write_grants(self, value):
        self.grants.write_text(value if isinstance(value, str) else json.dumps(value))

    def good(self):
        return json.loads((SRC / "grants.example.json").read_text())

    def set_env(self, old, new):
        p = self.dir / "gateway.env"
        text = p.read_text()
        self.assertIn(old, text)
        p.write_text(text.replace(old, new))

    def enable_dynamic(self, **overrides):
        """Rewrite the dynamic-grants keys fresh, with overrides."""
        env = {"CLOUD_ID": "11111111-2222-3333-4444-555555555555",
               "GRANTS_PROPERTY_KEY": "fullsend.gateway.grant",
               "GRANTS_REFRESH_SECONDS": "300"}
        env.update(overrides)
        p = self.dir / "gateway.env"
        out = []
        for line in p.read_text().splitlines():
            key = line.partition("=")[0]
            if key in env:
                out.append(f"{key}={env.pop(key)}")
            else:
                out.append(line)
        for key, value in env.items():  # keys not yet present in the file
            out.append(f"{key}={value}")
        p.write_text("\n".join(out) + "\n")

    def test_example_renders(self):
        cfg = json.loads(render.render(self.grants))
        self.assertEqual(cfg["audience"], "fullsend-jira-gateway-dev")
        self.assertEqual(len(cfg["grants"]), 4)
        self.assertTrue(cfg["read_client_secret_file"].startswith("/etc/jira-gateway/"))
        self.assertNotIn("grants_property_key", cfg)
        self.assertIs(cfg["debug"], False)

    def test_debug_flag(self):
        self.set_env("DEBUG=false", "DEBUG=true")
        cfg = json.loads(render.render(self.grants))
        self.assertIs(cfg["debug"], True)
        self.set_env("DEBUG=true", "DEBUG=yes")
        with self.assertRaises(ValueError):
            render.load_env()

    def test_rejections(self):
        g = self.good()
        cases = {
            "numeric id": [dict(g[0], repository_id=1)],
            "extra key": [dict(g[0], ref="main")],
            "bad level": [dict(g[0], level="admin")],
            "lowercase project": [dict(g[0], projects=["abc"])],
            "empty projects": [dict(g[0], projects=[])],
            "bad repo": [dict(g[0], repository='x"] || true')],
            "ids differ between entries": [g[2], dict(g[3], repository_id="999999999")],
            "level conflict": [g[0], dict(g[0], level="write")],
            "id shared by two repos": [g[0], dict(g[2], repository_id="100000001")],
            "empty": [],
        }
        for name, grants in cases.items():
            with self.subTest(name):
                self.write_grants(grants)
                with self.assertRaises(ValueError):
                    render.render(self.grants)

    def test_duplicate_json_key(self):
        self.write_grants('[{"repository":"a/b","repository":"c/d"}]')
        with self.assertRaises(ValueError):
            render.render(self.grants)

    def test_entries_merged_and_normalised(self):
        # An exact duplicate is idempotent, and the mixed repository renders
        # as one entry per level.
        cfg = json.loads(render.render(self.grants))
        mixed = [g for g in cfg["grants"] if g["repository"] == "example-org/example-mixed"]
        self.assertEqual(
            [(g["level"], g["projects"]) for g in mixed],
            [("read", ["ABC"]), ("write", ["DEF"])],
        )
        self.write_grants(json.dumps(self.good() + [self.good()[2]]))
        cfg2 = json.loads(render.render(self.grants))
        self.assertEqual(cfg, cfg2)

    def test_dynamic_render(self):
        self.enable_dynamic()
        cfg = json.loads(render.render(self.grants))
        self.assertEqual(cfg["grants_property_key"], "fullsend.gateway.grant")
        self.assertEqual(cfg["cloud_id"], "11111111-2222-3333-4444-555555555555")
        self.assertEqual(cfg["grants_refresh_seconds"], 300)
        self.assertEqual(cfg["grants"], [])

    def test_dynamic_env_rejections(self):
        for name, overrides in (
            ("no cloud id", {"CLOUD_ID": ""}),
            ("bad property key", {"GRANTS_PROPERTY_KEY": "not a key"}),
            ("cloud id without property key", {"GRANTS_PROPERTY_KEY": ""}),
            ("refresh too small", {"GRANTS_REFRESH_SECONDS": "30"}),
            ("refresh too big", {"GRANTS_REFRESH_SECONDS": "3601"}),
        ):
            with self.subTest(name):
                self.enable_dynamic(**overrides)
                with self.assertRaises(ValueError):
                    render.load_env()

    def test_local_env_sets_the_cloud_id(self):
        self.enable_dynamic()
        (self.dir / "gateway.local.env").write_text("CLOUD_ID=99999999-8888-7777-6666-555555555555\n")
        self.assertEqual(render.load_env()["CLOUD_ID"], "99999999-8888-7777-6666-555555555555")

    def test_env_shell_value(self):
        env = (self.dir / "gateway.env").read_text().replace("R=us-central1", "R=$(id)")
        (self.dir / "gateway.env").write_text(env)
        with self.assertRaises(ValueError):
            render.load_env()

    def set_env(self, old, new):
        p = self.dir / "gateway.env"
        text = p.read_text()
        self.assertIn(old, text)
        p.write_text(text.replace(old, new))

    def test_env_project_must_be_dev(self):
        self.set_env("P=example-dev-project", "P=example-prod-project")
        with self.assertRaises(ValueError):
            render.load_env()

    def test_env_project_needs_a_dev_part(self):
        for bad in ("example-project", "example-devops-project", "dev-and-prod", "Example-dev"):
            with self.subTest(project=bad):
                (self.dir / "gateway.local.env").write_text(f"P={bad}\n")
                with self.assertRaises(ValueError):
                    render.load_env()

    def test_local_env_sets_the_project(self):
        (self.dir / "gateway.local.env").write_text("# mine\nP=my-team-dev-gateway\n")
        self.assertEqual(render.load_env()["P"], "my-team-dev-gateway")

    def test_local_env_overrides_any_setting(self):
        self.enable_dynamic()
        (self.dir / "gateway.local.env").write_text(
            "# mine\nP=my-team-dev-gateway\nCLOUD_ID=99999999-8888-7777-6666-555555555555\n"
        )
        env = render.load_env()
        self.assertEqual(env["P"], "my-team-dev-gateway")
        self.assertEqual(env["CLOUD_ID"], "99999999-8888-7777-6666-555555555555")

    def test_local_env_rejects_unknown_and_duplicate_keys(self):
        for text in ("X=foo\n", "P=a\nP=b\n"):
            with self.subTest(text=text):
                (self.dir / "gateway.local.env").write_text(text)
                with self.assertRaises(ValueError):
                    render.load_env()

    def test_memory_budget(self):
        self.set_env("CONCURRENCY=10", "CONCURRENCY=80")
        with self.assertRaises(ValueError) as cm:
            render.load_env()
        self.assertIn("exceeds GOMEMLIMIT", str(cm.exception))

    def test_min_instances_bound(self):
        self.set_env("MIN_INSTANCES=0", "MIN_INSTANCES=2")
        with self.assertRaises(ValueError):
            render.load_env()

    def test_rendered_response_cap(self):
        cfg = json.loads(render.render(self.grants))
        self.assertEqual(cfg["max_response_bytes"], 3145728)
        self.assertEqual(cfg["filter_slots"], 2)

    def test_gomemlimit(self):
        self.assertEqual(render.gomemlimit_bytes(render.load_env()) >> 20, 409)

    def test_old_defaults_no_longer_fit(self):
        self.set_env("MAX_RESPONSE_BYTES=3145728", "MAX_RESPONSE_BYTES=8388608")
        with self.assertRaises(ValueError) as cm:
            render.load_env()
        self.assertIn("exceeds GOMEMLIMIT", str(cm.exception))

    def test_env_name_prefix(self):
        env = (self.dir / "gateway.env").read_text().replace(
            "N=fullsend-jira-gateway-dev", "N=fullsend-inference-gateway"
        )
        (self.dir / "gateway.env").write_text(env)
        with self.assertRaises(ValueError):
            render.load_env()


if __name__ == "__main__":
    unittest.main()
