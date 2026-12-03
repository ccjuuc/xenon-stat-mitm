from __future__ import annotations

import ast
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import xl_stat_mitm as tool
from config_store import read_json, validate_document
from host_mapping import parse_host_map

ROOT = Path(__file__).resolve().parent.parent
TEMPLATES = {"config.json", "XunleiBrowser_test_config.json", "XunleiBrowser_online_config.json"}


def packaged_json_files() -> set[str]:
    # Inspect the actual build manifest, not a pre-existing developer dist folder.
    tree = ast.parse((ROOT / "xl_stat_mitm.spec").read_text(encoding="utf-8"))
    assets = next(ast.literal_eval(node.value) for node in tree.body
                  if isinstance(node, ast.Assign) and any(
                      isinstance(target, ast.Name) and target.id == "datas" for target in node.targets))
    return {source for source, _ in assets if source.endswith(".json")}


class DistributionProfilesTest(unittest.TestCase):
    def copy_templates(self, root: Path) -> None:
        for source in packaged_json_files():
            shutil.copyfile(ROOT / source, root / source)

    def test_distribution_contains_only_three_unified_templates(self) -> None:
        self.assertEqual(packaged_json_files(), TEMPLATES)
        for filename in TEMPLATES:
            with self.subTest(filename=filename):
                document = validate_document(read_json(ROOT / filename))
                self.assertEqual(document["version"], 1)
                self.assertEqual(document["env_map"], {
                    "_XL_STAT_5128fec1-a854-489a-9c56-9e022f487759_": "1",
                    "_XL_STAT_Proxy_Host": "{host}",
                    "_XL_STAT_Proxy_Port": "{port}",
                })
                enabled_decode = [rule for rule in document["decode_rules"]["rules"] if rule.get("enabled", True)]
                self.assertEqual([rule["name"] for rule in enabled_decode], ["xl-stat-data-list"])
                self.assertEqual(enabled_decode[0]["pipeline"], ["urldecode", "base64", "gzip", "json"])
                self.assertEqual(len(document["response_rules"]["rules"]), 9)
                self.assertTrue(all(rule["enabled"] is False for rule in document["response_rules"]["rules"]))
                host_map = parse_host_map(document["host_map"])
                if filename == "XunleiBrowser_test_config.json":
                    self.assertEqual(len(host_map.hosts), 39)
                    self.assertEqual(len(host_map.host_rewrite), 2)
                    self.assertEqual(document["browser_args"]["args"], [
                        "--enable-logging", "--remote-debugging-port=9223",
                        "--enable-videovrx", "--xl-bookmark-test-env",
                    ])
                else:
                    self.assertFalse(host_map)
                    self.assertEqual(document["browser_args"]["args"], [])

    def test_clean_distribution_keeps_online_and_unknown_profiles_out_of_test(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.copy_templates(root)
            with mock.patch.object(tool, "HERE", root):
                for index in ("online", "unknown", None):
                    with self.subTest(index=index):
                        paths = tool.resolve_runtime_config_files(Path("XunleiBrowser.exe"), index)
                        self.assertEqual(len(set(paths.values())), 1)
                        path = paths[tool.HOST_MAP_FILENAME]
                        mapping, _ = tool.load_host_map_beside_exe(path)
                        browser_args, _ = tool.load_browser_args_beside_exe(path)
                        self.assertFalse(mapping, (index, path))
                        self.assertEqual(browser_args, [])
                paths = tool.resolve_runtime_config_files(Path("XunleiBrowser.exe"), "test")
                path = paths[tool.HOST_MAP_FILENAME]
                self.assertEqual(path.name, "XunleiBrowser_test_config.json")
                mapping, _ = tool.load_host_map_beside_exe(path)
                self.assertEqual(mapping.resolve("api-pan.xunlei.com")[0], "api-alpha-drive.office.k8s.xunlei.cn")
                self.assertEqual(len(mapping), 41)

    def test_empty_online_profile_does_not_inherit_any_default_sections(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.copy_templates(root)
            # Put test settings in the general template to expose accidental fallback.
            shutil.copyfile(root / "XunleiBrowser_test_config.json", root / "config.json")
            (root / "XunleiBrowser_online_config.json").write_text("{}", encoding="utf-8")
            with mock.patch.object(tool, "HERE", root):
                paths = tool.resolve_runtime_config_files(Path("XunleiBrowser.exe"), "online")
                path = paths[tool.HOST_MAP_FILENAME]
                self.assertEqual(path.name, "XunleiBrowser_online_config.json")
                self.assertFalse(tool.load_host_map_beside_exe(path)[0])
                self.assertEqual(tool.load_env_map_beside_exe(path)[0], {})
                self.assertEqual(tool.load_browser_args_beside_exe(path)[0], [])
                self.assertEqual(tool.load_decode_rules_beside_exe(path)[0], [])
                self.assertEqual(tool.load_response_rules_beside_exe(path)[0], [])

    def test_created_environment_is_independent_of_later_template_edits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.copy_templates(root)
            with mock.patch.object(tool, "HERE", root):
                paths = tool.resolve_runtime_config_files(Path("XunleiBrowser.exe"), "qa")
                path = paths[tool.HOST_MAP_FILENAME]
                original = path.read_bytes()
                template = read_json(root / "config.json")
                template["host_map"] = {"hosts": {"example.com": "127.0.0.9"}}
                template["env_map"] = {"SHOULD_NOT_LEAK": "1"}
                (root / "config.json").write_text(json.dumps(template), encoding="utf-8")
                again = tool.resolve_runtime_config_files(Path("XunleiBrowser.exe"), "qa")
                self.assertEqual(again[tool.HOST_MAP_FILENAME], path)
                self.assertEqual(path.read_bytes(), original)
                self.assertFalse(tool.load_host_map_beside_exe(path)[0])
                self.assertNotIn("SHOULD_NOT_LEAK", tool.load_env_map_beside_exe(path)[0])


if __name__ == "__main__":
    unittest.main()
