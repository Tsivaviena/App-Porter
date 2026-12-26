from pathlib import Path
import re
import tempfile
import unittest

from mioport.env_diagnostic import run_full_environment_diagnostic
from mioport.file_synthesizer import synthesize_companion_files
from mioport.framework_analyzer import parse_build_prop
from mioport.mio_sync import load_mio_project, merge_fs_config_lines, parse_file_contexts, parse_fs_config
from mioport.models import FsConfigEntry
from mioport.security import SecurityError, assert_safe_relative_path, safe_join, safe_shell_arg


class SecurityAndSyncTests(unittest.TestCase):
    def test_blocks_path_traversal(self) -> None:
        with self.assertRaises(SecurityError):
            assert_safe_relative_path("../etc/passwd")
        with self.assertRaises(SecurityError):
            assert_safe_relative_path("system/../../vendor/lib64/evil.so")

    def test_allows_valid_relative_path(self) -> None:
        self.assertEqual(
            assert_safe_relative_path("/system_ext/priv-app/MiuiCamera/MiuiCamera.apk"),
            "system_ext/priv-app/MiuiCamera/MiuiCamera.apk",
        )

    def test_safe_join_enforces_root(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = safe_join(root, "system/priv-app/App/App.apk")
            self.assertTrue(str(p).startswith(str(root.resolve())))
            with self.assertRaises(SecurityError):
                safe_join(root, "../../tmp/escape")

    def test_shell_arg_quotes_spaces_and_injection(self) -> None:
        quoted = safe_shell_arg("system/app/My App; rm -rf /")
        self.assertTrue(quoted.startswith("'") and quoted.endswith("'"))

    def test_fs_config_parse_and_merge(self) -> None:
        raw = "system/priv-app/Camera/Camera.apk 0 0 0644\n# comment\n"
        parsed = parse_fs_config(raw)
        self.assertIn("system/priv-app/Camera/Camera.apk", parsed)
        merged = merge_fs_config_lines(
            parsed,
            [FsConfigEntry("system/lib64/libcam.so", 0, 0, "0644", None)],
        )
        self.assertIn("system/lib64/libcam.so 0 0 0644", merged)

    def test_file_contexts_parse(self) -> None:
        entries = parse_file_contexts("/system/priv-app(/.*)? u:object_r:system_file:s0\n")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].context, "u:object_r:system_file:s0")

    def test_parse_build_prop(self) -> None:
        props = parse_build_prop("# header\nro.build.version.sdk=35\nro.vndk.version=35\n")
        self.assertEqual(props["ro.build.version.sdk"], "35")
        self.assertEqual(props["ro.vndk.version"], "35")

    def test_full_environment_diagnostic_detects_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            tgt_root = Path(tmp) / "tgt"
            (src_root / "system").mkdir(parents=True)
            (src_root / "system_ext" / "framework").mkdir(parents=True)
            (src_root / "system" / "build.prop").write_text("ro.build.version.sdk=35\nro.vndk.version=35\n")
            (src_root / "system_ext" / "framework" / "miui-cam.jar").write_bytes(b"jar")
            (tgt_root / "system").mkdir(parents=True)
            (tgt_root / "system" / "build.prop").write_text("ro.build.version.sdk=34\nro.vndk.version=34\n")

            checks = run_full_environment_diagnostic(load_mio_project(src_root), load_mio_project(tgt_root))
            by_id = {c.check_id: c for c in checks}
            self.assertEqual(by_id["env-sdk"].status, "warn")
            self.assertEqual(by_id["env-vndk"].status, "critical")
            self.assertEqual(by_id["env-framework-jars"].status, "critical")

    def test_synthesize_companion_files(self) -> None:
        files = synthesize_companion_files(
            package_name="com.android.camera",
            app_name="MiuiCamera",
            missing_props={"persist.vendor.camera.privapp.list": "com.android.camera"},
            public_libs=["libcamxexternalformatutils.so"],
            include_init_rc=True,
        )
        paths = {f.relative_path for f in files}
        self.assertIn("system_ext/etc/permissions/privapp-permissions-com.android.camera.xml", paths)
        self.assertIn("product/etc/sysconfig/com.android.camera-hiddenapi.xml", paths)
        self.assertIn("sepolicy.rule", paths)
        self.assertIn("system.prop", paths)
        self.assertIn("system_ext/etc/public.libraries-com.android.camera.txt", paths)
        self.assertIn("system_ext/etc/init/init.mioport.com.android.camera.rc", paths)

    def test_strictly_offline_no_network_imports(self) -> None:
        src_dir = Path(__file__).resolve().parent.parent / "src" / "mioport"
        forbidden = re.compile(r"\b(urllib|requests|httpx|aiohttp|http\.client|websocket)\b")
        for py in src_dir.glob("*.py"):
            text = py.read_text(encoding="utf-8")
            self.assertIsNone(forbidden.search(text), f"Import reseau interdit detecte dans {py.name}")


if __name__ == "__main__":
    unittest.main()
