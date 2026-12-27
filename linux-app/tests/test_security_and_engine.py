from pathlib import Path
import re
import struct
import tempfile
import unittest
import zipfile

from mioport.apk_extractor import (
    build_project_index,
    extract_raw_bundle,
    resolve_dependency_closure,
    resolve_dependency_report,
    scan_apks,
)
from mioport.axml_parser import parse_axml_manifest
from mioport.cli import build_real_companions, main as cli_main
from mioport.cross_analyzer import cross_analyze
from mioport.elf_reader import parse_elf_bytes, parse_elf_stream
from mioport.env_diagnostic import run_full_environment_diagnostic
from mioport.file_synthesizer import synthesize_companion_files
from mioport.framework_analyzer import (
    audit_framework_layer,
    collect_framework_apks,
    collect_vintf_interfaces,
    is_core_framework_file,
    parse_build_prop,
)
from mioport.magisk_builder import build_magisk_module
from mioport.mio_sync import load_mio_project, lookup_fs_config, merge_fs_config_lines, parse_file_contexts, parse_fs_config
from mioport.models import DependencyItem, DependencyKind, FsConfigEntry, PortAction
from mioport.security import SecurityError, assert_safe_relative_path, safe_join, safe_shell_arg
from mioport.target_injector import inject_into_target
from mioport.xml_merger import merge_android_xml


def _build_minimal_axml(package_name: str, perm_name: str) -> bytes:
    """Build a minimal valid UTF-16 Android binary XML manifest for testing."""
    strings = ["manifest", "package", package_name, "uses-permission", "name", perm_name]
    encoded = [s.encode("utf-16-le") for s in strings]
    offsets = []
    blob = bytearray()
    for s, enc in zip(strings, encoded):
        offsets.append(len(blob))
        blob += struct.pack("<H", len(s)) + enc + b"\x00\x00"

    strings_start = 28 + len(strings) * 4
    pool_size = strings_start + len(blob)
    pool = struct.pack(
        "<HHIIIIII",
        0x0001, 28, pool_size,
        len(strings), 0, 0, strings_start, 0,
    )
    for off in offsets:
        pool += struct.pack("<I", off)
    pool += blob

    def _start_elem(tag_idx: int, attr_name_idx: int, attr_val_idx: int) -> bytes:
        attr = struct.pack(
            "<IIIHBBI",
            0xFFFFFFFF, attr_name_idx, attr_val_idx,
            8, 0, 0x03, attr_val_idx,
        )
        body = struct.pack("<IIHHH", 0xFFFFFFFF, tag_idx, 20, 20, 1) + b"\x00" * 6 + attr
        return struct.pack("<HHI", 0x0102, 16, 16 + len(body)) + struct.pack("<II", 1, 0xFFFFFFFF) + body

    m_elem = _start_elem(0, 1, 2)
    p_elem = _start_elem(3, 4, 5)
    total = 8 + len(pool) + len(m_elem) + len(p_elem)
    return struct.pack("<HHI", 0x0003, 8, total) + pool + m_elem + p_elem


def _build_minimal_elf64_arm64(needed_lib: str, soname: str) -> bytes:
    """Build a minimal ELF64 AArch64 binary with DT_NEEDED and DT_SONAME."""
    strtab = b"\x00" + needed_lib.encode("utf-8") + b"\x00" + soname.encode("utf-8") + b"\x00"
    needed_off = 1
    soname_off = 1 + len(needed_lib) + 1
    dyn = (
        struct.pack("<qQ", 1, needed_off)   # DT_NEEDED
        + struct.pack("<qQ", 14, soname_off) # DT_SONAME
        + struct.pack("<qQ", 0, 0)           # DT_NULL
    )
    shoff = 64
    strtab_off = shoff + 3 * 64
    dyn_off = strtab_off + len(strtab)
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<H", ehdr, 18, 183)  # EM_AARCH64
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HH", ehdr, 58, 64, 3)

    sh_null = b"\x00" * 64
    sh_str = bytearray(64)
    struct.pack_into("<I", sh_str, 4, 3)  # SHT_STRTAB
    struct.pack_into("<QQ", sh_str, 24, strtab_off, len(strtab))

    sh_dyn = bytearray(64)
    struct.pack_into("<I", sh_dyn, 4, 6)  # SHT_DYNAMIC
    struct.pack_into("<QQ", sh_dyn, 24, dyn_off, len(dyn))
    struct.pack_into("<I", sh_dyn, 40, 1)  # sh_link -> section 1 (strtab)

    return bytes(ehdr) + sh_null + bytes(sh_str) + bytes(sh_dyn) + strtab + dyn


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

    def test_fs_config_parse_merge_and_sar_lookup(self) -> None:
        raw = "system/system/priv-app/Camera/Camera.apk 0 0 0644\n# comment\n"
        parsed = parse_fs_config(raw)
        entry = lookup_fs_config(parsed, "system/priv-app/Camera/Camera.apk")
        self.assertIsNotNone(entry)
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

    def test_pure_python_axml_parser(self) -> None:
        axml = _build_minimal_axml("com.android.camera", "android.permission.CAMERA")
        parsed = parse_axml_manifest(axml)
        self.assertEqual(parsed.package_name, "com.android.camera")
        self.assertIn("android.permission.CAMERA", parsed.uses_permissions)

    def test_pure_python_elf64_parser(self) -> None:
        elf = _build_minimal_elf64_arm64("libcam_dep.so", "libcam_main.so")
        info = parse_elf_bytes(elf)
        self.assertEqual(info.abi, "arm64-v8a")
        self.assertTrue(info.is_64bit)
        self.assertEqual(info.needed, ["libcam_dep.so"])
        self.assertEqual(info.soname, "libcam_main.so")

    def test_xml_merger_preserves_target_and_blocks_xxe(self) -> None:
        tgt = (
            '<permissions><privapp-permissions package="com.a">'
            '<permission name="android.permission.READ_PHONE_STATE"/>'
            '</privapp-permissions></permissions>'
        )
        src = (
            '<permissions><privapp-permissions package="com.a">'
            '<permission name="android.permission.CAMERA"/>'
            '</privapp-permissions></permissions>'
        )
        merged = merge_android_xml(tgt, src)
        self.assertIn("READ_PHONE_STATE", merged)
        self.assertIn("CAMERA", merged)

        xxe = '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><permissions/>'
        self.assertEqual(merge_android_xml(tgt, xxe), tgt)

    def test_vintf_ignores_non_hal_name_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vintf = root / "vendor" / "etc" / "vintf"
            vintf.mkdir(parents=True)
            (vintf / "manifest.xml").write_text(
                "<manifest><name>not-a-hal</name><hal><name>android.hardware.camera.provider</name></hal></manifest>"
            )
            interfaces = collect_vintf_interfaces(load_mio_project(root))
            self.assertEqual(interfaces, ["android.hardware.camera.provider"])

    def test_end_to_end_extraction_merge_magisk_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "src"
            tgt = base / "tgt"
            bkp = base / "bkp"
            out_zip = base / "module.zip"

            # Source ROM with APK (embedded .so linking to system_ext/lib64/libcam_dep.so) + XML
            apk_dir = src / "system_ext" / "priv-app" / "MyCam"
            apk_dir.mkdir(parents=True)
            (src / "system_ext" / "lib64").mkdir(parents=True)
            (src / "system_ext" / "etc" / "permissions").mkdir(parents=True)
            (src / "system" ).mkdir(parents=True)
            (src / "system" / "build.prop").write_text("ro.build.version.sdk=35\nro.vndk.version=35\n")
            elf_main = _build_minimal_elf64_arm64("libcam_dep.so", "libcam_main.so")
            elf_dep = _build_minimal_elf64_arm64("libc.so", "libcam_dep.so")
            (src / "system_ext" / "lib64" / "libcam_dep.so").write_bytes(elf_dep)
            (src / "system_ext" / "etc" / "permissions" / "privapp-permissions-mycam.xml").write_text(
                '<permissions><privapp-permissions package="com.vendor.mycam">'
                '<permission name="android.permission.CAMERA"/>'
                '</privapp-permissions></permissions>'
            )
            with zipfile.ZipFile(apk_dir / "MyCam.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.vendor.mycam", "android.permission.CAMERA"))
                zf.writestr("lib/arm64-v8a/libcam_main.so", elf_main)

            # Target ROM with conflicting/existing XML + config/
            (tgt / "system").mkdir(parents=True)
            (tgt / "system" / "build.prop").write_text("ro.build.version.sdk=34\nro.vndk.version=34\n")
            (tgt / "system_ext" / "etc" / "permissions").mkdir(parents=True)
            tgt_xml = tgt / "system_ext" / "etc" / "permissions" / "privapp-permissions-mycam.xml"
            tgt_xml.write_text(
                '<permissions><privapp-permissions package="com.vendor.mycam">'
                '<permission name="android.permission.RECORD_AUDIO"/>'
                '</privapp-permissions></permissions>'
            )
            (tgt / "config").mkdir(parents=True)

            src_proj = load_mio_project(src)
            tgt_proj = load_mio_project(tgt)
            apks = scan_apks(src_proj)
            self.assertEqual(apks[0].package_name, "com.vendor.mycam")
            deps = resolve_dependency_closure(src_proj, apks[0])
            dep_paths = {d.relative_path for d in deps}
            self.assertIn("system_ext/lib64/libcam_dep.so", dep_paths)

            analysis = cross_analyze(src_proj, tgt_proj, deps)
            xml_item = next(a for a in analysis if a.dependency.relative_path.endswith(".xml"))
            self.assertEqual(xml_item.action, PortAction.MERGE_XML)
            self.assertIn("RECORD_AUDIO", xml_item.merged_content or "")
            self.assertIn("CAMERA", xml_item.merged_content or "")

            # Magisk output includes recovery updater-script & executable post-fs-data.sh
            build_magisk_module("mioport_mycam", "MioPort MyCam", "Test", analysis, out_zip)
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("META-INF/com/google/android/update-binary", names)
                self.assertIn("META-INF/com/google/android/updater-script", names)
                merged_in_zip = zf.read("system/system_ext/etc/permissions/privapp-permissions-mycam.xml").decode()
                self.assertIn("RECORD_AUDIO", merged_in_zip)
                self.assertIn("CAMERA", merged_in_zip)
                post_info = zf.getinfo("post-fs-data.sh")
                self.assertEqual((post_info.external_attr >> 16) & 0o777, 0o755)

            # Target atomic injection preserves merged XML and generates rollback covering config/
            manifest = inject_into_target(tgt_proj, analysis, bkp)
            self.assertIn("RECORD_AUDIO", tgt_xml.read_text())
            self.assertIn("CAMERA", tgt_xml.read_text())
            changed_paths = {c["path"] for c in manifest["changes"]}
            self.assertIn("config/mioport_merged_fs_config", changed_paths)
            self.assertIn("config/mioport_merged_file_contexts", changed_paths)

            # CLI port end-to-end works cleanly
            rc = cli_main([
                "port", str(src), str(tgt),
                "--package", "com.vendor.mycam",
                "--synthesize-companions",
                "--output-magisk", str(base / "cli_mod.zip"),
                "--log-dir", str(base / "logs"),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((base / "cli_mod.zip").is_file())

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

    def test_synthesize_companion_files_escapes_xml(self) -> None:
        files = synthesize_companion_files(
            package_name='com.evil"app',
            app_name="Test\nApp",
            missing_permissions=["android.permission.CAMERA"],
            missing_props={"persist.vendor.camera.privapp.list": "com.evil"},
            public_libs=["libcamxexternalformatutils.so"],
            include_init_rc=True,
        )
        paths = {f.relative_path for f in files}
        self.assertIn("product/etc/sysconfig/com.evil_app-hiddenapi.xml", paths)
        import xml.etree.ElementTree as ET
        sys_xml = next(f.content for f in files if f.relative_path.endswith("hiddenapi.xml"))
        root = ET.fromstring(sys_xml)
        self.assertEqual(root.find("hidden-api-whitelisted-app").attrib["package"], 'com.evil"app')
        self.assertNotIn('package="com.evil"app"', sys_xml)

    def test_seek_elf_and_deep_extraction_bundle(self) -> None:
        import io
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "src"
            tgt = base / "tgt"
            out_dir = base / "extracted"

            app_dir = src / "system_ext" / "priv-app" / "OpticaCamera"
            app_dir.mkdir(parents=True)
            (src / "system_ext" / "apex" / "com.android.camera" / "lib64").mkdir(parents=True)
            (src / "system_ext" / "etc").mkdir(parents=True)
            (src / "system_ext" / "etc" / "camera").mkdir(parents=True)

            elf_main = _build_minimal_elf64_arm64("libapex_cam.so", "liboptica.so")
            elf_apex = _build_minimal_elf64_arm64("libmissing_vendor.so", "libapex_cam.so")

            # Verify seek-based ELF stream matches byte parser
            stream_info = parse_elf_stream(io.BytesIO(elf_main), len(elf_main))
            self.assertEqual(stream_info.needed, ["libapex_cam.so"])
            self.assertEqual(stream_info.abi, "arm64-v8a")

            (src / "system_ext" / "apex" / "com.android.camera" / "lib64" / "libapex_cam.so").write_bytes(elf_apex)
            (src / "system_ext" / "etc" / "public.libraries-cam.txt").write_text("libapex_cam.so\n")
            (src / "system_ext" / "etc" / "camera" / "camera_config.json").write_text("{}")

            with zipfile.ZipFile(app_dir / "OpticaCamera.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("org.lineageos.aperture", "android.permission.CAMERA"))
                zf.writestr("lib/arm64-v8a/liboptica.so", elf_main)
            # Split APK in same directory
            with zipfile.ZipFile(app_dir / "split_config.arm64_v8a.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("org.lineageos.aperture", "android.permission.CAMERA"))

            # Target has same lib moved to product/lib64/
            (tgt / "product" / "lib64").mkdir(parents=True)
            (tgt / "product" / "lib64" / "libapex_cam.so").write_bytes(elf_apex)

            src_proj = load_mio_project(src)
            tgt_proj = load_mio_project(tgt)
            apks = scan_apks(src_proj, compute_sha=False)
            self.assertEqual(apks[0].sha256, "")
            src_idx = build_project_index(src_proj, apks=apks)
            tgt_idx = build_project_index(tgt_proj, apks=[])

            cam_apk = next(a for a in apks if a.name == "OpticaCamera")
            rep = resolve_dependency_report(src_proj, cam_apk, project_index=src_idx)
            paths = {d.relative_path for d in rep.items}
            self.assertIn("system_ext/priv-app/OpticaCamera/split_config.arm64_v8a.apk", paths)
            self.assertIn("system_ext/apex/com.android.camera/lib64/libapex_cam.so", paths)
            self.assertIn("system_ext/etc/public.libraries-cam.txt", paths)
            self.assertIn("system_ext/etc/camera/camera_config.json", paths)
            self.assertIn("libmissing_vendor.so", rep.unresolved_libs)

            analysis = cross_analyze(src_proj, tgt_proj, rep.items, target_index=tgt_idx)
            apex_item = next(a for a in analysis if a.dependency.relative_path.endswith("libapex_cam.so"))
            self.assertEqual(apex_item.action, PortAction.SKIP_IDENTICAL)
            self.assertEqual(apex_item.target_partition, "product")

            manifest = extract_raw_bundle(src_proj, rep.items, out_dir)
            self.assertTrue((out_dir / "manifest.json").is_file())
            self.assertTrue((out_dir / "SHA256SUMS").is_file())
            self.assertGreaterEqual(manifest["total_files"], 5)

            rc = cli_main([
                "extract", str(src),
                "--package", "OpticaCamera",
                "--out-dir", str(base / "cli_ext"),
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((base / "cli_ext" / "manifest.json").is_file())

    def test_miui_camera_companion_apks_in_magisk_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "src"
            tgt = base / "tgt"
            out_zip = base / "MiuiCam-Magisk.zip"

            # Source MIUI ROM with MiuiCamera, MiuiGallery (dex ref), CameraTools (helper), miuisystem.apk, and a manual extra APK
            cam_dir = src / "product" / "priv-app" / "MiuiCamera"
            gal_dir = src / "product" / "priv-app" / "MiuiGallery"
            ext_dir = src / "system_ext" / "priv-app" / "CameraExt"
            man_dir = src / "product" / "app" / "MiMediaEditor"
            fw_dir = src / "system" / "framework"
            lib_dir = src / "system_ext" / "lib64"
            for d in (cam_dir, gal_dir, ext_dir, man_dir, fw_dir, lib_dir):
                d.mkdir(parents=True)
            (tgt / "system").mkdir(parents=True)

            elf_ext = _build_minimal_elf64_arm64("libc.so", "libext_cam.so")
            (lib_dir / "libext_cam.so").write_bytes(elf_ext)
            (fw_dir / "miuisystem.apk").write_bytes(b"PK\x03\x04fw")

            with zipfile.ZipFile(cam_dir / "MiuiCamera.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.android.camera", "android.permission.CAMERA"))
                # Simulated DEX string referencing com.xiaomi.custom.cambridge
                zf.writestr("classes.dex", b"dex\n035\x00com.miui.gallery\x00com.xiaomi.custom.cambridge\x00")
            with zipfile.ZipFile(gal_dir / "MiuiGallery.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.miui.gallery", "android.permission.READ_MEDIA_IMAGES"))
            with zipfile.ZipFile(ext_dir / "CameraExt.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.xiaomi.custom.cambridge", "android.permission.CAMERA"))
                zf.writestr("lib/arm64-v8a/libbridge.so", _build_minimal_elf64_arm64("libext_cam.so", "libbridge.so"))
            with zipfile.ZipFile(man_dir / "MiMediaEditor.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.miui.mediaeditor", "android.permission.WRITE_EXTERNAL_STORAGE"))

            src_proj = load_mio_project(src)
            tgt_proj = load_mio_project(tgt)
            apks = scan_apks(src_proj)
            src_idx = build_project_index(src_proj, apks=apks)
            cam_apk = next(a for a in apks if a.name == "MiuiCamera")
            rep = resolve_dependency_report(src_proj, cam_apk, project_index=src_idx)

            paths = {d.relative_path for d in rep.items}
            self.assertIn("product/priv-app/MiuiCamera/MiuiCamera.apk", paths)
            self.assertIn("product/priv-app/MiuiGallery/MiuiGallery.apk", paths)
            self.assertIn("system_ext/priv-app/CameraExt/CameraExt.apk", paths)
            self.assertIn("product/app/MiMediaEditor/MiMediaEditor.apk", paths)
            # Companion APK native DT_NEEDED lib resolved too!
            self.assertIn("system_ext/lib64/libext_cam.so", paths)

            analysis = cross_analyze(src_proj, tgt_proj, rep.items)
            build_magisk_module("mioport_miuicamera", "MioPort MiuiCamera", "Test", analysis, out_zip)
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("system/product/priv-app/MiuiCamera/MiuiCamera.apk", names)
                self.assertIn("system/product/priv-app/MiuiGallery/MiuiGallery.apk", names)
                self.assertIn("system/system_ext/priv-app/CameraExt/CameraExt.apk", names)
                self.assertIn("system/product/app/MiMediaEditor/MiMediaEditor.apk", names)
                self.assertIn("system/system_ext/lib64/libext_cam.so", names)

    def test_framework_apks_bootloop_guard_and_camera_anti_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src = base / "src"
            tgt = base / "tgt"
            bkp = base / "bkp"
            out_zip = base / "MiuiCam-Safe.zip"

            # Source ROM: core framework-res.apk & services.jar + additive miuisystem.apk, framework-ext-res.apk, miui-cameraopt.jar
            src_fw = src / "system" / "framework"
            src_fw.mkdir(parents=True)
            (src_fw / "framework-res.apk").write_bytes(b"SRC_CORE_FW_RES")
            (src_fw / "services.jar").write_bytes(b"SRC_CORE_SERVICES")
            (src_fw / "miuisystem.apk").write_bytes(b"SRC_MIUI_SYS_APK")
            (src_fw / "framework-ext-res.apk").write_bytes(b"SRC_EXT_RES_APK")
            (src_fw / "miui-cameraopt.jar").write_bytes(b"SRC_CAMOPT_JAR")

            (src / "system" / "build.prop").write_text(
                "ro.build.version.sdk=35\nro.vndk.version=35\nro.product.mod_device=aurora_global\n"
            )
            (src / "vendor" / "etc" / "camera").mkdir(parents=True)
            (src / "vendor" / "etc" / "camera" / "miui_sat.json").write_text("{}")
            (src / "system_ext" / "lib64").mkdir(parents=True)
            (src / "system_ext" / "lib64" / "libmialgoengine.so").write_bytes(
                _build_minimal_elf64_arm64("libc.so", "libmialgoengine.so")
            )

            cam_dir = src / "product" / "priv-app" / "MiuiCamera"
            gal_dir = src / "product" / "priv-app" / "MiuiGallery"
            cam_dir.mkdir(parents=True)
            gal_dir.mkdir(parents=True)
            with zipfile.ZipFile(cam_dir / "MiuiCamera.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.android.camera", "android.permission.CAMERA"))
                zf.writestr("lib/arm64-v8a/libcamjni.so", _build_minimal_elf64_arm64("libmialgoengine.so", "libcamjni.so"))
                zf.writestr("classes.dex", b"dex\n035\x00com.miui.gallery\x00miui-cameraopt\x00")
            with zipfile.ZipFile(gal_dir / "MiuiGallery.apk", "w") as zf:
                zf.writestr("AndroidManifest.xml", _build_minimal_axml("com.miui.gallery", "android.permission.READ_MEDIA_IMAGES"))

            # Target ROM: different core framework-res.apk & services.jar + existing camera props CSV
            tgt_fw = tgt / "system" / "framework"
            tgt_fw.mkdir(parents=True)
            (tgt_fw / "framework-res.apk").write_bytes(b"TGT_CORE_FW_RES")
            (tgt_fw / "services.jar").write_bytes(b"TGT_CORE_SERVICES")
            (tgt / "system" / "build.prop").write_text(
                "ro.build.version.sdk=35\n"
                "ro.vndk.version=35\n"
                "persist.vendor.camera.privapp.list=org.lineageos.aperture\n"
                "vendor.camera.aux.packagelist=org.lineageos.aperture\n"
            )
            (tgt / "config").mkdir(parents=True)

            src_proj = load_mio_project(src)
            tgt_proj = load_mio_project(tgt)

            # 1. framework/*.apk scanning & core detection
            fw_apks = collect_framework_apks(src_proj)
            self.assertIn("system/framework/framework-res.apk", fw_apks)
            self.assertIn("system/framework/miuisystem.apk", fw_apks)
            self.assertTrue(is_core_framework_file("framework-res.apk"))
            self.assertTrue(is_core_framework_file("services.jar"))
            self.assertTrue(is_core_framework_file("boot-framework.jar"))
            self.assertFalse(is_core_framework_file("miuisystem.apk"))
            self.assertFalse(is_core_framework_file("framework-ext-res.apk"))
            self.assertFalse(is_core_framework_file("miui-cameraopt.jar"))

            apks = scan_apks(src_proj)
            self.assertTrue(any(a.app_type == "framework" and a.name == "framework-res" for a in apks))
            src_idx = build_project_index(src_proj, apks=apks)
            # Core framework-res must NOT enter generic companion package map
            self.assertNotIn("framework-res", src_idx.apks_by_package)

            # 2. Audit framework layer
            fw_audit = {e.filename: e for e in audit_framework_layer(src_proj, tgt_proj, {"miui-cameraopt"})}
            self.assertEqual(fw_audit["framework-res.apk"].status, "core_warning_never_inject")
            self.assertEqual(fw_audit["services.jar"].status, "core_warning_never_inject")
            self.assertEqual(fw_audit["miuisystem.apk"].status, "missing_additive")
            self.assertEqual(fw_audit["miui-cameraopt.jar"].status, "missing_additive")
            self.assertTrue(fw_audit["miui-cameraopt.jar"].referenced_by_apk)

            # 3. Diagnostic includes env-framework-apks
            checks = {c.check_id: c for c in run_full_environment_diagnostic(src_proj, tgt_proj)}
            self.assertIn("env-framework-apks", checks)
            self.assertEqual(checks["env-framework-apks"].status, "critical")

            # 4. Dependency extraction pulls additive framework APKs/JARs & never core files
            cam_apk = next(a for a in apks if a.name == "MiuiCamera")
            rep = resolve_dependency_report(src_proj, cam_apk, project_index=src_idx)
            dep_paths = {d.relative_path for d in rep.items}
            self.assertIn("system/framework/miuisystem.apk", dep_paths)
            self.assertIn("system/framework/framework-ext-res.apk", dep_paths)
            self.assertIn("system/framework/miui-cameraopt.jar", dep_paths)
            self.assertNotIn("system/framework/framework-res.apk", dep_paths)
            self.assertNotIn("system/framework/services.jar", dep_paths)

            # 5. Even if a user explicitly analyzes framework-res.apk, cross_analyze marks MANUAL_REVIEW and Magisk/Target refuse injection!
            forced_core = DependencyItem(
                kind=DependencyKind.APK,
                partition="system",
                relative_path="system/framework/framework-res.apk",
                size_bytes=15,
                sha256="deadbeef",
            )
            analysis = cross_analyze(src_proj, tgt_proj, rep.items + [forced_core])
            fw_res_item = next(a for a in analysis if a.dependency.relative_path.endswith("framework-res.apk"))
            self.assertEqual(fw_res_item.action, PortAction.MANUAL_REVIEW)
            self.assertEqual(fw_res_item.risk, "critical")

            # 6. Anti-crash companion bundle: CSV merge, linker exposure, companion privapp-permissions, CAMERA_PORT_REPORT.md
            companions = build_real_companions(src_proj, tgt_proj, cam_apk, include_init_rc=True, report=rep)
            by_rel = {c.relative_path: c.content for c in companions}
            self.assertIn("system.prop", by_rel)
            self.assertIn("persist.vendor.camera.privapp.list=org.lineageos.aperture,com.android.camera", by_rel["system.prop"])
            self.assertIn("vendor.camera.aux.packagelist=org.lineageos.aperture,com.android.camera", by_rel["system.prop"])
            self.assertIn("ro.product.mod_device=aurora_global", by_rel["system.prop"])
            self.assertIn("system_ext/etc/public.libraries-mioport.txt", by_rel)
            self.assertIn("libmialgoengine.so", by_rel["system_ext/etc/public.libraries-mioport.txt"])
            perm_xml = by_rel["system_ext/etc/permissions/privapp-permissions-com.android.camera.xml"]
            self.assertIn('package="com.android.camera"', perm_xml)
            self.assertIn('package="com.miui.gallery"', perm_xml)
            self.assertIn("CAMERA_PORT_REPORT.md", by_rel)
            self.assertIn("miui_sat.json", by_rel["CAMERA_PORT_REPORT.md"])
            self.assertIn("hal_camera_default", by_rel["sepolicy.rule"])

            # 7. Magisk ZIP excludes framework-res.apk, includes additive framework & puts CAMERA_PORT_REPORT.md at ZIP root
            build_magisk_module("mioport_cam_safe", "MioPort Cam Safe", "Test", analysis, out_zip, companion_files=companions)
            with zipfile.ZipFile(out_zip, "r") as zf:
                names = set(zf.namelist())
                self.assertNotIn("system/framework/framework-res.apk", names)
                self.assertIn("system/framework/miuisystem.apk", names)
                self.assertIn("system/framework/framework-ext-res.apk", names)
                self.assertIn("system/framework/miui-cameraopt.jar", names)
                self.assertIn("CAMERA_PORT_REPORT.md", names)
                self.assertNotIn("system/CAMERA_PORT_REPORT.md", names)

            # 8. Target injection also refuses overwriting target framework-res.apk & places report in config/
            inject_into_target(tgt_proj, analysis, bkp, companion_files=companions)
            self.assertEqual((tgt_fw / "framework-res.apk").read_bytes(), b"TGT_CORE_FW_RES")
            self.assertTrue((tgt / "config" / "mioport_CAMERA_PORT_REPORT.md").is_file())

    def test_strictly_offline_no_network_imports(self) -> None:
        src_dir = Path(__file__).resolve().parent.parent / "src" / "mioport"
        forbidden = re.compile(r"\b(urllib|requests|httpx|aiohttp|http\.client|websocket)\b")
        for py in src_dir.glob("*.py"):
            text = py.read_text(encoding="utf-8")
            self.assertIsNone(forbidden.search(text), f"Import reseau interdit detecte dans {py.name}")


if __name__ == "__main__":
    unittest.main()
