from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from .security import assert_safe_relative_path, atomic_write_text, safe_join


@dataclass
class CompanionFile:
    relative_path: str
    content: str
    mode: str = "0644"
    selinux_context: str = "u:object_r:system_file:s0"
    purpose: str = ""


def synthesize_companion_files(
    package_name: str,
    app_name: str,
    missing_permissions: list[str] | None = None,
    missing_props: dict[str, str] | None = None,
    public_libs: list[str] | None = None,
    hal_interfaces: list[str] | None = None,
    include_init_rc: bool = False,
) -> list[CompanionFile]:
    """Generate mandatory companion files required for clean injection and boot."""
    safe_pkg = "".join(c if c.isalnum() or c in "._-" else "_" for c in package_name.lower())
    files: list[CompanionFile] = []

    perms = missing_permissions or [
        "android.permission.CAMERA",
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.INTERACT_ACROSS_USERS",
    ]
    perm_lines = [
        '<?xml version="1.0" encoding="utf-8"?>',
        "<permissions>",
        f'    <privapp-permissions package="{package_name}">',
    ]
    for p in perms:
        perm_lines.append(f'        <permission name="{p}"/>')
    perm_lines.extend(["    </privapp-permissions>", "</permissions>", ""])
    files.append(
        CompanionFile(
            relative_path=f"system_ext/etc/permissions/privapp-permissions-{safe_pkg}.xml",
            content="\n".join(perm_lines),
            purpose="Allowlist des permissions privilegiees Android 9+",
        )
    )

    sysconfig_content = "\n".join(
        [
            '<?xml version="1.0" encoding="utf-8"?>',
            "<config>",
            f'    <hidden-api-whitelisted-app package="{package_name}"/>',
            f'    <allow-in-power-save package="{package_name}"/>',
            "</config>",
            "",
        ]
    )
    files.append(
        CompanionFile(
            relative_path=f"product/etc/sysconfig/{safe_pkg}-hiddenapi.xml",
            content=sysconfig_content,
            purpose="Exemption hiddenapi et economie d'energie",
        )
    )

    sepolicy_lines = [
        f"# Regles SELinux minimales generees pour {app_name} ({package_name})",
        "allow priv_app vendor_file file { read open getattr map execute }",
        "allow system_app vendor_configs_file file { read open getattr }",
    ]
    for hal in hal_interfaces or []:
        sepolicy_lines.append(f"# Verification HAL : {hal}")
    files.append(
        CompanionFile(
            relative_path="sepolicy.rule",
            content="\n".join(sepolicy_lines) + "\n",
            purpose="Politique SELinux minimale compatible Magisk",
        )
    )

    if missing_props:
        prop_lines = [f"# Proprietes requises pour {app_name}"]
        for k, v in sorted(missing_props.items()):
            prop_lines.append(f"{k}={v}")
        files.append(
            CompanionFile(
                relative_path="system.prop",
                content="\n".join(prop_lines) + "\n",
                purpose="Proprietes systeme manquantes (ro.* / persist.*)",
            )
        )

    if public_libs:
        lib_lines = [f"# Exposition linker namespace pour {app_name}"] + sorted(set(public_libs))
        files.append(
            CompanionFile(
                relative_path=f"system_ext/etc/public.libraries-{safe_pkg}.txt",
                content="\n".join(lib_lines) + "\n",
                purpose="Exposition explicite des libs .so a travers le linker",
            )
        )

    if include_init_rc:
        rc_content = "\n".join(
            [
                f"# Fragment init genere par MioPort Studio pour {app_name}",
                "on post-fs-data",
                f"    setprop persist.mioport.{safe_pkg}.ready 1",
                "",
            ]
        )
        files.append(
            CompanionFile(
                relative_path=f"system_ext/etc/init/init.mioport.{safe_pkg}.rc",
                content=rc_content,
                purpose="Trigger init.rc d'environnement",
            )
        )

    return files


def write_companion_files(out_dir: Path, files: list[CompanionFile]) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for cf in files:
        clean_rel = assert_safe_relative_path(cf.relative_path)
        dest = safe_join(out_dir, clean_rel)
        atomic_write_text(dest, cf.content, mode=int(cf.mode, 8))
        written.append(dest)
    return written
