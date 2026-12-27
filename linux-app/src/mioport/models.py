from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


class DependencyKind(str, Enum):
    APK = "apk"
    NATIVE_LIB = "native_lib"
    JAVA_LIB = "java_lib"
    PRIVAPP_XML = "privapp_xml"
    SYSCONFIG_XML = "sysconfig_xml"
    DEFAULT_PERM_XML = "default_perm_xml"
    OVERLAY_RRO = "overlay_rro"
    VINTF_HAL = "vintf_hal"
    INIT_RC = "init_rc"
    SEPOLICY = "sepolicy"
    OAT_ARTIFACT = "oat_artifact"
    SHARED_RES = "shared_res"


class PortAction(str, Enum):
    SKIP_IDENTICAL = "skip_identical"
    INCLUDE_NEW = "include_new"
    REPLACE_SYSTEM_ONLY = "replace_system_only"
    PORT_WITH_SHIM = "port_with_shim"
    STRIP_OAT = "strip_oat"
    MERGE_XML = "merge_xml"
    CONFLICT_VENDOR = "conflict_vendor"
    PATCH_SEPOLICY = "patch_sepolicy"
    MANUAL_REVIEW = "manual_review"


@dataclass(frozen=True)
class FsConfigEntry:
    path: str
    uid: int
    gid: int
    mode: str
    capabilities: Optional[str] = None


@dataclass(frozen=True)
class FileContextEntry:
    pattern: str
    context: str


@dataclass
class ApkEntry:
    name: str
    package_name: str
    partition: str
    relative_path: str
    app_type: str  # priv-app | app | overlay | apex
    size_bytes: int
    sha256: str
    version_name: str = ""
    version_code: int = 0
    min_sdk: int = 0
    target_sdk: int = 0
    abis: list[str] = field(default_factory=list)
    uses_permissions: list[str] = field(default_factory=list)
    uses_libraries: list[str] = field(default_factory=list)
    uses_native_libraries: list[str] = field(default_factory=list)
    has_oat: bool = False
    shared_user_id: Optional[str] = None
    overlay_target_package: Optional[str] = None
    queries_packages: list[str] = field(default_factory=list)
    provider_authorities: list[str] = field(default_factory=list)


@dataclass
class DependencyItem:
    kind: DependencyKind
    partition: str
    relative_path: str
    size_bytes: int
    sha256: str
    soname: Optional[str] = None
    needed_by: list[str] = field(default_factory=list)
    selinux_context: Optional[str] = None
    fs_config: Optional[FsConfigEntry] = None
    abi: Optional[str] = None
    is_vendor: bool = False


@dataclass
class CrossAnalysisItem:
    dependency: DependencyItem
    target_exists: bool
    target_sha256: Optional[str]
    target_partition: Optional[str]
    action: PortAction
    risk: str  # low | medium | high | critical
    reason: str
    source_path: Optional[Path] = None
    target_path: Optional[Path] = None
    merged_content: Optional[str] = None


@dataclass
class MioProject:
    root: Path
    name: str
    partitions: list[str]
    fs_config: dict[str, FsConfigEntry] = field(default_factory=dict)
    file_contexts: list[FileContextEntry] = field(default_factory=list)
    parts_info: dict[str, str] = field(default_factory=dict)
