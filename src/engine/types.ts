export type PartitionName =
  | 'system'
  | 'system_ext'
  | 'product'
  | 'vendor'
  | 'odm'
  | 'my_product'
  | 'my_stock'
  | 'my_heytap'
  | 'mi_ext';

export type AppType = 'priv-app' | 'app' | 'overlay' | 'apex';

export type DependencyKind =
  | 'apk'
  | 'native_lib'
  | 'java_lib'
  | 'privapp_xml'
  | 'sysconfig_xml'
  | 'default_perm_xml'
  | 'overlay_rro'
  | 'vintf_hal'
  | 'init_rc'
  | 'sepolicy'
  | 'oat_artifact'
  | 'shared_res';

export type PortAction =
  | 'skip_identical'
  | 'include_new'
  | 'replace_system_only'
  | 'port_with_shim'
  | 'strip_oat'
  | 'merge_xml'
  | 'conflict_vendor'
  | 'patch_sepolicy'
  | 'manual_review';

export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface FsConfigEntry {
  path: string;
  uid: number;
  gid: number;
  mode: string;
  capabilities?: string;
}

export interface FileContextEntry {
  pattern: string;
  context: string;
}

export interface DependencyNode {
  id: string;
  kind: DependencyKind;
  partition: PartitionName;
  relativePath: string;
  name: string;
  sizeBytes: number;
  sha256: string;
  soname?: string;
  dtNeeded?: string[];
  neededBy: string[];
  abi?: string;
  vndkVersion?: string;
  selinuxContext: string;
  fsConfig: FsConfigEntry;
  isVendor: boolean;
  notes?: string;
  symbolDelta?: string[];
}

export interface ApkRecord {
  id: string;
  name: string;
  label: string;
  packageName: string;
  partition: PartitionName;
  relativePath: string;
  appType: AppType;
  sizeBytes: number;
  versionName: string;
  versionCode: number;
  minSdk: number;
  targetSdk: number;
  sha256: string;
  abis: string[];
  sharedUserId?: string;
  usesLibraries: string[];
  usesNativeLibraries: string[];
  hasOat: boolean;
  dependencies: DependencyNode[];
  signatureMismatchRisk?: boolean;
  rawFile?: File;
}

export interface EnvironmentProfile {
  buildProps: Record<string, string>;
  bootClasspath: string[];
  systemServerClasspath: string[];
  frameworkJars: string[];
  publicLibraries: string[];
  apexModules: string[];
  vintfInterfaces: string[];
  deviceFeatures: string[];
  macPermissionsKeys: string[];
}

export interface MioProjectSummary {
  id: string;
  name: string;
  rootPath: string;
  androidVersion: string;
  sdkLevel: number;
  vndkVersion: string;
  romSkin: string;
  socPlatform: string;
  signatureKey: string;
  isRealFolder: boolean;
  partitions: PartitionName[];
  fsConfig: Record<string, FsConfigEntry>;
  fileContexts: FileContextEntry[];
  apks: ApkRecord[];
  syncedAt: string;
  /** File map keyed by normalized relative path for real local target comparison */
  fileIndex: Record<string, { sizeBytes: number; sha256: string; file?: File }>;
  environment: EnvironmentProfile;
}

export interface CrossAnalysisRow {
  id: string;
  apkId: string;
  dependency: DependencyNode;
  targetExists: boolean;
  targetSha256: string | null;
  targetPartition: PartitionName | null;
  targetVndkVersion?: string;
  defaultAction: PortAction;
  action: PortAction;
  risk: RiskLevel;
  reason: string;
  vendorDelta?: string;
}

export interface CrossAnalysisSummary {
  total: number;
  toInclude: number;
  skippedIdentical: number;
  strippedOat: number;
  vendorConflicts: number;
  xmlMerges: number;
  sepolicyPatches: number;
  shimsRequired: number;
  estimatedMagiskBytes: number;
}

export type DiagnosticDomain =
  | 'framework'
  | 'props'
  | 'linker'
  | 'hal'
  | 'security'
  | 'features';

export type DiagnosticStatus = 'ok' | 'warn' | 'critical';

export interface SynthesizedFile {
  id: string;
  relativePath: string;
  content: string;
  mode: string;
  selinuxContext: string;
  purpose: string;
  domain: DiagnosticDomain;
  origin: 'auto' | 'custom';
  enabled: boolean;
}

export interface DiagnosticCheck {
  id: string;
  domain: DiagnosticDomain;
  status: DiagnosticStatus;
  title: string;
  sourceValue: string;
  targetValue: string;
  detail: string;
  missingItems: string[];
  recommendedFile?: Omit<SynthesizedFile, 'id' | 'enabled' | 'origin'>;
}

export interface GeneratedFile {
  path: string;
  content: string;
  executable?: boolean;
  binary?: Uint8Array;
}

export type LogLevel = 'INFO' | 'OK' | 'WARN' | 'ERROR';

export interface LogEntry {
  id: string;
  timestamp: string;
  level: LogLevel;
  phase: 'SYNC' | 'EXTRACT' | 'DIAG' | 'SYNTH' | 'CROSS' | 'MAGISK' | 'TARGET' | 'SECURITY' | 'LOG';
  message: string;
  detail?: string;
}

export interface FlawAuditItem {
  id: string;
  severity: 'critical' | 'high' | 'medium';
  category: string;
  title: string;
  failureMode: string;
  mitigation: string;
  enforcedIn: string;
}

export type NavSection =
  | 'overview'
  | 'extractor'
  | 'diagnostic'
  | 'cross'
  | 'outputs'
  | 'logs'
  | 'deb';
