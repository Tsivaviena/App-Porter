import type {
  ApkRecord,
  AppType,
  DependencyKind,
  DependencyNode,
  FileContextEntry,
  FsConfigEntry,
  MioProjectSummary,
  PartitionName,
} from './types';
import { computeSha256Hex } from './security';

export const KNOWN_PARTITIONS: PartitionName[] = [
  'system',
  'system_ext',
  'product',
  'vendor',
  'odm',
  'my_product',
  'my_stock',
  'my_heytap',
  'mi_ext',
];

export function parseFsConfig(text: string): Record<string, FsConfigEntry> {
  const map: Record<string, FsConfigEntry> = {};
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    const relPath = parts[0].replace(/^\/+/, '');
    const uid = Number.parseInt(parts[1], 10);
    const gid = Number.parseInt(parts[2], 10);
    if (Number.isNaN(uid) || Number.isNaN(gid)) continue;
    const mode = parts[3];
    const capabilities = parts[4];
    map[relPath] = { path: relPath, uid, gid, mode, capabilities };
  }
  return map;
}

export function parseFileContexts(text: string): FileContextEntry[] {
  const list: FileContextEntry[] = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    list.push({ pattern: parts[0], context: parts[parts.length - 1] });
  }
  return list;
}

export function resolveSelinuxContext(
  relPath: string,
  contexts: FileContextEntry[]
): string {
  const candidate = '/' + relPath.replace(/^\/+/, '');
  for (let i = contexts.length - 1; i >= 0; i--) {
    try {
      const rx = new RegExp(`^${contexts[i].pattern}$`);
      if (rx.test(candidate)) return contexts[i].context;
    } catch {
      // Skip invalid regex line safely
    }
  }
  if (candidate.startsWith('/vendor/') || candidate.startsWith('/odm/')) {
    return 'u:object_r:vendor_file:s0';
  }
  if (candidate.includes('/etc/init/')) {
    return 'u:object_r:system_file:s0';
  }
  return 'u:object_r:system_file:s0';
}

export function mergeFsConfig(
  existing: Record<string, FsConfigEntry>,
  additions: FsConfigEntry[]
): string {
  const merged: Record<string, FsConfigEntry> = { ...existing };
  for (const entry of additions) {
    merged[entry.path.replace(/^\/+/, '')] = entry;
  }
  return (
    Object.keys(merged)
      .sort()
      .map((key) => {
        const e = merged[key];
        return e.capabilities
          ? `${e.path} ${e.uid} ${e.gid} ${e.mode} ${e.capabilities}`
          : `${e.path} ${e.uid} ${e.gid} ${e.mode}`;
      })
      .join('\n') + '\n'
  );
}

export function mergeFileContexts(
  existing: FileContextEntry[],
  additions: FileContextEntry[]
): string {
  const seen = new Set(existing.map((e) => `${e.pattern}::${e.context}`));
  const lines = existing.map((e) => `${e.pattern} ${e.context}`);
  for (const add of additions) {
    const key = `${add.pattern}::${add.context}`;
    if (!seen.has(key)) {
      seen.add(key);
      lines.push(`${add.pattern} ${add.context}`);
    }
  }
  return lines.join('\n') + '\n';
}

function detectPartition(parts: string[]): PartitionName | null {
  for (const part of KNOWN_PARTITIONS) {
    if (parts[0] === part) return part;
  }
  return null;
}

function detectAppType(relPath: string): AppType | null {
  if (relPath.includes('/priv-app/')) return 'priv-app';
  if (relPath.includes('/app/')) return 'app';
  if (relPath.includes('/overlay/')) return 'overlay';
  if (relPath.includes('/apex/')) return 'apex';
  return null;
}

/**
 * Scans a real unpacked MIO Kitchen directory picked via <input webkitdirectory>.
 */
export async function scanBrowserDirectory(
  fileList: FileList,
  roleLabel: string
): Promise<MioProjectSummary> {
  const files = Array.from(fileList);
  const firstRel = files[0]?.webkitRelativePath || roleLabel;
  const projectName = firstRel.split('/')[0] || roleLabel;

  const partitionSet = new Set<PartitionName>();
  const fsConfig: Record<string, FsConfigEntry> = {};
  const fileContexts: FileContextEntry[] = [];
  const fileIndex: Record<string, { sizeBytes: number; sha256: string; file?: File }> = {};

  const apkFiles: Array<{ file: File; partition: PartitionName; rel: string; appType: AppType }> = [];
  const configCandidates: Array<{ file: File; partition: PartitionName; rel: string }> = [];
  const libCandidates: Array<{ file: File; partition: PartitionName; rel: string }> = [];
  const oatCandidates: Array<{ file: File; partition: PartitionName; rel: string }> = [];

  for (const file of files) {
    const parts = file.webkitRelativePath.split('/').slice(1);
    if (parts.length === 0) continue;

    // Normalize SAR system/system/...
    const normalizedParts =
      parts[0] === 'system' && parts[1] === 'system' ? ['system', ...parts.slice(2)] : parts;
    const rel = normalizedParts.join('/');

    if (normalizedParts[0] === 'config') {
      if (rel.endsWith('_fs_config')) {
        Object.assign(fsConfig, parseFsConfig(await file.text()));
      } else if (rel.endsWith('_file_contexts')) {
        fileContexts.push(...parseFileContexts(await file.text()));
      }
      continue;
    }

    const partition = detectPartition(normalizedParts);
    if (!partition) continue;
    partitionSet.add(partition);

    // Lightweight metadata indexing; compute SHA-256 lazily for APKs/configs/libs
    fileIndex[rel] = {
      sizeBytes: file.size,
      sha256: `size_${file.size}`,
      file,
    };

    if (rel.toLowerCase().endsWith('.apk')) {
      const appType = detectAppType('/' + rel);
      if (appType) {
        apkFiles.push({ file, partition, rel, appType });
      }
    } else if (
      rel.includes('/etc/permissions/') ||
      rel.includes('/etc/sysconfig/') ||
      rel.includes('/etc/default-permissions/') ||
      rel.includes('/etc/init/')
    ) {
      configCandidates.push({ file, partition, rel });
    } else if (rel.endsWith('.so')) {
      libCandidates.push({ file, partition, rel });
    } else if (rel.endsWith('.odex') || rel.endsWith('.vdex') || rel.endsWith('.art')) {
      oatCandidates.push({ file, partition, rel });
    }
  }

  // Cap hashing batch cleanly for very large ROM folders while keeping all APK entries listed
  const apks: ApkRecord[] = [];
  for (let idx = 0; idx < apkFiles.length; idx++) {
    const entry = apkFiles[idx];
    const dirPath = entry.rel.slice(0, entry.rel.lastIndexOf('/'));
    const folderName = dirPath.split('/').pop() || entry.file.name.replace(/\.apk$/i, '');
    const stem = entry.file.name.replace(/\.apk$/i, '');
    const hash =
      entry.file.size <= 35 * 1024 * 1024
        ? await computeSha256Hex(await entry.file.arrayBuffer())
        : `large_${entry.file.size}_${entry.file.lastModified}`;
    fileIndex[entry.rel].sha256 = hash;

    const deps: DependencyNode[] = [
      {
        id: `${entry.rel}`,
        kind: 'apk',
        partition: entry.partition,
        relativePath: entry.rel,
        name: entry.file.name,
        sizeBytes: entry.file.size,
        sha256: hash,
        neededBy: ['root'],
        selinuxContext: resolveSelinuxContext(entry.rel, fileContexts),
        fsConfig: fsConfig[entry.rel] || {
          path: entry.rel,
          uid: 0,
          gid: 0,
          mode: '0644',
        },
        isVendor: entry.partition === 'vendor' || entry.partition === 'odm',
      },
    ];

    // Attach adjacent native .so libs inside APK folder
    const abis = new Set<string>();
    for (const lib of libCandidates) {
      if (lib.rel.startsWith(dirPath + '/')) {
        const abiMatch = lib.rel.match(/\/lib\/([^/]+)\//);
        if (abiMatch) abis.add(abiMatch[1]);
        const libHash =
          lib.file.size <= 15 * 1024 * 1024
            ? await computeSha256Hex(await lib.file.arrayBuffer())
            : `large_${lib.file.size}`;
        fileIndex[lib.rel].sha256 = libHash;
        deps.push({
          id: lib.rel,
          kind: 'native_lib',
          partition: lib.partition,
          relativePath: lib.rel,
          name: lib.file.name,
          sizeBytes: lib.file.size,
          sha256: libHash,
          soname: lib.file.name,
          neededBy: [entry.rel],
          abi: abiMatch?.[1],
          selinuxContext: resolveSelinuxContext(lib.rel, fileContexts),
          fsConfig: fsConfig[lib.rel] || { path: lib.rel, uid: 0, gid: 0, mode: '0644' },
          isVendor: lib.partition === 'vendor' || lib.partition === 'odm',
        });
      }
    }

    // Attach adjacent oat artifacts
    let hasOat = false;
    for (const oat of oatCandidates) {
      if (oat.rel.startsWith(dirPath + '/')) {
        hasOat = true;
        deps.push({
          id: oat.rel,
          kind: 'oat_artifact',
          partition: oat.partition,
          relativePath: oat.rel,
          name: oat.file.name,
          sizeBytes: oat.file.size,
          sha256: `oat_${oat.file.size}_${oat.file.lastModified}`,
          neededBy: [entry.rel],
          selinuxContext: resolveSelinuxContext(oat.rel, fileContexts),
          fsConfig: fsConfig[oat.rel] || { path: oat.rel, uid: 0, gid: 0, mode: '0644' },
          isVendor: oat.partition === 'vendor' || oat.partition === 'odm',
          notes: 'Pré-compilation ART liée au boot image source',
        });
      }
    }

    // Attach matching permissions / sysconfig / init.rc XMLs
    const lowStem = stem.toLowerCase();
    const lowFolder = folderName.toLowerCase();
    for (const cfg of configCandidates) {
      const lowName = cfg.file.name.toLowerCase();
      if (lowName.includes(lowStem) || lowName.includes(lowFolder)) {
        let kind: DependencyKind = 'privapp_xml';
        if (cfg.rel.includes('/sysconfig/')) kind = 'sysconfig_xml';
        else if (cfg.rel.includes('/default-permissions/')) kind = 'default_perm_xml';
        else if (cfg.rel.includes('/init/')) kind = 'init_rc';
        const cfgHash = await computeSha256Hex(await cfg.file.arrayBuffer());
        fileIndex[cfg.rel].sha256 = cfgHash;
        deps.push({
          id: cfg.rel,
          kind,
          partition: cfg.partition,
          relativePath: cfg.rel,
          name: cfg.file.name,
          sizeBytes: cfg.file.size,
          sha256: cfgHash,
          neededBy: [entry.rel],
          selinuxContext: resolveSelinuxContext(cfg.rel, fileContexts),
          fsConfig: fsConfig[cfg.rel] || { path: cfg.rel, uid: 0, gid: 0, mode: '0644' },
          isVendor: cfg.partition === 'vendor' || cfg.partition === 'odm',
        });
      }
    }

    apks.push({
      id: `apk-${idx}-${folderName}`,
      name: stem,
      label: stem,
      packageName: folderName,
      partition: entry.partition,
      relativePath: entry.rel,
      appType: entry.appType,
      sizeBytes: entry.file.size,
      versionName: 'Local',
      versionCode: 0,
      minSdk: 31,
      targetSdk: 34,
      sha256: hash,
      abis: abis.size > 0 ? Array.from(abis).sort() : ['arm64-v8a'],
      usesLibraries: [],
      usesNativeLibraries: [],
      hasOat,
      dependencies: deps,
      rawFile: entry.file,
    });
  }

  const buildProps: Record<string, string> = {};
  const frameworkJars: string[] = [];
  const publicLibraries: string[] = [];
  const apexModules: string[] = [];
  const vintfInterfaces: string[] = [];
  const deviceFeatures: string[] = [];

  for (const file of files) {
    const parts = file.webkitRelativePath.split('/').slice(1);
    if (parts.length === 0) continue;
    const norm = parts[0] === 'system' && parts[1] === 'system' ? ['system', ...parts.slice(2)] : parts;
    const rel = norm.join('/');

    if (rel.endsWith('build.prop')) {
      const text = await file.text();
      for (const raw of text.split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith('#') || !line.includes('=')) continue;
        const idx = line.indexOf('=');
        buildProps[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
      }
    } else if (rel.includes('/framework/') && rel.endsWith('.jar')) {
      frameworkJars.push(rel);
    } else if (rel.includes('/etc/public.libraries') && rel.endsWith('.txt')) {
      const text = await file.text();
      for (const raw of text.split(/\r?\n/)) {
        const entry = raw.trim().split(/\s+/)[0];
        if (entry && !entry.startsWith('#') && !publicLibraries.includes(entry)) {
          publicLibraries.push(entry);
        }
      }
    } else if (rel.includes('/apex/') && (rel.endsWith('.apex') || rel.endsWith('.capex'))) {
      apexModules.push(norm[norm.length - 1]);
    } else if (rel.includes('/etc/vintf/') && rel.endsWith('.xml')) {
      const text = await file.text();
      const matches = text.match(/<name>([^<]+)<\/name>/g) || [];
      for (const m of matches) {
        const val = m.replace(/<\/?name>/g, '');
        if (!vintfInterfaces.includes(val)) vintfInterfaces.push(val);
      }
    } else if (rel.includes('/etc/device_features/') && rel.endsWith('.xml')) {
      deviceFeatures.push(rel);
    }
  }

  return {
    id: `local-${projectName}-${Date.now()}`,
    name: projectName,
    rootPath: `/${projectName}`,
    androidVersion: buildProps['ro.build.version.release']
      ? `Android ${buildProps['ro.build.version.release']}`
      : 'Détecté (dossier local)',
    sdkLevel: Number.parseInt(buildProps['ro.build.version.sdk'] || '34', 10) || 34,
    vndkVersion: buildProps['ro.vndk.version'] ? `v${buildProps['ro.vndk.version']}` : 'Local',
    romSkin: 'Projet MIO Kitchen',
    socPlatform: buildProps['ro.board.platform'] || 'Auto-détecté',
    signatureKey: 'Non vérifiée (binaire local)',
    isRealFolder: true,
    partitions: Array.from(partitionSet),
    fsConfig,
    fileContexts,
    apks: apks.sort((a, b) => a.name.localeCompare(b.name)),
    syncedAt: new Date().toISOString(),
    fileIndex,
    environment: {
      buildProps,
      bootClasspath: [],
      systemServerClasspath: [],
      frameworkJars: frameworkJars.sort(),
      publicLibraries: publicLibraries.sort(),
      apexModules: Array.from(new Set(apexModules)).sort(),
      vintfInterfaces: vintfInterfaces.sort(),
      deviceFeatures: deviceFeatures.sort(),
      macPermissionsKeys: [],
    },
  };
}
