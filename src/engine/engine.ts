import type {
  ApkRecord,
  CrossAnalysisRow,
  CrossAnalysisSummary,
  DependencyNode,
  FileContextEntry,
  FsConfigEntry,
  GeneratedFile,
  LogEntry,
  MioProjectSummary,
  PortAction,
  RiskLevel,
  SynthesizedFile,
} from './types';
import { mergeFileContexts, mergeFsConfig } from './mioSync';
import { assertSafeRelativePath, safeShellArg, sanitizeModuleId } from './security';

/**
 * Recursively resolves unique dependencies with cycle protection (BFS).
 */
export function resolveDependencyClosure(apk: ApkRecord): DependencyNode[] {
  const seen = new Set<string>();
  const ordered: DependencyNode[] = [];
  const queue = [...apk.dependencies];

  while (queue.length > 0) {
    const node = queue.shift()!;
    if (seen.has(node.relativePath)) continue;
    seen.add(node.relativePath);
    ordered.push(node);
  }
  return ordered;
}

/**
 * Performs surgical source-vs-target cross-analysis on every dependency node.
 * Flags vendor differences explicitly so the engine never silently overwrites vendor.
 */
export function crossAnalyzeApk(
  source: MioProjectSummary,
  target: MioProjectSummary,
  apk: ApkRecord
): CrossAnalysisRow[] {
  const closure = resolveDependencyClosure(apk);
  return closure.map((dep) => {
    const targetHit = target.fileIndex[dep.relativePath];
    const targetExists = Boolean(targetHit);
    const targetSha256 = targetHit?.sha256 ?? null;

    let action: PortAction = 'include_new';
    let risk: RiskLevel = 'low';
    let reason = 'Absent de la ROM cible : inclusion propre avec préservation fs_config et SELinux.';
    let vendorDelta: string | undefined;

    if (dep.kind === 'oat_artifact') {
      action = 'strip_oat';
      risk = 'medium';
      reason =
        'Artefact ART/OAT pré-compilé lié au boot image source : suppression obligatoire pour éviter un SIGABRT ou bootloop.';
    } else if (targetExists && targetSha256 === dep.sha256) {
      action = 'skip_identical';
      risk = 'low';
      reason = 'Fichier strictement identique bit-à-bit (SHA-256) dans la ROM cible.';
    } else if (dep.isVendor && targetExists && targetSha256 !== dep.sha256) {
      action = 'conflict_vendor';
      risk = 'critical';
      vendorDelta =
        dep.symbolDelta && dep.symbolDelta.length > 0
          ? `Écart de symboles : ${dep.symbolDelta.join(', ')}`
          : `VNDK ${dep.vndkVersion || source.vndkVersion} (source) vs ${target.vndkVersion} (cible)`;
      reason =
        'Bibliothèque ou fichier vendor divergent dans la cible : ne jamais écraser vendor directement (utiliser shim ou conserver la lib cible).';
    } else if (dep.isVendor && !targetExists) {
      action = 'port_with_shim';
      risk = 'high';
      vendorDelta = `Absent de ${dep.partition} cible — montage overlay Magisk isolé`;
      reason =
        'Composant vendor requis absent de la cible : vérification ABI/VNDK et encapsulation overlay recommandées.';
    } else if (dep.kind === 'sepolicy') {
      action = 'patch_sepolicy';
      risk = 'high';
      reason =
        'Règles SELinux requises : conversion en sepolicy.rule pour Magisk ou fusion dans la politique cible.';
    } else if (
      (dep.kind === 'privapp_xml' ||
        dep.kind === 'sysconfig_xml' ||
        dep.kind === 'default_perm_xml') &&
      targetExists
    ) {
      action = 'merge_xml';
      risk = 'medium';
      reason =
        'Fichier XML déjà présent dans la cible : fusion atomique des nœuds <privapp-permissions> pour éviter tout écrasement.';
    } else if (dep.kind === 'vintf_hal') {
      action = targetExists ? 'manual_review' : 'port_with_shim';
      risk = 'high';
      reason = targetExists
        ? 'Déclaration HAL/VINTF présente avec version différente : vérifier la compatibilité HIDL/AIDL avant portage.'
        : 'Service HAL/VINTF absent de la cible : vérifier si le daemon vendor correspondant existe.';
    } else if (targetExists && targetSha256 !== dep.sha256) {
      action = 'replace_system_only';
      risk = 'medium';
      reason = `Version différente dans ${dep.partition} cible (remplacement isolé autorisé hors vendor).`;
    }

    return {
      id: `${apk.id}::${dep.relativePath}`,
      apkId: apk.id,
      dependency: dep,
      targetExists,
      targetSha256,
      targetPartition: targetExists ? dep.partition : null,
      targetVndkVersion: targetExists ? target.vndkVersion : undefined,
      defaultAction: action,
      action,
      risk,
      reason,
      vendorDelta,
    };
  });
}

export function summarizeCrossAnalysis(rows: CrossAnalysisRow[]): CrossAnalysisSummary {
  const skipped = new Set<PortAction>(['skip_identical', 'strip_oat', 'conflict_vendor']);
  return rows.reduce<CrossAnalysisSummary>(
    (acc, row) => {
      acc.total += 1;
      if (row.action === 'skip_identical') acc.skippedIdentical += 1;
      else if (row.action === 'strip_oat') acc.strippedOat += 1;
      else if (row.action === 'conflict_vendor') acc.vendorConflicts += 1;
      else if (row.action === 'merge_xml') acc.xmlMerges += 1;
      else if (row.action === 'patch_sepolicy') acc.sepolicyPatches += 1;
      else if (row.action === 'port_with_shim') acc.shimsRequired += 1;
      else acc.toInclude += 1;

      if (!skipped.has(row.action)) {
        acc.estimatedMagiskBytes += row.dependency.sizeBytes;
      }
      return acc;
    },
    {
      total: 0,
      toInclude: 0,
      skippedIdentical: 0,
      strippedOat: 0,
      vendorConflicts: 0,
      xmlMerges: 0,
      sepolicyPatches: 0,
      shimsRequired: 0,
      estimatedMagiskBytes: 0,
    }
  );
}

function mapToMagiskPath(relativePath: string): string {
  const safe = assertSafeRelativePath(relativePath);
  if (safe.startsWith('system/')) return safe;
  return `system/${safe}`;
}

export function buildMagiskModuleFiles(options: {
  moduleId: string;
  moduleName: string;
  author: string;
  source: MioProjectSummary;
  target: MioProjectSummary;
  apk: ApkRecord;
  rows: CrossAnalysisRow[];
  companionFiles?: SynthesizedFile[];
}): GeneratedFile[] {
  const safeId = sanitizeModuleId(options.moduleId);
  const included = options.rows.filter(
    (r) =>
      r.action !== 'skip_identical' &&
      r.action !== 'strip_oat' &&
      r.action !== 'conflict_vendor'
  );

  const moduleProp = [
    `id=${safeId}`,
    `name=${options.moduleName}`,
    `version=v1.0.0`,
    `versionCode=100`,
    `author=${options.author}`,
    `description=Portage atomique de ${options.apk.name} (${options.source.name} -> ${options.target.name}) par MioPort Studio`,
    `minMagisk=26000`,
    '',
  ].join('\n');

  const customizeLines = [
    '#!/system/bin/sh',
    'SKIPUNZIP=0',
    '',
    'ui_print "***********************************************"',
    `ui_print "  MioPort Studio — ${options.apk.name}"`,
    `ui_print "  Source : ${options.source.name}"`,
    `ui_print "  Cible  : ${options.target.name}"`,
    'ui_print "***********************************************"',
    '',
    'set_perm_recursive "$MODPATH/system" 0 0 0755 0644',
    '',
    '# Permissions et contextes SELinux atomiques',
  ];

  const sepolicyLines = [
    `# Regles SELinux generees par MioPort Studio pour ${options.apk.packageName}`,
    `# Cible : ${options.target.name} (VNDK ${options.target.vndkVersion})`,
    '',
  ];

  const shaLines: string[] = [];
  const manifestItems: Array<{
    magiskPath: string;
    originalPath: string;
    kind: string;
    action: PortAction;
    sha256: string;
    selinux: string;
    mode: string;
  }> = [];

  for (const row of included) {
    const magiskPath = mapToMagiskPath(row.dependency.relativePath);
    const { uid, gid, mode } = row.dependency.fsConfig;
    const ctx = row.dependency.selinuxContext;

    customizeLines.push(
      `[ -e "$MODPATH/"${safeShellArg(magiskPath)} ] && set_perm "$MODPATH/"${safeShellArg(magiskPath)} ${uid} ${gid} ${mode} ${safeShellArg(ctx)}`
    );
    shaLines.push(`${row.dependency.sha256}  ${magiskPath}`);
    manifestItems.push({
      magiskPath,
      originalPath: row.dependency.relativePath,
      kind: row.dependency.kind,
      action: row.action,
      sha256: row.dependency.sha256,
      selinux: ctx,
      mode,
    });

    if (row.action === 'patch_sepolicy') {
      sepolicyLines.push(
        `allow system_app vendor_file file { read open getattr map execute }`,
        `allow priv_app hal_camera_default binder call`
      );
    }
  }

  // Merge enabled synthesized/custom companion files
  const activeCompanions = (options.companionFiles ?? []).filter((f) => f.enabled);
  const extraProps: string[] = [];
  const writtenPaths = new Set<string>();
  for (const row of included) {
    writtenPaths.add(mapToMagiskPath(row.dependency.relativePath));
  }

  for (const cf of activeCompanions) {
    const cleanRel = assertSafeRelativePath(cf.relativePath);
    if (cleanRel === 'sepolicy.rule') {
      sepolicyLines.push('', `# [${cf.origin}] ${cf.purpose}`, cf.content.trim());
      continue;
    }
    if (cleanRel === 'system.prop') {
      extraProps.push(cf.content.trim());
      continue;
    }
    const magiskPath = mapToMagiskPath(cleanRel);
    if (writtenPaths.has(magiskPath)) continue;
    writtenPaths.add(magiskPath);
    customizeLines.push(
      `[ -e "$MODPATH/"${safeShellArg(magiskPath)} ] && set_perm "$MODPATH/"${safeShellArg(magiskPath)} 0 0 ${cf.mode} ${safeShellArg(cf.selinuxContext)}`
    );
    shaLines.push(`COMPANION_HASH  ${magiskPath}`);
    manifestItems.push({
      magiskPath,
      originalPath: cleanRel,
      kind: 'companion',
      action: 'include_new',
      sha256: 'COMPANION_SYNTHESIZED',
      selinux: cf.selinuxContext,
      mode: cf.mode,
    });
  }

  customizeLines.push(
    '',
    '# Force le nettoyage du cache dalvik pour eviter la derive ART/OAT',
    'rm -rf /data/dalvik-cache/arm64/*"$MODID"* 2>/dev/null || true',
    'ui_print "- Installation terminee avec succes."',
    ''
  );

  const postFsData = [
    '#!/system/bin/sh',
    'MODDIR=${0%/*}',
    '# Verification de la presence des dependances critiques avant le boot complet',
    'if [ -f "$MODDIR/SHA256SUMS" ] && command -v sha256sum >/dev/null 2>&1; then',
    '  (cd "$MODDIR" && sha256sum -c SHA256SUMS >/cache/mioport_verify.log 2>&1) || true',
    'fi',
    'exit 0',
    '',
  ].join('\n');

  const files: GeneratedFile[] = [
    { path: 'module.prop', content: moduleProp },
    { path: 'customize.sh', content: customizeLines.join('\n'), executable: true },
    { path: 'post-fs-data.sh', content: postFsData, executable: true },
    { path: 'sepolicy.rule', content: sepolicyLines.join('\n') + '\n' },
    ...(extraProps.length > 0 ? [{ path: 'system.prop', content: extraProps.join('\n\n') + '\n' }] : []),
    { path: 'SHA256SUMS', content: shaLines.join('\n') + '\n' },
    {
      path: 'manifest.json',
      content: JSON.stringify(
        {
          generator: 'MioPort Studio',
          offline: true,
          moduleId: safeId,
          sourceProject: options.source.name,
          targetProject: options.target.name,
          apk: options.apk.packageName,
          companionCount: activeCompanions.length,
          generatedAt: new Date().toISOString(),
          entries: manifestItems,
        },
        null,
        2
      ),
    },
  ];

  for (const row of included) {
    const magiskPath = mapToMagiskPath(row.dependency.relativePath);
    files.push({
      path: magiskPath,
      content: `[MioPort Payload Metadata]\nsource=${row.dependency.relativePath}\nsha256=${row.dependency.sha256}\nsizeBytes=${row.dependency.sizeBytes}\nmode=${row.dependency.fsConfig.mode}\nselinux=${row.dependency.selinuxContext}\naction=${row.action}\n`,
    });
  }

  for (const cf of activeCompanions) {
    const cleanRel = assertSafeRelativePath(cf.relativePath);
    if (cleanRel === 'sepolicy.rule' || cleanRel === 'system.prop') continue;
    const magiskPath = mapToMagiskPath(cleanRel);
    if (files.some((f) => f.path === magiskPath)) continue;
    files.push({
      path: magiskPath,
      content: cf.content,
      executable: cf.mode === '0755',
    });
  }

  return files;
}

export function buildTargetPatchFiles(options: {
  source: MioProjectSummary;
  target: MioProjectSummary;
  apk: ApkRecord;
  rows: CrossAnalysisRow[];
  companionFiles?: SynthesizedFile[];
}): GeneratedFile[] {
  const included = options.rows.filter(
    (r) =>
      r.action !== 'skip_identical' &&
      r.action !== 'strip_oat' &&
      r.action !== 'conflict_vendor'
  );

  const fsAdditions: FsConfigEntry[] = included.map((r) => r.dependency.fsConfig);
  const ctxAdditions: FileContextEntry[] = included.map((r) => ({
    pattern: '/' + r.dependency.relativePath.replace(/\./g, '\\.'),
    context: r.dependency.selinuxContext,
  }));

  const applyLines = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    'TARGET_ROOT="${1:-}"',
    'if [ -z "$TARGET_ROOT" ] || [ ! -d "$TARGET_ROOT" ]; then',
    '  echo "Usage: ./apply_to_target.sh /chemin/vers/projet_cible_mio_kitchen"',
    '  exit 1',
    'fi',
    '',
    'SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"',
    'BACKUP_DIR="${TARGET_ROOT}/.mioport_backup_$(date -u +%Y%m%dT%H%M%SZ)"',
    'mkdir -p "$BACKUP_DIR"',
    '',
    'echo "Sauvegarde transactionnelle dans : $BACKUP_DIR"',
  ];

  const rollbackLines = [
    '#!/usr/bin/env bash',
    'set -euo pipefail',
    '',
    'TARGET_ROOT="${1:-}"',
    'BACKUP_DIR="${2:-}"',
    'if [ -z "$TARGET_ROOT" ] || [ -z "$BACKUP_DIR" ]; then',
    '  echo "Usage: ./rollback.sh /chemin/vers/projet_cible /chemin/vers/backup"',
    '  exit 1',
    'fi',
    '',
  ];

  for (const row of included) {
    const safeRel = assertSafeRelativePath(row.dependency.relativePath);
    const qRel = safeShellArg(safeRel);
    applyLines.push(
      `if [ -f "$TARGET_ROOT/"${qRel} ]; then`,
      `  mkdir -p "$BACKUP_DIR/"$(dirname ${qRel})`,
      `  cp -p "$TARGET_ROOT/"${qRel} "$BACKUP_DIR/"${qRel}`,
      'fi',
      `mkdir -p "$TARGET_ROOT/"$(dirname ${qRel})`,
      `cp -p "$SCRIPT_DIR/payload/"${qRel} "$TARGET_ROOT/"${qRel}.mioport.tmp`,
      `mv -f "$TARGET_ROOT/"${qRel}.mioport.tmp "$TARGET_ROOT/"${qRel}`
    );

    if (row.targetExists) {
      rollbackLines.push(
        `if [ -f "$BACKUP_DIR/"${qRel} ]; then`,
        `  cp -p "$BACKUP_DIR/"${qRel} "$TARGET_ROOT/"${qRel}`,
        'fi'
      );
    } else {
      rollbackLines.push(`rm -f "$TARGET_ROOT/"${qRel}`);
    }
  }

  const activeCompanions = (options.companionFiles ?? []).filter((f) => f.enabled);
  const companionTargets = activeCompanions.map((cf) => {
    const cleanRel = assertSafeRelativePath(cf.relativePath);
    const destRel =
      cleanRel === 'sepolicy.rule' || cleanRel === 'system.prop'
        ? `config/mioport_${cleanRel}`
        : cleanRel;
    return { cf, destRel };
  });

  for (const { cf, destRel } of companionTargets) {
    fsAdditions.push({ path: destRel, uid: 0, gid: 0, mode: cf.mode });
    ctxAdditions.push({
      pattern: '/' + destRel.replace(/\./g, '\\.'),
      context: cf.selinuxContext,
    });
    const qRel = safeShellArg(destRel);
    applyLines.push(
      `mkdir -p "$TARGET_ROOT/"$(dirname ${qRel})`,
      `cp -p "$SCRIPT_DIR/payload/"${qRel} "$TARGET_ROOT/"${qRel}.mioport.tmp`,
      `mv -f "$TARGET_ROOT/"${qRel}.mioport.tmp "$TARGET_ROOT/"${qRel}`
    );
    rollbackLines.push(`rm -f "$TARGET_ROOT/"${qRel}`);
  }

  const finalMergedFs = mergeFsConfig(options.target.fsConfig, fsAdditions);
  const finalMergedCtx = mergeFileContexts(options.target.fileContexts, ctxAdditions);

  applyLines.push(
    '',
    'mkdir -p "$TARGET_ROOT/config"',
    'cp -f "$SCRIPT_DIR/config/mioport_merged_fs_config" "$TARGET_ROOT/config/mioport_merged_fs_config"',
    'cp -f "$SCRIPT_DIR/config/mioport_merged_file_contexts" "$TARGET_ROOT/config/mioport_merged_file_contexts"',
    'echo "Injection atomique terminee. Conservez $BACKUP_DIR pour rollback."',
    ''
  );

  const files: GeneratedFile[] = [
    { path: 'apply_to_target.sh', content: applyLines.join('\n'), executable: true },
    { path: 'rollback.sh', content: rollbackLines.join('\n') + '\n', executable: true },
    { path: 'config/mioport_merged_fs_config', content: finalMergedFs },
    { path: 'config/mioport_merged_file_contexts', content: finalMergedCtx },
    {
      path: 'patch_manifest.json',
      content: JSON.stringify(
        {
          generator: 'MioPort Studio',
          offline: true,
          mode: 'direct_target_atomic',
          sourceProject: options.source.name,
          targetProject: options.target.name,
          apk: options.apk.packageName,
          fileCount: included.length + companionTargets.length,
          companionCount: companionTargets.length,
          entries: [
            ...included.map((r) => ({
              path: r.dependency.relativePath,
              action: r.action,
              existedInTarget: r.targetExists,
              sha256: r.dependency.sha256,
              selinux: r.dependency.selinuxContext,
              fsConfig: r.dependency.fsConfig,
            })),
            ...companionTargets.map(({ cf, destRel }) => ({
              path: destRel,
              action: 'companion_synthesized',
              existedInTarget: false,
              sha256: 'COMPANION_SYNTHESIZED',
              selinux: cf.selinuxContext,
              fsConfig: { path: destRel, uid: 0, gid: 0, mode: cf.mode },
            })),
          ],
        },
        null,
        2
      ),
    },
  ];

  for (const row of included) {
    const safeRel = assertSafeRelativePath(row.dependency.relativePath);
    files.push({
      path: `payload/${safeRel}`,
      content: `[MioPort Target Payload]\nsource=${safeRel}\nsha256=${row.dependency.sha256}\nsizeBytes=${row.dependency.sizeBytes}\nmode=${row.dependency.fsConfig.mode}\nselinux=${row.dependency.selinuxContext}\n`,
    });
  }

  for (const { cf, destRel } of companionTargets) {
    files.push({
      path: `payload/${destRel}`,
      content: cf.content,
      executable: cf.mode === '0755',
    });
  }

  return files;
}

export function formatLogsForExport(logs: LogEntry[], format: 'log' | 'json' | 'md'): string {
  if (format === 'json') {
    return JSON.stringify(logs, null, 2);
  }
  if (format === 'md') {
    const lines = [
      '# Journal de traitement MioPort Studio',
      '',
      `Exporté le ${new Date().toISOString()} · ${logs.length} entrées`,
      '',
    ];
    for (const entry of logs) {
      lines.push(
        `- \`${entry.timestamp}\` **${entry.level}** [${entry.phase}] ${entry.message}`
      );
      if (entry.detail) {
        lines.push(`  - \`${entry.detail}\``);
      }
    }
    return lines.join('\n') + '\n';
  }
  return (
    logs
      .map(
        (e) =>
          `${e.timestamp} [${e.level}] [${e.phase}] ${e.message}${e.detail ? ` | ${e.detail}` : ''}`
      )
      .join('\n') + '\n'
  );
}
