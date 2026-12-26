import test from 'node:test';
import assert from 'node:assert/strict';
import {
  assertSafeRelativePath,
  EngineSecurityError,
  safeShellArg,
  sanitizeModuleId,
} from './security';
import {
  mergeFileContexts,
  mergeFsConfig,
  parseFileContexts,
  parseFsConfig,
  resolveSelinuxContext,
} from './mioSync';
import {
  buildMagiskModuleFiles,
  buildTargetPatchFiles,
  crossAnalyzeApk,
  formatLogsForExport,
  resolveDependencyClosure,
  summarizeCrossAnalysis,
} from './engine';
import { DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT } from './demoData';
import {
  materializeRecommendedFile,
  runEnvironmentDiagnostic,
} from './diagnostics';

test('assertSafeRelativePath blocks directory traversal and null bytes', () => {
  assert.throws(() => assertSafeRelativePath('../etc/passwd'), EngineSecurityError);
  assert.throws(() => assertSafeRelativePath('system/../../vendor/lib.so'), EngineSecurityError);
  assert.throws(() => assertSafeRelativePath('system/app/foo\0bar.apk'), EngineSecurityError);
  assert.throws(() => assertSafeRelativePath('~/secret'), EngineSecurityError);
});

test('assertSafeRelativePath normalizes clean paths', () => {
  assert.equal(
    assertSafeRelativePath('/system_ext/priv-app/MiuiCamera/MiuiCamera.apk'),
    'system_ext/priv-app/MiuiCamera/MiuiCamera.apk'
  );
  assert.equal(
    assertSafeRelativePath('product\\overlay\\Test.apk'),
    'product/overlay/Test.apk'
  );
});

test('safeShellArg strictly POSIX-quotes spaces and metacharacters', () => {
  assert.equal(safeShellArg('system/app/My App; rm -rf /'), "'system/app/My App; rm -rf /'");
  assert.equal(safeShellArg("a'b"), "'a'\\''b'");
});

test('sanitizeModuleId keeps only safe Magisk identifier characters', () => {
  assert.equal(sanitizeModuleId('MioPort: MiuiCamera (v2)!'), 'mioport_miuicamera_v2');
  assert.equal(sanitizeModuleId('  MiuiCamera / HyperOS 2  '), 'miuicamera_hyperos_2');
});

test('parseFsConfig and mergeFsConfig preserve permissions and capabilities', () => {
  const parsed = parseFsConfig(
    'system_ext/priv-app/Cam/Cam.apk 0 0 0644\n# ignore comment\nsystem/bin/tool 0 2000 0755 cap_net_raw=ep\n'
  );
  assert.equal(parsed['system_ext/priv-app/Cam/Cam.apk'].mode, '0644');
  assert.equal(parsed['system/bin/tool'].capabilities, 'cap_net_raw=ep');

  const merged = mergeFsConfig(parsed, [
    { path: 'system_ext/lib64/libcam.so', uid: 0, gid: 0, mode: '0644' },
  ]);
  assert.ok(merged.includes('system_ext/lib64/libcam.so 0 0 0644'));
  assert.ok(merged.includes('system/bin/tool 0 2000 0755 cap_net_raw=ep'));
});

test('parseFileContexts and resolveSelinuxContext match specific patterns', () => {
  const ctx = parseFileContexts(
    '/system_ext(/.*)? u:object_r:system_file:s0\n/vendor/lib64/hw(/.*)? u:object_r:same_process_hal_file:s0\n'
  );
  assert.equal(
    resolveSelinuxContext('vendor/lib64/hw/camera.qcom.so', ctx),
    'u:object_r:same_process_hal_file:s0'
  );
  assert.equal(
    resolveSelinuxContext('system_ext/lib64/libtest.so', ctx),
    'u:object_r:system_file:s0'
  );

  const merged = mergeFileContexts(ctx, [
    { pattern: '/product/overlay(/.*)?', context: 'u:object_r:system_file:s0' },
  ]);
  assert.ok(merged.includes('/product/overlay(/.*)? u:object_r:system_file:s0'));
});

test('crossAnalyzeApk detects vendor conflict, identical skip, oat strip, and xml merge', () => {
  const camera = DEMO_SOURCE_PROJECT.apks.find((a) => a.name === 'MiuiCamera');
  assert.ok(camera);

  const closure = resolveDependencyClosure(camera);
  assert.equal(closure.length, 12);

  const rows = crossAnalyzeApk(DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT, camera);
  const byName = new Map(rows.map((r) => [r.dependency.name, r]));

  assert.equal(byName.get('libcamxexternalformatutils.so')?.action, 'conflict_vendor');
  assert.equal(byName.get('libcamxexternalformatutils.so')?.risk, 'critical');
  assert.equal(byName.get('libOpenCL.so')?.action, 'skip_identical');
  assert.equal(byName.get('MiuiCamera.odex')?.action, 'strip_oat');
  assert.equal(byName.get('privapp-permissions-miuicamera.xml')?.action, 'merge_xml');
  assert.equal(byName.get('system_ext_sepolicy.cil')?.action, 'patch_sepolicy');

  const summary = summarizeCrossAnalysis(rows);
  assert.equal(summary.vendorConflicts, 1);
  assert.equal(summary.skippedIdentical, 1);
  assert.equal(summary.strippedOat, 1);
  assert.equal(summary.xmlMerges, 1);
});

test('buildMagiskModuleFiles excludes vendor conflict, identical, and oat artifacts', () => {
  const camera = DEMO_SOURCE_PROJECT.apks.find((a) => a.name === 'MiuiCamera')!;
  const rows = crossAnalyzeApk(DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT, camera);
  const files = buildMagiskModuleFiles({
    moduleId: 'mioport_miuicamera',
    moduleName: 'MioPort MiuiCamera',
    author: 'Daniel',
    source: DEMO_SOURCE_PROJECT,
    target: DEMO_TARGET_PROJECT,
    apk: camera,
    rows,
  });

  const paths = new Set(files.map((f) => f.path));
  assert.ok(paths.has('module.prop'));
  assert.ok(paths.has('customize.sh'));
  assert.ok(paths.has('sepolicy.rule'));
  assert.ok(paths.has('SHA256SUMS'));
  assert.ok(paths.has('manifest.json'));
  assert.ok(!paths.has('system/vendor/lib64/libcamxexternalformatutils.so'));
  assert.ok(!paths.has('system/vendor/lib64/libOpenCL.so'));
  assert.ok(!paths.has('system/system_ext/priv-app/MiuiCamera/oat/arm64/MiuiCamera.odex'));
  assert.ok(paths.has('system/system_ext/priv-app/MiuiCamera/MiuiCamera.apk'));
});

test('buildTargetPatchFiles emits atomic apply script, rollback script, and merged configs', () => {
  const camera = DEMO_SOURCE_PROJECT.apks.find((a) => a.name === 'MiuiCamera')!;
  const rows = crossAnalyzeApk(DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT, camera);
  const files = buildTargetPatchFiles({
    source: DEMO_SOURCE_PROJECT,
    target: DEMO_TARGET_PROJECT,
    apk: camera,
    rows,
  });

  const apply = files.find((f) => f.path === 'apply_to_target.sh');
  const rollback = files.find((f) => f.path === 'rollback.sh');
  assert.ok(apply && apply.content.includes('.mioport.tmp') && apply.content.includes('mv -f'));
  assert.ok(rollback && rollback.content.includes('BACKUP_DIR'));
  assert.ok(files.some((f) => f.path === 'config/mioport_merged_fs_config'));
  assert.ok(files.some((f) => f.path === 'config/mioport_merged_file_contexts'));
});

test('formatLogsForExport formats log, json, and markdown cleanly', () => {
  const sample = [
    {
      id: '1',
      timestamp: '2026-12-26T10:00:00Z',
      level: 'INFO' as const,
      phase: 'EXTRACT' as const,
      message: 'Scan terminé',
      detail: '6 APKs',
    },
  ];
  assert.ok(formatLogsForExport(sample, 'log').includes('[INFO] [EXTRACT] Scan terminé'));
  assert.ok(formatLogsForExport(sample, 'md').includes('# Journal de traitement'));
  assert.equal(JSON.parse(formatLogsForExport(sample, 'json')).length, 1);
});

test('runEnvironmentDiagnostic detects framework, props, linker, HAL, and feature gaps', () => {
  const camera = DEMO_SOURCE_PROJECT.apks.find((a) => a.name === 'MiuiCamera')!;
  const checks = runEnvironmentDiagnostic(DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT, camera);
  const byId = new Map(checks.map((c) => [c.id, c]));

  assert.equal(byId.get('diag-framework-jars')?.status, 'critical');
  assert.equal(byId.get('diag-linker-public')?.status, 'critical');
  assert.equal(byId.get('diag-vintf-hal')?.status, 'critical');
  assert.equal(byId.get('diag-build-props')?.status, 'warn');
  assert.ok(byId.get('diag-build-props')?.recommendedFile?.relativePath === 'system.prop');
  assert.ok(byId.get('diag-linker-public')?.recommendedFile?.relativePath.includes('public.libraries'));
});

test('synthesized companion files are bundled into both Magisk module and Target patch', () => {
  const camera = DEMO_SOURCE_PROJECT.apks.find((a) => a.name === 'MiuiCamera')!;
  const rows = crossAnalyzeApk(DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT, camera);
  const checks = runEnvironmentDiagnostic(DEMO_SOURCE_PROJECT, DEMO_TARGET_PROJECT, camera);
  const companions = checks
    .map((c) => materializeRecommendedFile(c))
    .filter((f): f is NonNullable<typeof f> => f !== null);

  companions.push({
    id: 'custom-1',
    relativePath: 'system_ext/etc/custom_mioport_hint.conf',
    content: 'enable_leica=1\n',
    mode: '0644',
    selinuxContext: 'u:object_r:system_file:s0',
    purpose: 'Config personnalisée',
    domain: 'features',
    origin: 'custom',
    enabled: true,
  });

  const magisk = buildMagiskModuleFiles({
    moduleId: 'mioport_miuicamera',
    moduleName: 'MioPort MiuiCamera',
    author: 'Daniel',
    source: DEMO_SOURCE_PROJECT,
    target: DEMO_TARGET_PROJECT,
    apk: camera,
    rows,
    companionFiles: companions,
  });
  const magiskPaths = new Set(magisk.map((f) => f.path));
  assert.ok(magiskPaths.has('system.prop'));
  assert.ok(magiskPaths.has('sepolicy.rule'));
  assert.ok(magiskPaths.has('system/system_ext/etc/custom_mioport_hint.conf'));
  assert.ok(magiskPaths.has('system/system_ext/etc/public.libraries-com.android.camera.txt'));

  const targetPatch = buildTargetPatchFiles({
    source: DEMO_SOURCE_PROJECT,
    target: DEMO_TARGET_PROJECT,
    apk: camera,
    rows,
    companionFiles: companions,
  });
  const targetPaths = new Set(targetPatch.map((f) => f.path));
  assert.ok(targetPaths.has('payload/config/mioport_system.prop'));
  assert.ok(targetPaths.has('payload/config/mioport_sepolicy.rule'));
  assert.ok(targetPaths.has('payload/system_ext/etc/custom_mioport_hint.conf'));
});
