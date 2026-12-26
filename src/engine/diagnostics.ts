import type {
  ApkRecord,
  DiagnosticCheck,
  MioProjectSummary,
  SynthesizedFile,
} from './types';

function safePkgSlug(pkg: string): string {
  return pkg.toLowerCase().replace(/[^a-z0-9._-]+/g, '_');
}

/**
 * Runs a complete offline 6-domain surgical diagnostic comparing the source
 * project + selected APK against the target ROM environment (framework,
 * build.prop, linker/VNDK/APEX, HAL/VINTF, SELinux/signatures, device features).
 */
export function runEnvironmentDiagnostic(
  source: MioProjectSummary,
  target: MioProjectSummary,
  apk?: ApkRecord
): DiagnosticCheck[] {
  const srcEnv = source.environment;
  const tgtEnv = target.environment;
  const pkg = apk?.packageName ?? 'com.mioport.app';
  const appName = apk?.name ?? 'Application';
  const slug = safePkgSlug(pkg);

  const checks: DiagnosticCheck[] = [];

  // 1. Framework JARs & BOOTCLASSPATH / SYSTEMSERVERCLASSPATH
  const tgtJarSet = new Set(tgtEnv.frameworkJars.map((j) => j.split('/').pop() || j));
  const missingJars = srcEnv.frameworkJars.filter((j) => {
    const file = j.split('/').pop() || j;
    return !tgtJarSet.has(file);
  });
  const missingUsesLibs = (apk?.usesLibraries ?? []).filter(
    (lib) => !tgtJarSet.has(`${lib}.jar`) && !tgtJarSet.has(lib)
  );
  const allMissingFw = Array.from(new Set([...missingUsesLibs, ...missingJars]));
  checks.push({
    id: 'diag-framework-jars',
    domain: 'framework',
    status: allMissingFw.length === 0 ? 'ok' : missingUsesLibs.length > 0 ? 'critical' : 'warn',
    title: 'JAR Framework & <uses-library> externes',
    sourceValue: `${srcEnv.frameworkJars.length} JAR`,
    targetValue: `${tgtEnv.frameworkJars.length} JAR (${allMissingFw.length} absent)`,
    detail:
      allMissingFw.length === 0
        ? 'Tous les JAR framework et bibliothèques Java partagées sont présents dans la cible.'
        : 'Des JAR requis hors APK manquent dans la cible : générer une exemption hiddenapi + inclure le JAR ou un stub compatible.',
    missingItems: allMissingFw,
    recommendedFile:
      allMissingFw.length > 0
        ? {
            relativePath: `product/etc/sysconfig/${slug}-hiddenapi.xml`,
            mode: '0644',
            selinuxContext: 'u:object_r:system_file:s0',
            purpose: 'Exemption hiddenapi & économie d’énergie pour éviter NoClassDefFoundError',
            domain: 'framework',
            content: [
              '<?xml version="1.0" encoding="utf-8"?>',
              '<config>',
              `    <hidden-api-whitelisted-app package="${pkg}"/>`,
              `    <allow-in-power-save package="${pkg}"/>`,
              `    <allow-implicit-broadcast action="android.intent.action.MEDIA_MOUNTED"/>`,
              '</config>',
              '',
            ].join('\n'),
          }
        : undefined,
  });

  // 2. BOOTCLASSPATH / SYSTEMSERVERCLASSPATH alignment
  const tgtBootSet = new Set(tgtEnv.bootClasspath);
  const missingBoot = srcEnv.bootClasspath.filter((b) => !tgtBootSet.has(b));
  checks.push({
    id: 'diag-bootclasspath',
    domain: 'framework',
    status: missingBoot.length === 0 ? 'ok' : 'warn',
    title: 'Alignement BOOTCLASSPATH & SYSTEMSERVERCLASSPATH',
    sourceValue: `${srcEnv.bootClasspath.length} entrées`,
    targetValue: `${tgtEnv.bootClasspath.length} entrées (${missingBoot.length} écart)`,
    detail:
      missingBoot.length === 0
        ? 'BOOTCLASSPATH aligné entre source et cible.'
        : 'Des JAR bootclasspath diffèrent : tout artefact oat/odex source doit impérativement être purgé (strip_oat).',
    missingItems: missingBoot,
  });

  // 3. System properties (build.prop)
  const missingProps: Record<string, string> = {};
  for (const [key, value] of Object.entries(srcEnv.buildProps)) {
    const isCriticalKey =
      key.startsWith('ro.miui.') ||
      key.startsWith('persist.vendor.camera.') ||
      key.startsWith('ro.vendor.audio.') ||
      key === 'ro.build.version.sdk' ||
      key === 'ro.vndk.version';
    if (!isCriticalKey) continue;
    if (!(key in tgtEnv.buildProps) || (key.startsWith('persist.vendor.') && tgtEnv.buildProps[key] !== value)) {
      missingProps[key] = value;
    }
  }
  const missingPropKeys = Object.keys(missingProps);
  checks.push({
    id: 'diag-build-props',
    domain: 'props',
    status: missingPropKeys.length === 0 ? 'ok' : 'warn',
    title: 'Propriétés build.prop & flags OEM requis',
    sourceValue: `${Object.keys(srcEnv.buildProps).length} clés`,
    targetValue: `${Object.keys(tgtEnv.buildProps).length} clés (${missingPropKeys.length} manquantes)`,
    detail:
      missingPropKeys.length === 0
        ? 'Toutes les clés système critiques sont déjà présentes dans la cible.'
        : 'Certaines propriétés système/feature flag sont absentes ou différentes et peuvent bloquer l’activation de fonctions dans l’APK.',
    missingItems: missingPropKeys.map((k) => `${k}=${missingProps[k]}`),
    recommendedFile:
      missingPropKeys.length > 0
        ? {
            relativePath: 'system.prop',
            mode: '0644',
            selinuxContext: 'u:object_r:system_file:s0',
            purpose: 'Injection des propriétés ro.* / persist.* requises par l’APK',
            domain: 'props',
            content: [
              `# Propriétés système générées par MioPort Studio pour ${appName}`,
              ...Object.entries(missingProps).map(([k, v]) => `${k}=${v}`),
              '',
            ].join('\n'),
          }
        : undefined,
  });

  // 4. Linker public.libraries.txt & VNDK namespace
  const tgtPubSet = new Set(tgtEnv.publicLibraries);
  const missingPub = srcEnv.publicLibraries.filter((lib) => !tgtPubSet.has(lib));
  const vndkMismatch = source.vndkVersion !== target.vndkVersion;
  checks.push({
    id: 'diag-linker-public',
    domain: 'linker',
    status: vndkMismatch ? 'critical' : missingPub.length > 0 ? 'warn' : 'ok',
    title: 'Namespaces linker, VNDK & public.libraries.txt',
    sourceValue: `VNDK ${source.vndkVersion} · ${srcEnv.publicLibraries.length} libs`,
    targetValue: `VNDK ${target.vndkVersion} · ${tgtEnv.publicLibraries.length} libs`,
    detail:
      !vndkMismatch && missingPub.length === 0
        ? 'Espaces de noms linker et bibliothèques publiques compatibles.'
        : 'Écart VNDK ou bibliothèques non exposées : un fichier public.libraries dédié permet au linker Android d’autoriser le chargement contrôlé.',
    missingItems: [
      ...(vndkMismatch ? [`VNDK ${source.vndkVersion} ≠ ${target.vndkVersion}`] : []),
      ...missingPub,
    ],
    recommendedFile:
      missingPub.length > 0 || vndkMismatch
        ? {
            relativePath: `system_ext/etc/public.libraries-${slug}.txt`,
            mode: '0644',
            selinuxContext: 'u:object_r:system_file:s0',
            purpose: 'Déclaration explicite des bibliothèques natives accessibles depuis le namespace système',
            domain: 'linker',
            content: [
              `# Généré par MioPort Studio pour ${appName} (${pkg})`,
              ...(missingPub.length > 0 ? missingPub : ['libOpenCL.so']),
              '',
            ].join('\n'),
          }
        : undefined,
  });

  // 5. APEX runtime modules
  const tgtApexSet = new Set(tgtEnv.apexModules);
  const missingApex = srcEnv.apexModules.filter((a) => !tgtApexSet.has(a));
  checks.push({
    id: 'diag-apex',
    domain: 'linker',
    status: missingApex.length === 0 ? 'ok' : 'warn',
    title: 'Environnement APEX (ART, Media, NeuralNetworks)',
    sourceValue: `${srcEnv.apexModules.length} APEX`,
    targetValue: `${tgtEnv.apexModules.length} APEX (${missingApex.length} absent)`,
    detail:
      missingApex.length === 0
        ? 'Environnement APEX cohérent avec la source.'
        : 'Des modules APEX diffèrent : éviter d’embarquer un APEX source brut (risque de bootloop), adapter via fallback système.',
    missingItems: missingApex,
  });

  // 6. HAL / VINTF interfaces & init.rc
  const tgtHalSet = new Set(tgtEnv.vintfInterfaces);
  const missingHal = srcEnv.vintfInterfaces.filter((h) => !tgtHalSet.has(h));
  checks.push({
    id: 'diag-vintf-hal',
    domain: 'hal',
    status: missingHal.length === 0 ? 'ok' : 'critical',
    title: 'Services HAL / VINTF (HIDL & AIDL) et init.rc',
    sourceValue: `${srcEnv.vintfInterfaces.length} interfaces`,
    targetValue: `${tgtEnv.vintfInterfaces.length} interfaces (${missingHal.length} absente)`,
    detail:
      missingHal.length === 0
        ? 'Toutes les interfaces HAL déclarées sont présentes dans la cible.'
        : 'Des daemons/interfaces vendor manquent dans la cible. Générer un fragment init.rc et vérifier la présence du binaire HAL avant flash.',
    missingItems: missingHal,
    recommendedFile:
      missingHal.length > 0
        ? {
            relativePath: `system_ext/etc/init/init.mioport.${slug}.rc`,
            mode: '0644',
            selinuxContext: 'u:object_r:system_file:s0',
            purpose: 'Fragment init.rc de préparation d’environnement et propriétés HAL au boot',
            domain: 'hal',
            content: [
              `# Fragment init.rc généré par MioPort Studio pour ${appName}`,
              'on post-fs-data',
              `    setprop persist.mioport.${slug}.ready 1`,
              ...missingHal.map((h) => `    # Interface HAL à vérifier dans vendor : ${h}`),
              '',
            ].join('\n'),
          }
        : undefined,
  });

  // 7. Permissions privilégiées & SELinux / Signature
  const sigConflict = Boolean(apk?.sharedUserId && source.signatureKey !== target.signatureKey);
  checks.push({
    id: 'diag-security-selinux',
    domain: 'security',
    status: sigConflict ? 'critical' : 'warn',
    title: 'Permissions privapp, SELinux & clé de signature',
    sourceValue: apk?.sharedUserId ? `${apk.sharedUserId} · ${source.signatureKey}` : source.signatureKey,
    targetValue: target.signatureKey,
    detail: sigConflict
      ? 'Conflit sharedUserId détecté entre clés plateforme différentes : ré-alignement de signature indispensable avant installation.'
      : 'Générer l’allowlist privapp-permissions et les règles sepolicy.rule minimales garantit l’absence de bootloop PermissionManager.',
    missingItems: sigConflict ? [`sharedUserId=${apk?.sharedUserId}`, `${source.signatureKey} ≠ ${target.signatureKey}`] : ['privapp-permissions allowlist', 'sepolicy.rule'],
    recommendedFile: {
      relativePath: `system_ext/etc/permissions/privapp-permissions-${slug}.xml`,
      mode: '0644',
      selinuxContext: 'u:object_r:system_file:s0',
      purpose: 'Allowlist obligatoire des permissions privilégiées (Android 9+)',
      domain: 'security',
      content: [
        '<?xml version="1.0" encoding="utf-8"?>',
        '<permissions>',
        `    <privapp-permissions package="${pkg}">`,
        '        <permission name="android.permission.CAMERA"/>',
        '        <permission name="android.permission.WRITE_SECURE_SETTINGS"/>',
        '        <permission name="android.permission.INTERACT_ACROSS_USERS"/>',
        '        <permission name="android.permission.START_ACTIVITIES_FROM_BACKGROUND"/>',
        '    </privapp-permissions>',
        '</permissions>',
        '',
      ].join('\n'),
    },
  });

  // 8. Device features XML
  const tgtFeatSet = new Set(tgtEnv.deviceFeatures.map((f) => f.split('/').pop() || f));
  const missingFeatures = srcEnv.deviceFeatures.filter(
    (f) => !tgtFeatSet.has(f.split('/').pop() || f)
  );
  checks.push({
    id: 'diag-device-features',
    domain: 'features',
    status: missingFeatures.length === 0 ? 'ok' : 'warn',
    title: 'Profils matériels & device_features XML',
    sourceValue: `${srcEnv.deviceFeatures.length} fichiers`,
    targetValue: `${tgtEnv.deviceFeatures.length} fichiers (${missingFeatures.length} absent)`,
    detail:
      missingFeatures.length === 0
        ? 'Tous les profils hardware XML sont présents.'
        : 'Des fichiers device_features / android.hardware.*.xml manquent dans la cible : certaines options (Leica, HDR10+, Dolby) resteront masquées sans déclaration.',
    missingItems: missingFeatures,
    recommendedFile:
      missingFeatures.length > 0
        ? {
            relativePath: 'sepolicy.rule',
            mode: '0644',
            selinuxContext: 'u:object_r:system_file:s0',
            purpose: 'Règles SELinux minimales autorisant la lecture des fichiers de configuration matériel',
            domain: 'features',
            content: [
              `# Règles SELinux générées par MioPort Studio pour ${appName} (${pkg})`,
              'allow priv_app vendor_file file { read open getattr map execute }',
              'allow system_app vendor_configs_file file { read open getattr }',
              'allow priv_app hal_camera_default binder call',
              '',
            ].join('\n'),
          }
        : undefined,
  });

  return checks;
}

export function materializeRecommendedFile(check: DiagnosticCheck): SynthesizedFile | null {
  if (!check.recommendedFile) return null;
  return {
    id: `auto-${check.id}`,
    ...check.recommendedFile,
    origin: 'auto',
    enabled: true,
  };
}
