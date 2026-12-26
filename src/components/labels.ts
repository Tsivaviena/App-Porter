import type { DependencyKind, PortAction, RiskLevel } from '../engine/types';

export const DEP_KIND_LABELS: Record<DependencyKind, string> = {
  apk: 'APK',
  native_lib: 'Lib native (.so)',
  java_lib: 'Lib Java (.jar)',
  privapp_xml: 'Privapp XML',
  sysconfig_xml: 'Sysconfig XML',
  default_perm_xml: 'Permissions défaut',
  overlay_rro: 'Overlay RRO',
  vintf_hal: 'HAL / VINTF',
  init_rc: 'Script init.rc',
  sepolicy: 'SELinux CIL',
  oat_artifact: 'Artefact OAT',
  shared_res: 'Ressource partagée',
};

export const PORT_ACTION_LABELS: Record<PortAction, string> = {
  skip_identical: 'Ignorer (identique)',
  include_new: 'Inclure (nouveau)',
  replace_system_only: 'Remplacer (système)',
  port_with_shim: 'Porter avec shim',
  strip_oat: 'Supprimer OAT',
  merge_xml: 'Fusionner XML',
  conflict_vendor: 'Bloquer (conflit vendor)',
  patch_sepolicy: 'Convertir en sepolicy.rule',
  manual_review: 'Vérification manuelle',
};

export const PORT_ACTION_STYLES: Record<PortAction, string> = {
  skip_identical: 'text-slate-500 dark:text-slate-400',
  include_new: 'text-emerald-700 dark:text-emerald-400 font-medium',
  replace_system_only: 'text-blue-700 dark:text-blue-400 font-medium',
  port_with_shim: 'text-amber-700 dark:text-amber-400 font-medium',
  strip_oat: 'text-amber-700 dark:text-amber-400 font-medium',
  merge_xml: 'text-blue-700 dark:text-blue-400 font-medium',
  conflict_vendor: 'text-red-700 dark:text-red-400 font-semibold',
  patch_sepolicy: 'text-amber-700 dark:text-amber-400 font-medium',
  manual_review: 'text-red-700 dark:text-red-400 font-medium',
};

export const RISK_LABELS: Record<RiskLevel, string> = {
  low: 'Faible',
  medium: 'Moyen',
  high: 'Élevé',
  critical: 'Critique',
};

export const RISK_TEXT_STYLES: Record<RiskLevel, string> = {
  low: 'text-emerald-700 dark:text-emerald-400',
  medium: 'text-blue-700 dark:text-blue-400',
  high: 'text-amber-700 dark:text-amber-400 font-medium',
  critical: 'text-red-700 dark:text-red-400 font-semibold',
};
