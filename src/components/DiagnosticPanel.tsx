import { useMemo, useState } from 'react';
import { ArrowRight, Plus, Trash2 } from 'lucide-react';
import type {
  ApkRecord,
  DiagnosticCheck,
  DiagnosticDomain,
  MioProjectSummary,
  SynthesizedFile,
} from '../engine/types';
import { materializeRecommendedFile } from '../engine/diagnostics';

interface DiagnosticPanelProps {
  source: MioProjectSummary;
  target: MioProjectSummary;
  apk: ApkRecord;
  checks: DiagnosticCheck[];
  companionFiles: SynthesizedFile[];
  onAddCompanion: (file: SynthesizedFile) => void;
  onToggleCompanion: (id: string) => void;
  onRemoveCompanion: (id: string) => void;
  onGenerateAllRecommended: () => void;
  onProceedOutputs: () => void;
}

const DOMAIN_LABELS: Record<'all' | DiagnosticDomain, string> = {
  all: 'Tous',
  framework: 'Framework',
  props: 'build.prop',
  linker: 'Linker / VNDK',
  hal: 'HAL / VINTF',
  security: 'Sécurité',
  features: 'Device features',
};

const STATUS_LABELS = {
  ok: 'OK',
  warn: 'Attention',
  critical: 'Critique',
};

const STATUS_STYLES = {
  ok: 'text-emerald-700 dark:text-emerald-400 font-medium',
  warn: 'text-amber-700 dark:text-amber-400 font-medium',
  critical: 'text-red-700 dark:text-red-400 font-semibold',
};

export function DiagnosticPanel({
  source,
  target,
  apk,
  checks,
  companionFiles,
  onAddCompanion,
  onToggleCompanion,
  onRemoveCompanion,
  onGenerateAllRecommended,
  onProceedOutputs,
}: DiagnosticPanelProps) {
  const [domainFilter, setDomainFilter] = useState<'all' | DiagnosticDomain>('all');
  const [showCustomForm, setShowCustomForm] = useState(false);
  const [customPath, setCustomPath] = useState('system_ext/etc/permissions/mioport-extra.xml');
  const [customMode, setCustomMode] = useState('0644');
  const [customContext, setCustomContext] = useState('u:object_r:system_file:s0');
  const [customPurpose, setCustomPurpose] = useState('Fichier de configuration supplémentaire');
  const [customContent, setCustomContent] = useState(
    '<?xml version="1.0" encoding="utf-8"?>\n<permissions>\n</permissions>\n'
  );
  const [formError, setFormError] = useState<string | null>(null);

  const visibleChecks = useMemo(
    () => (domainFilter === 'all' ? checks : checks.filter((c) => c.domain === domainFilter)),
    [checks, domainFilter]
  );

  const criticalCount = checks.filter((c) => c.status === 'critical').length;
  const warnCount = checks.filter((c) => c.status === 'warn').length;
  const okCount = checks.filter((c) => c.status === 'ok').length;
  const activeCompanionIds = new Set(companionFiles.map((f) => f.id));

  const handleCreateCustom = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = customPath.trim().replace(/^\/+/, '');
    if (!cleaned || cleaned.includes('..') || cleaned.includes('\\')) {
      setFormError('Chemin invalide : utilisez un chemin relatif POSIX sans "..".');
      return;
    }
    if (!/^[0-7]{4}$/.test(customMode.trim())) {
      setFormError('Mode invalide : utilisez 4 chiffres octaux (ex: 0644 ou 0755).');
      return;
    }
    setFormError(null);
    onAddCompanion({
      id: `custom-${Date.now()}`,
      relativePath: cleaned,
      content: customContent,
      mode: customMode.trim(),
      selinuxContext: customContext.trim() || 'u:object_r:system_file:s0',
      purpose: customPurpose.trim() || 'Fichier compagnon personnalisé',
      domain: 'features',
      origin: 'custom',
      enabled: true,
    });
    setShowCustomForm(false);
  };

  return (
    <div className="space-y-5">
      {/* Summary & primary actions */}
      <div className="flex flex-col justify-between gap-4 rounded-lg border border-slate-200 bg-white p-4 lg:flex-row lg:items-center dark:border-slate-800 dark:bg-[#111720]">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Diagnostic environnement complet : {apk.name}
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {source.name} → {target.name} ·{' '}
            <span className="font-semibold text-red-700 dark:text-red-400 tabular-nums">
              {criticalCount} critique(s)
            </span>{' '}
            ·{' '}
            <span className="font-medium text-amber-700 dark:text-amber-400 tabular-nums">
              {warnCount} attention
            </span>{' '}
            ·{' '}
            <span className="text-emerald-700 dark:text-emerald-400 tabular-nums">
              {okCount} OK
            </span>{' '}
            ·{' '}
            <span className="tabular-nums">{companionFiles.filter((f) => f.enabled).length} fichier(s) compagnon(s) actif(s)</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onGenerateAllRecommended}
            className="whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            Générer tous les correctifs
          </button>
          <button
            type="button"
            onClick={onProceedOutputs}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md bg-blue-700 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500"
          >
            Voir les sorties
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* 6-Domain Diagnostic Table */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div
            role="tablist"
            aria-label="Filtrer par domaine de diagnostic"
            className="inline-flex flex-wrap items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800/80"
          >
            {(['all', 'framework', 'props', 'linker', 'hal', 'security', 'features'] as const).map(
              (dom) => (
                <button
                  key={dom}
                  type="button"
                  role="tab"
                  aria-selected={domainFilter === dom}
                  onClick={() => setDomainFilter(dom)}
                  className={`whitespace-nowrap rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    domainFilter === dom
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {DOMAIN_LABELS[dom]}
                </button>
              )
            )}
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {visibleChecks.length} contrôle(s) offline
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[880px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="px-4 py-2.5 font-medium">État</th>
                <th className="px-3 py-2.5 font-medium">Domaine</th>
                <th className="px-3 py-2.5 font-medium">Vérification & écarts</th>
                <th className="px-3 py-2.5 font-medium">Source / Cible</th>
                <th className="px-4 py-2.5 font-medium text-right">Fichier correctif</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
              {visibleChecks.map((check) => {
                const alreadyAdded = activeCompanionIds.has(`auto-${check.id}`);
                return (
                  <tr
                    key={check.id}
                    className="align-top transition-colors hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                  >
                    <td className={`whitespace-nowrap px-4 py-3 ${STATUS_STYLES[check.status]}`}>
                      {STATUS_LABELS[check.status]}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-slate-600 dark:text-slate-300">
                      {DOMAIN_LABELS[check.domain]}
                    </td>
                    <td className="max-w-md px-3 py-3">
                      <p className="font-semibold text-slate-900 dark:text-slate-100">
                        {check.title}
                      </p>
                      <p className="mt-1 leading-relaxed text-slate-600 dark:text-slate-400">
                        {check.detail}
                      </p>
                      {check.missingItems.length > 0 && (
                        <p className="mt-1.5 font-mono text-[11px] text-amber-800 dark:text-amber-300">
                          Écarts : {check.missingItems.slice(0, 4).join(', ')}
                          {check.missingItems.length > 4 ? ` (+${check.missingItems.length - 4})` : ''}
                        </p>
                      )}
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      <p>Src: {check.sourceValue}</p>
                      <p className="mt-0.5 text-slate-500 dark:text-slate-400">
                        Cib: {check.targetValue}
                      </p>
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 text-right">
                      {check.recommendedFile ? (
                        alreadyAdded ? (
                          <span className="text-xs font-medium text-emerald-700 dark:text-emerald-400">
                            Ajouté au portage
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => {
                              const file = materializeRecommendedFile(check);
                              if (file) onAddCompanion(file);
                            }}
                            className="inline-flex items-center gap-1 rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
                          >
                            <Plus className="h-3 w-3" aria-hidden="true" />
                            Générer correctif
                          </button>
                        )
                      ) : (
                        <span className="text-xs text-slate-400">—</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Companion Files Manager + Custom File Creator */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Fichiers compagnons de portage ({companionFiles.length})
            </h3>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              Inclus automatiquement dans le module Magisk ET dans le patch cible avec permissions et SELinux.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowCustomForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <Plus className="h-3.5 w-3.5" aria-hidden="true" />
            {showCustomForm ? 'Fermer l’éditeur' : 'Créer un fichier supplémentaire'}
          </button>
        </div>

        {showCustomForm && (
          <form
            onSubmit={handleCreateCustom}
            className="space-y-3 border-b border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-[#0B0F14]/60"
          >
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              <div className="md:col-span-2">
                <label htmlFor="custom-file-path" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Chemin relatif cible
                </label>
                <input
                  id="custom-file-path"
                  type="text"
                  value={customPath}
                  onChange={(e) => setCustomPath(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#111720] dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="custom-file-mode" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Permissions (octal)
                </label>
                <input
                  id="custom-file-mode"
                  type="text"
                  value={customMode}
                  onChange={(e) => setCustomMode(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#111720] dark:text-slate-100"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <div>
                <label htmlFor="custom-file-ctx" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Contexte SELinux
                </label>
                <input
                  id="custom-file-ctx"
                  type="text"
                  value={customContext}
                  onChange={(e) => setCustomContext(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#111720] dark:text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="custom-file-purpose" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Rôle du fichier
                </label>
                <input
                  id="custom-file-purpose"
                  type="text"
                  value={customPurpose}
                  onChange={(e) => setCustomPurpose(e.target.value)}
                  className="mt-1 w-full rounded-md border border-slate-200 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#111720] dark:text-slate-100"
                />
              </div>
            </div>

            <div>
              <label htmlFor="custom-file-content" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Contenu du fichier
              </label>
              <textarea
                id="custom-file-content"
                rows={5}
                value={customContent}
                onChange={(e) => setCustomContent(e.target.value)}
                className="mt-1 w-full rounded-md border border-slate-200 bg-[#0F172A] p-3 font-mono text-xs text-slate-100 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700"
              />
            </div>

            {formError && (
              <p className="text-xs font-medium text-red-700 dark:text-red-400">{formError}</p>
            )}

            <div className="flex justify-end">
              <button
                type="submit"
                className="rounded-md bg-blue-700 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 dark:bg-blue-600 dark:hover:bg-blue-500"
              >
                Ajouter au portage
              </button>
            </div>
          </form>
        )}

        {companionFiles.length === 0 ? (
          <div className="px-4 py-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Aucun fichier compagnon ajouté pour le moment. Cliquez sur « Générer tous les correctifs » ou créez un fichier personnalisé.
          </div>
        ) : (
          <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {companionFiles.map((file) => (
              <div
                key={file.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div className="flex min-w-0 items-start gap-3">
                  <input
                    type="checkbox"
                    checked={file.enabled}
                    onChange={() => onToggleCompanion(file.id)}
                    aria-label={`Inclure ${file.relativePath}`}
                    className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                  />
                  <div className="min-w-0">
                    <p
                      title={file.relativePath}
                      className="truncate font-mono font-medium text-slate-900 dark:text-slate-100"
                    >
                      {file.relativePath}
                    </p>
                    <p className="mt-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                      {file.origin === 'auto' ? 'Auto-généré' : 'Personnalisé'} · {file.mode} ·{' '}
                      <span className="font-mono">{file.selinuxContext}</span> · {file.purpose}
                    </p>
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => onRemoveCompanion(file.id)}
                  aria-label={`Retirer ${file.relativePath}`}
                  className="rounded-md p-1.5 text-slate-400 transition-colors hover:bg-red-50 hover:text-red-700 dark:hover:bg-red-950/30 dark:hover:text-red-400"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
