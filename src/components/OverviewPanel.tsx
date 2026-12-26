import { useState } from 'react';
import { ArrowRight } from 'lucide-react';
import type {
  CrossAnalysisSummary,
  FlawAuditItem,
  MioProjectSummary,
  NavSection,
} from '../engine/types';
import { formatBytes } from '../engine/security';

interface OverviewPanelProps {
  source: MioProjectSummary;
  target: MioProjectSummary;
  summary: CrossAnalysisSummary;
  selectedApkName: string;
  flaws: FlawAuditItem[];
  onNavigate: (section: NavSection) => void;
}

export function OverviewPanel({
  source,
  target,
  summary,
  selectedApkName,
  flaws,
  onNavigate,
}: OverviewPanelProps) {
  const [severityFilter, setSeverityFilter] = useState<'all' | 'critical' | 'high' | 'medium'>('all');

  const visibleFlaws =
    severityFilter === 'all' ? flaws : flaws.filter((f) => f.severity === severityFilter);

  const severityLabel = (sev: FlawAuditItem['severity']) => {
    if (sev === 'critical') return 'Critique';
    if (sev === 'high') return 'Élevée';
    return 'Moyenne';
  };

  const severityStyle = (sev: FlawAuditItem['severity']) => {
    if (sev === 'critical') return 'text-red-700 dark:text-red-400 font-semibold';
    if (sev === 'high') return 'text-amber-700 dark:text-amber-400 font-medium';
    return 'text-blue-700 dark:text-blue-400';
  };

  return (
    <div className="space-y-6">
      {/* KPI strip */}
      <div className="grid grid-cols-2 divide-x divide-y divide-slate-200 overflow-hidden rounded-lg border border-slate-200 bg-white sm:grid-cols-4 sm:divide-y-0 dark:divide-slate-800 dark:border-slate-800 dark:bg-[#111720]">
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">APK indexés (source)</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {source.apks.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {source.partitions.length} partitions détectées
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Dépendances ({selectedApkName})</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
            {summary.total}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {formatBytes(summary.estimatedMagiskBytes)} à porter
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Conflits vendor bloqués</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-red-700 dark:text-red-400">
            {summary.vendorConflicts}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            VNDK {source.vndkVersion} vs {target.vndkVersion}
          </p>
        </div>
        <div className="p-4">
          <p className="text-xs text-slate-500 dark:text-slate-400">Failles couvertes</p>
          <p className="mt-1 font-mono text-2xl font-semibold tabular-nums text-emerald-700 dark:text-emerald-400">
            {flaws.length}
          </p>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            Tests Python & TypeScript actifs
          </p>
        </div>
      </div>

      {/* Quick workflow actions */}
      <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
        <button
          type="button"
          onClick={() => onNavigate('extractor')}
          className="group flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4 text-left transition-colors hover:border-blue-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-slate-800 dark:bg-[#111720] dark:hover:border-blue-500"
        >
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">01. Extraction</p>
            <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
              Ouvrir l’Extractor
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
              Recherchez un APK système, inspectez sa fermeture ELF/XML/RRO/VINTF et préparez l’extraction complète.
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 group-hover:gap-2 dark:text-blue-400">
            Parcourir les APK
            <ArrowRight className="h-3.5 w-3.5 transition-transform" aria-hidden="true" />
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('outputs')}
          className="group flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4 text-left transition-colors hover:border-blue-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-slate-800 dark:bg-[#111720] dark:hover:border-blue-500"
        >
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">02. Double sortie</p>
            <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
              Module Magisk ou Cible
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
              Générez un module Magisk flashable ou un patch atomique d’injection directe avec rollback.
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 group-hover:gap-2 dark:text-blue-400">
            Configurer la sortie
            <ArrowRight className="h-3.5 w-3.5 transition-transform" aria-hidden="true" />
          </span>
        </button>

        <button
          type="button"
          onClick={() => onNavigate('deb')}
          className="group flex flex-col justify-between rounded-lg border border-slate-200 bg-white p-4 text-left transition-colors hover:border-blue-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:border-slate-800 dark:bg-[#111720] dark:hover:border-blue-500"
        >
          <div>
            <p className="text-xs text-slate-500 dark:text-slate-400">03. Linux .deb & CI</p>
            <h2 className="mt-1 text-base font-semibold text-slate-900 dark:text-slate-100">
              Dépôt prêt pour GitHub
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400">
              Inspectez et téléchargez le logiciel Linux PyQt6 + CLI avec packaging dpkg-deb et GitHub Actions.
            </p>
          </div>
          <span className="mt-4 inline-flex items-center gap-1.5 text-xs font-medium text-blue-700 group-hover:gap-2 dark:text-blue-400">
            Voir le paquet .deb
            <ArrowRight className="h-3.5 w-3.5 transition-transform" aria-hidden="true" />
          </span>
        </button>
      </div>

      {/* Flaw Audit Table */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-col justify-between gap-3 border-b border-slate-200 px-5 py-4 sm:flex-row sm:items-center dark:border-slate-800">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Audit des failles critiques et architecture robuste
            </h2>
            <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
              12 points de défaillance classiques du portage APK/ROM vérifiés et neutralisés dans le moteur.
            </p>
          </div>
          <div
            role="tablist"
            aria-label="Filtrer par sévérité"
            className="inline-flex shrink-0 items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800/80"
          >
            {(['all', 'critical', 'high', 'medium'] as const).map((level) => {
              const label =
                level === 'all'
                  ? 'Toutes'
                  : level === 'critical'
                    ? 'Critiques'
                    : level === 'high'
                      ? 'Élevées'
                      : 'Moyennes';
              const active = severityFilter === level;
              return (
                <button
                  key={level}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSeverityFilter(level)}
                  className={`whitespace-nowrap rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                    active
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              );
            })}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[780px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-200 text-xs font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="px-5 py-2.5">Sévérité</th>
                <th className="px-4 py-2.5">Domaine</th>
                <th className="px-4 py-2.5">Faille identifiée</th>
                <th className="px-4 py-2.5">Correction atomique implémentée</th>
                <th className="px-5 py-2.5 text-right">Modules</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {visibleFlaws.map((flaw) => (
                <tr
                  key={flaw.id}
                  className="align-top transition-colors hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                >
                  <td className={`whitespace-nowrap px-5 py-3 text-xs ${severityStyle(flaw.severity)}`}>
                    {severityLabel(flaw.severity)}
                  </td>
                  <td className="whitespace-nowrap px-4 py-3 text-xs text-slate-600 dark:text-slate-300">
                    {flaw.category}
                  </td>
                  <td className="max-w-xs px-4 py-3">
                    <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                      {flaw.title}
                    </p>
                    <p className="mt-1 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
                      {flaw.failureMode}
                    </p>
                  </td>
                  <td className="max-w-sm px-4 py-3 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                    {flaw.mitigation}
                  </td>
                  <td className="whitespace-nowrap px-5 py-3 text-right font-mono text-[11px] text-slate-500 dark:text-slate-400">
                    {flaw.enforcedIn}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
