import { useMemo, useState } from 'react';
import { ArrowRight } from 'lucide-react';
import type {
  CrossAnalysisRow,
  CrossAnalysisSummary,
  MioProjectSummary,
  PortAction,
} from '../engine/types';
import { shortHash } from '../engine/security';
import {
  DEP_KIND_LABELS,
  PORT_ACTION_LABELS,
  PORT_ACTION_STYLES,
  RISK_LABELS,
  RISK_TEXT_STYLES,
} from './labels';

interface CrossAnalysisPanelProps {
  source: MioProjectSummary;
  target: MioProjectSummary;
  apkName: string;
  rows: CrossAnalysisRow[];
  summary: CrossAnalysisSummary;
  onOverrideAction: (rowId: string, action: PortAction) => void;
  onProceedOutputs: () => void;
}

const ALL_ACTIONS: PortAction[] = [
  'include_new',
  'replace_system_only',
  'skip_identical',
  'strip_oat',
  'conflict_vendor',
  'port_with_shim',
  'merge_xml',
  'patch_sepolicy',
  'manual_review',
];

export function CrossAnalysisPanel({
  source,
  target,
  apkName,
  rows,
  summary,
  onOverrideAction,
  onProceedOutputs,
}: CrossAnalysisPanelProps) {
  const [filterMode, setFilterMode] = useState<'all' | 'vendor' | 'attention'>('all');

  const visibleRows = useMemo(() => {
    return rows.filter((row) => {
      if (filterMode === 'vendor') return row.dependency.isVendor;
      if (filterMode === 'attention') {
        return row.risk === 'critical' || row.risk === 'high' || row.action === 'merge_xml' || row.action === 'strip_oat';
      }
      return true;
    });
  }, [rows, filterMode]);

  return (
    <div className="space-y-5">
      {/* Compact cross-analysis summary bar */}
      <div className="flex flex-col justify-between gap-4 rounded-lg border border-slate-200 bg-white p-4 lg:flex-row lg:items-center dark:border-slate-800 dark:bg-[#111720]">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Analyse croisée : {apkName}
          </h2>
          <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
            {source.name} (VNDK {source.vndkVersion}) → {target.name} (VNDK {target.vndkVersion}) ·{' '}
            <span className="tabular-nums">{summary.total} éléments vérifiés</span> ·{' '}
            <span className="font-medium text-red-700 dark:text-red-400 tabular-nums">
              {summary.vendorConflicts} conflit(s) vendor
            </span>{' '}
            ·{' '}
            <span className="tabular-nums">{summary.skippedIdentical} identique(s)</span> ·{' '}
            <span className="tabular-nums">{summary.strippedOat} OAT retiré(s)</span>
          </p>
        </div>

        <button
          type="button"
          onClick={onProceedOutputs}
          className="inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md bg-blue-700 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          Configurer les sorties
          <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
        </button>
      </div>

      {/* Matrix Table */}
      <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
          <div
            role="tablist"
            aria-label="Filtrer la matrice d'analyse croisée"
            className="inline-flex items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800/80"
          >
            {([
              ['all', 'Tous les éléments'],
              ['vendor', 'Focus vendor / odm'],
              ['attention', 'Points d’attention'],
            ] as const).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={filterMode === key}
                onClick={() => setFilterMode(key)}
                className={`whitespace-nowrap rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                  filterMode === key
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {visibleRows.length} ligne(s) affichée(s)
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full min-w-[920px] border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                <th className="px-4 py-2.5 font-medium">Élément & chemin</th>
                <th className="px-3 py-2.5 font-medium">SHA-256 (Src / Cible)</th>
                <th className="px-3 py-2.5 font-medium">Risque</th>
                <th className="px-3 py-2.5 font-medium">Décision de portage</th>
                <th className="px-4 py-2.5 font-medium">Diagnostic chirurgical</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {visibleRows.map((row) => (
                <tr
                  key={row.id}
                  className="align-top transition-colors hover:bg-slate-50/70 dark:hover:bg-slate-800/30"
                >
                  <td className="max-w-[290px] px-4 py-3">
                    <p className="font-semibold text-slate-900 dark:text-slate-100">
                      {row.dependency.name}
                    </p>
                    <p
                      title={row.dependency.relativePath}
                      className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                    >
                      {row.dependency.relativePath}
                    </p>
                    <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                      {DEP_KIND_LABELS[row.dependency.kind]} · {row.dependency.partition}
                      {row.dependency.isVendor && row.dependency.partition !== 'vendor'
                        ? ' · vendor'
                        : ''}
                    </p>
                  </td>

                  <td className="whitespace-nowrap px-3 py-3 font-mono text-[11px] tabular-nums">
                    <p className="text-slate-700 dark:text-slate-300">
                      Src: {shortHash(row.dependency.sha256)}
                    </p>
                    <p className="mt-0.5 text-slate-500 dark:text-slate-400">
                      Cib: {row.targetSha256 ? shortHash(row.targetSha256) : 'absent'}
                    </p>
                  </td>

                  <td className={`whitespace-nowrap px-3 py-3 ${RISK_TEXT_STYLES[row.risk]}`}>
                    {RISK_LABELS[row.risk]}
                  </td>

                  <td className="px-3 py-3">
                    <select
                      aria-label={`Décision de portage pour ${row.dependency.name}`}
                      value={row.action}
                      onChange={(e) => onOverrideAction(row.id, e.target.value as PortAction)}
                      className={`w-full min-w-[180px] rounded-md border border-slate-200 bg-slate-50 px-2 py-1.5 text-xs focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] ${PORT_ACTION_STYLES[row.action]}`}
                    >
                      {ALL_ACTIONS.map((act) => (
                        <option key={act} value={act} className="text-slate-900 dark:text-slate-100">
                          {PORT_ACTION_LABELS[act]}
                        </option>
                      ))}
                    </select>
                  </td>

                  <td className="max-w-sm px-4 py-3 text-slate-600 dark:text-slate-300">
                    <p className="leading-relaxed">{row.reason}</p>
                    {row.vendorDelta && (
                      <p className="mt-1 font-mono text-[11px] text-red-700 dark:text-red-400">
                        {row.vendorDelta}
                      </p>
                    )}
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
