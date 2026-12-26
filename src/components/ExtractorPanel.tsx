import { useMemo, useState } from 'react';
import { ArrowRight, Search } from 'lucide-react';
import type { ApkRecord, AppType, MioProjectSummary } from '../engine/types';
import { formatBytes, shortHash } from '../engine/security';
import { resolveDependencyClosure } from '../engine/engine';
import { DEP_KIND_LABELS } from './labels';

interface ExtractorPanelProps {
  source: MioProjectSummary;
  selectedApkId: string;
  onSelectApk: (apkId: string) => void;
  onProceedCrossAnalysis: () => void;
}

export function ExtractorPanel({
  source,
  selectedApkId,
  onSelectApk,
  onProceedCrossAnalysis,
}: ExtractorPanelProps) {
  const [query, setQuery] = useState('');
  const [partitionFilter, setPartitionFilter] = useState<string>('all');
  const [typeFilter, setTypeFilter] = useState<'all' | AppType>('all');

  const filteredApks = useMemo(() => {
    const q = query.trim().toLowerCase();
    return source.apks.filter((apk) => {
      if (partitionFilter !== 'all' && apk.partition !== partitionFilter) return false;
      if (typeFilter !== 'all' && apk.appType !== typeFilter) return false;
      if (!q) return true;
      return (
        apk.name.toLowerCase().includes(q) ||
        apk.label.toLowerCase().includes(q) ||
        apk.packageName.toLowerCase().includes(q) ||
        apk.relativePath.toLowerCase().includes(q)
      );
    });
  }, [source.apks, query, partitionFilter, typeFilter]);

  const selectedApk: ApkRecord | undefined =
    source.apks.find((a) => a.id === selectedApkId) || filteredApks[0] || source.apks[0];

  const closure = useMemo(
    () => (selectedApk ? resolveDependencyClosure(selectedApk) : []),
    [selectedApk]
  );

  const partitionsPresent = useMemo(
    () => Array.from(new Set(source.apks.map((a) => a.partition))).sort(),
    [source.apks]
  );

  const totalClosureBytes = closure.reduce((sum, d) => sum + d.sizeBytes, 0);

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
      {/* APK Inventory & Search */}
      <section className="flex flex-col rounded-lg border border-slate-200 bg-white xl:col-span-7 dark:border-slate-800 dark:bg-[#111720]">
        <div className="space-y-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Applications du projet source
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                {filteredApks.length} sur {source.apks.length} APK affichés · {source.name}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <label htmlFor="partition-filter" className="sr-only">
                Filtrer par partition
              </label>
              <select
                id="partition-filter"
                value={partitionFilter}
                onChange={(e) => setPartitionFilter(e.target.value)}
                className="rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs text-slate-700 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-200"
              >
                <option value="all">Toutes partitions</option>
                {partitionsPresent.map((part) => (
                  <option key={part} value={part}>
                    {part}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <div className="relative flex-1">
              <Search
                className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
                aria-hidden="true"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Rechercher un APK, package ou chemin..."
                aria-label="Rechercher un APK dans le projet"
                className="w-full rounded-md border border-slate-200 bg-slate-50 py-2 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-100"
              />
            </div>

            <div
              role="tablist"
              aria-label="Filtrer par type d'application"
              className="inline-flex shrink-0 items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800/80"
            >
              {(['all', 'priv-app', 'app', 'overlay'] as const).map((t) => {
                const active = typeFilter === t;
                const label = t === 'all' ? 'Tous' : t;
                return (
                  <button
                    key={t}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setTypeFilter(t)}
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
        </div>

        <div className="overflow-x-auto">
          {filteredApks.length === 0 ? (
            <div className="px-6 py-12 text-center">
              <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
                Aucun APK ne correspond à votre recherche
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                Modifiez le mot-clé ou réinitialisez les filtres de partition.
              </p>
              <button
                type="button"
                onClick={() => {
                  setQuery('');
                  setPartitionFilter('all');
                  setTypeFilter('all');
                }}
                className="mt-4 rounded-md border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
              >
                Réinitialiser les filtres
              </button>
            </div>
          ) : (
            <table className="w-full min-w-[540px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-800 dark:text-slate-400">
                  <th className="px-4 py-2.5 font-medium">Application</th>
                  <th className="px-3 py-2.5 font-medium">Partition</th>
                  <th className="px-3 py-2.5 font-medium text-right">Déps.</th>
                  <th className="px-4 py-2.5 font-medium text-right">Taille APK</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {filteredApks.map((apk) => {
                  const active = selectedApk?.id === apk.id;
                  return (
                    <tr
                      key={apk.id}
                      onClick={() => onSelectApk(apk.id)}
                      className={`cursor-pointer transition-colors ${
                        active
                          ? 'bg-blue-50/80 dark:bg-blue-950/35'
                          : 'hover:bg-slate-50 dark:hover:bg-slate-800/35'
                      }`}
                    >
                      <td className="px-4 py-2.5">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onSelectApk(apk.id);
                          }}
                          className="text-left focus-visible:outline-2 focus-visible:outline-blue-600"
                        >
                          <p className="font-semibold text-slate-900 dark:text-slate-100">
                            {apk.name}
                          </p>
                          <p className="mt-0.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                            {apk.packageName} · {apk.appType}
                          </p>
                        </button>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                        {apk.partition}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {apk.dependencies.length}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-right font-mono tabular-nums text-slate-700 dark:text-slate-300">
                        {formatBytes(apk.sizeBytes)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Surgical Dependency Closure Inspector */}
      <section className="flex flex-col rounded-lg border border-slate-200 bg-white xl:col-span-5 dark:border-slate-800 dark:bg-[#111720]">
        {selectedApk ? (
          <>
            <div className="border-b border-slate-200 p-4 dark:border-slate-800">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Fermeture complète des dépendances
                  </p>
                  <h3 className="mt-0.5 truncate text-base font-semibold text-slate-900 dark:text-slate-100">
                    {selectedApk.name}
                  </h3>
                  <p
                    title={selectedApk.relativePath}
                    className="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                  >
                    {selectedApk.relativePath}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={onProceedCrossAnalysis}
                  className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-md bg-blue-700 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:bg-blue-600 dark:hover:bg-blue-500"
                >
                  Analyser cible
                  <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                </button>
              </div>

              <div className="mt-3 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-600 dark:text-slate-300">
                <span className="tabular-nums">{closure.length} fichiers</span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formatBytes(totalClosureBytes)}</span>
                <span aria-hidden="true">·</span>
                <span>SDK {selectedApk.minSdk}–{selectedApk.targetSdk}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-[11px]">SHA {shortHash(selectedApk.sha256)}</span>
              </div>

              {selectedApk.signatureMismatchRisk && (
                <p className="mt-3 rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/30 dark:text-amber-300">
                  Alerte signature : sharedUserId ({selectedApk.sharedUserId}) détecté. Vérifiez la clé plateforme cible avant déploiement.
                </p>
              )}
            </div>

            <div className="max-h-[460px] divide-y divide-slate-100 overflow-y-auto dark:divide-slate-800/80">
              {closure.map((dep) => (
                <div key={dep.id} className="px-4 py-2.5 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-semibold text-slate-900 dark:text-slate-100">
                      {dep.name}
                    </span>
                    <span className="shrink-0 font-mono tabular-nums text-[11px] text-slate-500 dark:text-slate-400">
                      {formatBytes(dep.sizeBytes)}
                    </span>
                  </div>
                  <p
                    title={dep.relativePath}
                    className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400"
                  >
                    {dep.relativePath}
                  </p>
                  <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px] text-slate-500 dark:text-slate-400">
                    <span className="text-slate-700 dark:text-slate-300">
                      {DEP_KIND_LABELS[dep.kind]}
                    </span>
                    <span aria-hidden="true">·</span>
                    <span>{dep.fsConfig.mode}</span>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono">{dep.selinuxContext}</span>
                    {dep.isVendor && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="font-medium text-amber-700 dark:text-amber-400">
                          vendor
                        </span>
                      </>
                    )}
                  </div>
                  {dep.dtNeeded && dep.dtNeeded.length > 0 && (
                    <p className="mt-1 font-mono text-[11px] text-slate-400 dark:text-slate-500">
                      DT_NEEDED: {dep.dtNeeded.join(', ')}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </>
        ) : (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Sélectionnez une application dans la liste pour inspecter ses dépendances.
          </div>
        )}
      </section>
    </div>
  );
}
