import { useMemo, useState } from 'react';
import { Download, Search } from 'lucide-react';
import type { LogEntry, LogLevel } from '../engine/types';
import { formatLogsForExport } from '../engine/engine';

interface LogsPanelProps {
  logs: LogEntry[];
  onExportComplete: (filename: string, format: 'log' | 'json' | 'md') => void;
}

const LEVEL_STYLES: Record<LogLevel, string> = {
  INFO: 'text-slate-600 dark:text-slate-300',
  OK: 'text-emerald-700 dark:text-emerald-400 font-medium',
  WARN: 'text-amber-700 dark:text-amber-400 font-medium',
  ERROR: 'text-red-700 dark:text-red-400 font-semibold',
};

export function LogsPanel({ logs, onExportComplete }: LogsPanelProps) {
  const [levelFilter, setLevelFilter] = useState<'ALL' | LogLevel>('ALL');
  const [query, setQuery] = useState('');

  const visibleLogs = useMemo(() => {
    const q = query.trim().toLowerCase();
    return logs.filter((entry) => {
      if (levelFilter !== 'ALL' && entry.level !== levelFilter) return false;
      if (!q) return true;
      return (
        entry.message.toLowerCase().includes(q) ||
        entry.phase.toLowerCase().includes(q) ||
        (entry.detail?.toLowerCase().includes(q) ?? false)
      );
    });
  }, [logs, levelFilter, query]);

  const handleExport = async (format: 'log' | 'json' | 'md') => {
    const content = formatLogsForExport(visibleLogs, format);
    const filename = `mioport-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.${format}`;
    const mime =
      format === 'json'
        ? 'application/json'
        : format === 'md'
          ? 'text/markdown'
          : 'text/plain';

    // Try File System Access API so user can pick an exact output directory on desktop Chromium
    const picker = (window as unknown as {
      showDirectoryPicker?: () => Promise<{
        getFileHandle: (name: string, opts: { create: boolean }) => Promise<{
          createWritable: () => Promise<{ write: (data: string) => Promise<void>; close: () => Promise<void> }>;
        }>;
      }>;
    }).showDirectoryPicker;

    if (typeof picker === 'function') {
      try {
        const dir = await picker();
        const fileHandle = await dir.getFileHandle(filename, { create: true });
        const writable = await fileHandle.createWritable();
        await writable.write(content);
        await writable.close();
        onExportComplete(filename, format);
        return;
      } catch (err) {
        // User cancelled or iframe blocked directory picker — fall back to browser download
        if (err instanceof DOMException && err.name === 'AbortError') return;
      }
    }

    const blob = new Blob([content], { type: `${mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    onExportComplete(filename, format);
  };

  return (
    <section className="rounded-lg border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]">
      <div className="flex flex-col justify-between gap-3 border-b border-slate-200 p-4 lg:flex-row lg:items-center dark:border-slate-800">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Journal d’exécution et d’audit
          </h2>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {visibleLogs.length} entrée(s) affichée(s) · Exportable dans le dossier de votre choix
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(['log', 'json', 'md'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={() => handleExport(fmt)}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Exporter .{fmt}
            </button>
          ))}
        </div>
      </div>

      <div className="flex flex-col gap-3 border-b border-slate-200 px-4 py-3 sm:flex-row sm:items-center dark:border-slate-800">
        <div className="relative flex-1">
          <Search
            className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filtrer les journaux par phase, fichier ou message..."
            aria-label="Filtrer les journaux"
            className="w-full rounded-md border border-slate-200 bg-slate-50 py-1.5 pl-9 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-100"
          />
        </div>

        <div
          role="tablist"
          aria-label="Filtrer par niveau de log"
          className="inline-flex shrink-0 items-center gap-1 rounded-md bg-slate-100 p-1 dark:bg-slate-800/80"
        >
          {(['ALL', 'INFO', 'OK', 'WARN', 'ERROR'] as const).map((lvl) => (
            <button
              key={lvl}
              type="button"
              role="tab"
              aria-selected={levelFilter === lvl}
              onClick={() => setLevelFilter(lvl)}
              className={`whitespace-nowrap rounded px-2.5 py-1 text-xs font-medium transition-colors ${
                levelFilter === lvl
                  ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              {lvl === 'ALL' ? 'Tous' : lvl}
            </button>
          ))}
        </div>
      </div>

      <div className="max-h-[520px] overflow-x-auto overflow-y-auto">
        <table className="w-full min-w-[700px] border-collapse text-left font-mono text-xs">
          <thead>
            <tr className="border-b border-slate-200 font-sans text-xs font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
              <th className="px-4 py-2.5">Horodatage</th>
              <th className="px-3 py-2.5">Niveau</th>
              <th className="px-3 py-2.5">Phase</th>
              <th className="px-4 py-2.5">Événement & détail</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {visibleLogs.map((entry) => (
              <tr key={entry.id} className="align-top hover:bg-slate-50/70 dark:hover:bg-slate-800/30">
                <td className="whitespace-nowrap px-4 py-2.5 text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
                  {entry.timestamp.replace('T', ' ').slice(0, 19)}
                </td>
                <td className={`whitespace-nowrap px-3 py-2.5 text-[11px] ${LEVEL_STYLES[entry.level]}`}>
                  {entry.level}
                </td>
                <td className="whitespace-nowrap px-3 py-2.5 text-[11px] text-slate-600 dark:text-slate-300">
                  {entry.phase}
                </td>
                <td className="px-4 py-2.5 font-sans text-xs text-slate-800 dark:text-slate-200">
                  <p>{entry.message}</p>
                  {entry.detail && (
                    <p className="mt-0.5 break-all font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {entry.detail}
                    </p>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
