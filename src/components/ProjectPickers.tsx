import { useRef } from 'react';
import { FolderOpen, RotateCcw } from 'lucide-react';
import type { MioProjectSummary } from '../engine/types';

interface ProjectPickersProps {
  source: MioProjectSummary;
  target: MioProjectSummary;
  onSelectSourceFolder: (files: FileList) => void;
  onSelectTargetFolder: (files: FileList) => void;
  onResetDemos: () => void;
  scanningRole: 'source' | 'target' | null;
}

export function ProjectPickers({
  source,
  target,
  onSelectSourceFolder,
  onSelectTargetFolder,
  onResetDemos,
  scanningRole,
}: ProjectPickersProps) {
  const sourceInputRef = useRef<HTMLInputElement>(null);
  const targetInputRef = useRef<HTMLInputElement>(null);

  const hasLocal = source.isRealFolder || target.isRealFolder;

  return (
    <section
      aria-label="Sélection des projets MIO Kitchen"
      className="grid grid-cols-1 gap-4 lg:grid-cols-2"
    >
      {/* Source Project Picker */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <label
              htmlFor="source-project-path"
              className="block text-xs font-medium text-slate-500 dark:text-slate-400"
            >
              Projet MIO Kitchen source
            </label>
            <input
              id="source-project-path"
              type="text"
              readOnly
              value={source.rootPath}
              className="mt-1.5 w-full truncate rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-200"
            />
          </div>
          <button
            type="button"
            onClick={() => sourceInputRef.current?.click()}
            disabled={scanningRole !== null}
            className="mt-5 inline-flex shrink-0 items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
          >
            <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
            {scanningRole === 'source' ? 'Scan...' : 'Ouvrir dossier'}
          </button>
          <input
            ref={sourceInputRef}
            type="file"
            aria-label="Choisir le dossier du projet MIO Kitchen source"
            className="hidden"
            multiple
            {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                onSelectSourceFolder(e.target.files);
                e.target.value = '';
              }
            }}
          />
        </div>
        <div className="mt-2.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
          <span className="font-medium text-slate-700 dark:text-slate-300">{source.name}</span>
          <span aria-hidden="true">·</span>
          <span>{source.androidVersion}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">VNDK {source.vndkVersion}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">{source.apks.length} APK</span>
          <span aria-hidden="true">·</span>
          <span>{source.isRealFolder ? 'Dossier local synchronisé' : 'Jeu de référence'}</span>
        </div>
      </div>

      {/* Target Project Picker */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111720]">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <label
              htmlFor="target-project-path"
              className="block text-xs font-medium text-slate-500 dark:text-slate-400"
            >
              Custom ROM cible (référence)
            </label>
            <input
              id="target-project-path"
              type="text"
              readOnly
              value={target.rootPath}
              className="mt-1.5 w-full truncate rounded-md border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-xs text-slate-800 focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-200"
            />
          </div>
          <div className="mt-5 flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => targetInputRef.current?.click()}
              disabled={scanningRole !== null}
              className="inline-flex items-center gap-2 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 transition-colors hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <FolderOpen className="h-3.5 w-3.5" aria-hidden="true" />
              {scanningRole === 'target' ? 'Scan...' : 'Ouvrir dossier'}
            </button>
            {hasLocal && (
              <button
                type="button"
                onClick={onResetDemos}
                aria-label="Revenir aux projets de référence"
                title="Revenir aux projets de référence"
                className="inline-flex items-center justify-center rounded-md border border-slate-300 bg-white p-2 text-slate-600 transition-colors hover:bg-slate-50 hover:text-slate-900 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              </button>
            )}
          </div>
          <input
            ref={targetInputRef}
            type="file"
            aria-label="Choisir le dossier de la ROM cible de référence"
            className="hidden"
            multiple
            {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
            onChange={(e) => {
              if (e.target.files && e.target.files.length > 0) {
                onSelectTargetFolder(e.target.files);
                e.target.value = '';
              }
            }}
          />
        </div>
        <div className="mt-2.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
          <span className="font-medium text-slate-700 dark:text-slate-300">{target.name}</span>
          <span aria-hidden="true">·</span>
          <span>{target.androidVersion}</span>
          <span aria-hidden="true">·</span>
          <span className="tabular-nums">VNDK {target.vndkVersion}</span>
          <span aria-hidden="true">·</span>
          <span title={target.partitions.join(', ')} className="tabular-nums">
            {target.partitions.length} partitions
          </span>
        </div>
      </div>
    </section>
  );
}
