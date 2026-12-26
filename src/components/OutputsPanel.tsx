import { useEffect, useMemo, useState } from 'react';
import JSZip from 'jszip';
import { Download } from 'lucide-react';
import type {
  ApkRecord,
  CrossAnalysisRow,
  GeneratedFile,
  MioProjectSummary,
  SynthesizedFile,
} from '../engine/types';
import {
  buildMagiskModuleFiles,
  buildTargetPatchFiles,
} from '../engine/engine';
import { formatBytes, sanitizeModuleId } from '../engine/security';

interface OutputsPanelProps {
  source: MioProjectSummary;
  target: MioProjectSummary;
  apk: ApkRecord;
  rows: CrossAnalysisRow[];
  companionFiles: SynthesizedFile[];
  onLog: (level: 'INFO' | 'OK' | 'WARN' | 'ERROR', phase: 'MAGISK' | 'TARGET', message: string, detail?: string) => void;
}

function triggerBlobDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export function OutputsPanel({ source, target, apk, rows, companionFiles, onLog }: OutputsPanelProps) {
  const [outputMode, setOutputMode] = useState<'magisk' | 'target'>('magisk');
  const [moduleId, setModuleId] = useState(`mioport_${sanitizeModuleId(apk.name)}`);
  const [moduleName, setModuleName] = useState(`MioPort — ${apk.name}`);
  const [author, setAuthor] = useState('MioPort Studio');
  const [selectedFilePath, setSelectedFilePath] = useState<string>('');
  const [exporting, setExporting] = useState(false);

  useEffect(() => {
    setModuleId(`mioport_${sanitizeModuleId(apk.name)}`);
    setModuleName(`MioPort — ${apk.name}`);
    setSelectedFilePath('');
  }, [apk.id, apk.name]);

  const magiskFiles = useMemo(
    () =>
      buildMagiskModuleFiles({
        moduleId,
        moduleName,
        author,
        source,
        target,
        apk,
        rows,
        companionFiles,
      }),
    [moduleId, moduleName, author, source, target, apk, rows, companionFiles]
  );

  const targetFiles = useMemo(
    () =>
      buildTargetPatchFiles({
        source,
        target,
        apk,
        rows,
        companionFiles,
      }),
    [source, target, apk, rows, companionFiles]
  );

  const activeFiles: GeneratedFile[] = outputMode === 'magisk' ? magiskFiles : targetFiles;
  const activePreview =
    activeFiles.find((f) => f.path === selectedFilePath) || activeFiles[0];

  const includedCount = rows.filter(
    (r) =>
      r.action !== 'skip_identical' &&
      r.action !== 'strip_oat' &&
      r.action !== 'conflict_vendor'
  ).length;
  const includedBytes = rows
    .filter(
      (r) =>
        r.action !== 'skip_identical' &&
        r.action !== 'strip_oat' &&
        r.action !== 'conflict_vendor'
    )
    .reduce((sum, r) => sum + r.dependency.sizeBytes, 0);

  const handleDownloadZip = async (mode: 'magisk' | 'target') => {
    setExporting(true);
    try {
      const zip = new JSZip();
      const files = mode === 'magisk' ? magiskFiles : targetFiles;
      for (const file of files) {
        // Attach real binary bytes if user loaded a real local folder and matching File exists
        const srcLookupPath =
          mode === 'magisk'
            ? file.path.replace(/^system\//, '')
            : file.path.replace(/^payload\//, '');
        const realEntry =
          source.fileIndex[srcLookupPath] || source.fileIndex[file.path.replace(/^payload\//, '')];

        if (
          realEntry?.file &&
          ((mode === 'magisk' && file.path.startsWith('system/')) ||
            (mode === 'target' && file.path.startsWith('payload/')))
        ) {
          zip.file(file.path, await realEntry.file.arrayBuffer());
        } else {
          zip.file(file.path, file.content, {
            unixPermissions: file.executable ? '755' : '644',
          });
        }
      }
      const blob = await zip.generateAsync({
        type: 'blob',
        platform: 'UNIX',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 },
      });
      const filename =
        mode === 'magisk'
          ? `${sanitizeModuleId(moduleId)}-magisk-module.zip`
          : `${sanitizeModuleId(apk.name)}-target-atomic-patch.zip`;
      triggerBlobDownload(blob, filename);
      onLog(
        'OK',
        mode === 'magisk' ? 'MAGISK' : 'TARGET',
        mode === 'magisk'
          ? `Module Magisk généré : ${filename}`
          : `Patch cible atomique généré : ${filename}`,
        `${files.length} fichiers inclus · ${formatBytes(blob.size)}`
      );
    } catch (error) {
      onLog(
        'ERROR',
        mode === 'magisk' ? 'MAGISK' : 'TARGET',
        'Échec de la génération ZIP',
        error instanceof Error ? error.message : String(error)
      );
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-5">
      {/* Dual output selector cards */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <div
          className={`rounded-lg border p-4 transition-colors ${
            outputMode === 'magisk'
              ? 'border-blue-600 bg-white dark:border-blue-500 dark:bg-[#111720]'
              : 'border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]'
          }`}
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Sortie 1</p>
              <h2 className="mt-0.5 text-base font-semibold text-slate-900 dark:text-slate-100">
                Module Magisk flashable
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Structure systemless complète avec <span className="font-mono">customize.sh</span>,{' '}
                <span className="font-mono">sepolicy.rule</span>,{' '}
                <span className="font-mono">post-fs-data.sh</span> et{' '}
                <span className="font-mono">SHA256SUMS</span>.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setOutputMode('magisk');
                setSelectedFilePath('customize.sh');
              }}
              className={`shrink-0 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                outputMode === 'magisk'
                  ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/50 dark:text-blue-300'
                  : 'border border-slate-300 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
              }`}
            >
              Inspecter
            </button>
          </div>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3 dark:border-slate-800">
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {includedCount} payload(s) · {formatBytes(includedBytes)}
            </span>
            <button
              type="button"
              disabled={exporting}
              onClick={() => handleDownloadZip('magisk')}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md bg-blue-700 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 disabled:opacity-50 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Télécharger module (.zip)
            </button>
          </div>
        </div>

        <div
          className={`rounded-lg border p-4 transition-colors ${
            outputMode === 'target'
              ? 'border-blue-600 bg-white dark:border-blue-500 dark:bg-[#111720]'
              : 'border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111720]'
          }`}
        >
          <div className="flex items-start justify-between gap-3">
            <div>
              <p className="text-xs text-slate-500 dark:text-slate-400">Sortie 2</p>
              <h2 className="mt-0.5 text-base font-semibold text-slate-900 dark:text-slate-100">
                Injection directe dans la cible
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                Arborescence cible avec fusion{' '}
                <span className="font-mono">fs_config</span> /{' '}
                <span className="font-mono">file_contexts</span>, écriture atomique et script{' '}
                <span className="font-mono">rollback.sh</span>.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setOutputMode('target');
                setSelectedFilePath('apply_to_target.sh');
              }}
              className={`shrink-0 rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                outputMode === 'target'
                  ? 'bg-blue-50 text-blue-700 dark:bg-blue-950/50 dark:text-blue-300'
                  : 'border border-slate-300 text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800'
              }`}
            >
              Inspecter
            </button>
          </div>
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-slate-100 pt-3 dark:border-slate-800">
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {targetFiles.length} fichiers dont apply & rollback
            </span>
            <button
              type="button"
              disabled={exporting}
              onClick={() => handleDownloadZip('target')}
              className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-900 transition-colors hover:bg-slate-50 disabled:opacity-50 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-100 dark:hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Télécharger patch cible (.zip)
            </button>
          </div>
        </div>
      </div>

      {/* Magisk module metadata fields when viewing Magisk */}
      {outputMode === 'magisk' && (
        <div className="grid grid-cols-1 gap-4 rounded-lg border border-slate-200 bg-white p-4 sm:grid-cols-3 dark:border-slate-800 dark:bg-[#111720]">
          <div>
            <label htmlFor="magisk-id" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Identifiant du module
            </label>
            <input
              id="magisk-id"
              type="text"
              value={moduleId}
              onChange={(e) => setModuleId(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="magisk-name" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Nom affiché dans Magisk
            </label>
            <input
              id="magisk-name"
              type="text"
              value={moduleName}
              onChange={(e) => setModuleName(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="magisk-author" className="block text-xs font-medium text-slate-600 dark:text-slate-400">
              Auteur
            </label>
            <input
              id="magisk-author"
              type="text"
              value={author}
              onChange={(e) => setAuthor(e.target.value)}
              className="mt-1 w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-blue-600 dark:border-slate-700 dark:bg-[#0B0F14] dark:text-slate-100"
            />
          </div>
        </div>
      )}

      {/* Live artifact tree + file preview */}
      <section className="grid grid-cols-1 overflow-hidden rounded-lg border border-slate-200 bg-white lg:grid-cols-12 dark:border-slate-800 dark:bg-[#111720]">
        <div className="max-h-[420px] overflow-y-auto border-b border-slate-200 lg:col-span-4 lg:border-b-0 lg:border-r dark:border-slate-800">
          <div className="border-b border-slate-200 px-4 py-2.5 text-xs font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
            Arborescence générée ({activeFiles.length} fichiers)
          </div>
          <ul className="divide-y divide-slate-100 dark:divide-slate-800/70">
            {activeFiles.map((file) => {
              const selected = activePreview?.path === file.path;
              return (
                <li key={file.path}>
                  <button
                    type="button"
                    onClick={() => setSelectedFilePath(file.path)}
                    className={`w-full truncate px-4 py-2 text-left font-mono text-[11px] transition-colors ${
                      selected
                        ? 'bg-blue-50 font-medium text-blue-800 dark:bg-blue-950/40 dark:text-blue-300'
                        : 'text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800/40'
                    }`}
                    title={file.path}
                  >
                    {file.path}
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
        <div className="flex flex-col lg:col-span-8">
          <div className="flex items-center justify-between border-b border-slate-200 px-4 py-2.5 dark:border-slate-800">
            <span className="truncate font-mono text-xs text-slate-700 dark:text-slate-300">
              {activePreview?.path}
            </span>
            <span className="shrink-0 text-[11px] text-slate-500 dark:text-slate-400">
              {activePreview?.executable ? 'exécutable (0755)' : 'lecture (0644)'}
            </span>
          </div>
          <pre className="max-h-[380px] flex-1 overflow-auto bg-[#0F172A] p-4 font-mono text-xs leading-relaxed text-slate-100">
            {activePreview?.content}
          </pre>
        </div>
      </section>
    </div>
  );
}
