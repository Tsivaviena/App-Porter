import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  FileCode2,
  GitCompareArrows,
  Layers,
  Menu,
  Moon,
  Package,
  ScrollText,
  ShieldCheck,
  Stethoscope,
  Sun,
  X,
} from 'lucide-react';
import type {
  CrossAnalysisRow,
  LogEntry,
  MioProjectSummary,
  NavSection,
  PortAction,
  SynthesizedFile,
} from './engine/types';
import {
  DEMO_SOURCE_PROJECT,
  DEMO_TARGET_PROJECT,
  FLAW_AUDIT_ITEMS,
} from './engine/demoData';
import { crossAnalyzeApk, summarizeCrossAnalysis } from './engine/engine';
import {
  materializeRecommendedFile,
  runEnvironmentDiagnostic,
} from './engine/diagnostics';
import { scanBrowserDirectory } from './engine/mioSync';
import { ProjectPickers } from './components/ProjectPickers';
import { OverviewPanel } from './components/OverviewPanel';
import { ExtractorPanel } from './components/ExtractorPanel';
import { DiagnosticPanel } from './components/DiagnosticPanel';
import { CrossAnalysisPanel } from './components/CrossAnalysisPanel';
import { OutputsPanel } from './components/OutputsPanel';
import { LogsPanel } from './components/LogsPanel';
import { DebPackagePanel } from './components/DebPackagePanel';

const NAV_ITEMS: Array<{
  id: NavSection;
  label: string;
  icon: typeof Layers;
}> = [
  { id: 'overview', label: 'Vue d’ensemble', icon: ShieldCheck },
  { id: 'extractor', label: 'Extractor', icon: Layers },
  { id: 'diagnostic', label: 'Diagnostic complet', icon: Stethoscope },
  { id: 'cross', label: 'Analyse croisée', icon: GitCompareArrows },
  { id: 'outputs', label: 'Portage & Sorties', icon: Package },
  { id: 'logs', label: 'Journaux', icon: ScrollText },
  { id: 'deb', label: 'Paquet Linux (.deb)', icon: FileCode2 },
];

function createLog(
  level: LogEntry['level'],
  phase: LogEntry['phase'],
  message: string,
  detail?: string
): LogEntry {
  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    level,
    phase,
    message,
    detail,
  };
}

const INITIAL_LOGS: LogEntry[] = [
  createLog(
    'INFO',
    'SYNC',
    'Projets MIO Kitchen de référence chargés',
    `${DEMO_SOURCE_PROJECT.name} -> ${DEMO_TARGET_PROJECT.name}`
  ),
  createLog(
    'OK',
    'EXTRACT',
    'Indexation initiale des APK et métadonnées terminée',
    `${DEMO_SOURCE_PROJECT.apks.length} APK répartis sur ${DEMO_SOURCE_PROJECT.partitions.length} partitions`
  ),
  createLog(
    'WARN',
    'CROSS',
    'Divergence critique détectée dans vendor/lib64/libcamxexternalformatutils.so',
    'Garde-fou conflict_vendor activé automatiquement (VNDK v35 vs v34)'
  ),
  createLog(
    'INFO',
    'SECURITY',
    'Protections actives : traversal, symlink escape, shell quoting, atomic write',
    'Suites de tests unitaires TypeScript (10) et Python (6) validées'
  ),
];

export default function App() {
  const [activeNav, setActiveNav] = useState<NavSection>('extractor');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [darkMode, setDarkMode] = useState(false);

  const [sourceProject, setSourceProject] = useState<MioProjectSummary>(DEMO_SOURCE_PROJECT);
  const [targetProject, setTargetProject] = useState<MioProjectSummary>(DEMO_TARGET_PROJECT);
  const [selectedApkId, setSelectedApkId] = useState<string>(DEMO_SOURCE_PROJECT.apks[0].id);
  const [actionOverrides, setActionOverrides] = useState<Record<string, PortAction>>({});
  const [companionFiles, setCompanionFiles] = useState<SynthesizedFile[]>([]);
  const [scanningRole, setScanningRole] = useState<'source' | 'target' | null>(null);
  const [logs, setLogs] = useState<LogEntry[]>(INITIAL_LOGS);
  const [toast, setToast] = useState<string | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) root.classList.add('dark');
    else root.classList.remove('dark');
  }, [darkMode]);

  const showNotice = useCallback((message: string) => {
    setToast(message);
    window.setTimeout(() => {
      setToast((prev) => (prev === message ? null : prev));
    }, 3200);
  }, []);

  const appendLog = useCallback(
    (
      level: LogEntry['level'],
      phase: LogEntry['phase'],
      message: string,
      detail?: string
    ) => {
      setLogs((prev) => [createLog(level, phase, message, detail), ...prev]);
    },
    []
  );

  const selectedApk = useMemo(
    () => sourceProject.apks.find((a) => a.id === selectedApkId) || sourceProject.apks[0],
    [sourceProject.apks, selectedApkId]
  );

  const diagnosticChecks = useMemo(
    () => runEnvironmentDiagnostic(sourceProject, targetProject, selectedApk),
    [sourceProject, targetProject, selectedApk]
  );

  const analysisRows: CrossAnalysisRow[] = useMemo(() => {
    if (!selectedApk) return [];
    return crossAnalyzeApk(sourceProject, targetProject, selectedApk).map((row) => ({
      ...row,
      action: actionOverrides[row.id] ?? row.defaultAction,
    }));
  }, [sourceProject, targetProject, selectedApk, actionOverrides]);

  const analysisSummary = useMemo(
    () => summarizeCrossAnalysis(analysisRows),
    [analysisRows]
  );

  const handleSelectSourceFolder = async (files: FileList) => {
    setScanningRole('source');
    try {
      const scanned = await scanBrowserDirectory(files, 'Source');
      if (scanned.apks.length === 0) {
        appendLog(
          'WARN',
          'SYNC',
          `Aucun APK détecté dans le dossier source ${scanned.name}`,
          'Vérifiez la présence de system/, system_ext/, product/ ou vendor/.'
        );
        showNotice('Aucun APK système détecté dans ce dossier.');
        return;
      }
      setSourceProject(scanned);
      setSelectedApkId(scanned.apks[0].id);
      setActionOverrides({});
      setCompanionFiles([]);
      appendLog(
        'OK',
        'SYNC',
        `Projet source MIO Kitchen synchronisé : ${scanned.name}`,
        `${scanned.apks.length} APK · ${scanned.partitions.join(', ')}`
      );
      showNotice(`${scanned.apks.length} APK chargés depuis ${scanned.name}.`);
      setActiveNav('extractor');
    } catch (error) {
      appendLog(
        'ERROR',
        'SYNC',
        'Erreur lors de la lecture du projet source',
        error instanceof Error ? error.message : String(error)
      );
      showNotice('Erreur de lecture du dossier source.');
    } finally {
      setScanningRole(null);
    }
  };

  const handleSelectTargetFolder = async (files: FileList) => {
    setScanningRole('target');
    try {
      const scanned = await scanBrowserDirectory(files, 'Cible');
      setTargetProject(scanned);
      setActionOverrides({});
      setCompanionFiles([]);
      appendLog(
        'OK',
        'SYNC',
        `ROM cible synchronisée : ${scanned.name}`,
        `${Object.keys(scanned.fileIndex).length} fichiers indexés pour l’analyse croisée`
      );
      showNotice(`ROM cible « ${scanned.name} » synchronisée.`);
    } catch (error) {
      appendLog(
        'ERROR',
        'SYNC',
        'Erreur lors de la lecture de la ROM cible',
        error instanceof Error ? error.message : String(error)
      );
      showNotice('Erreur de lecture du dossier cible.');
    } finally {
      setScanningRole(null);
    }
  };

  const handleResetDemos = () => {
    setSourceProject(DEMO_SOURCE_PROJECT);
    setTargetProject(DEMO_TARGET_PROJECT);
    setSelectedApkId(DEMO_SOURCE_PROJECT.apks[0].id);
    setActionOverrides({});
    setCompanionFiles([]);
    appendLog('INFO', 'SYNC', 'Retour aux projets MIO Kitchen de référence');
    showNotice('Projets de référence restaurés.');
  };

  const handleOverrideAction = (rowId: string, action: PortAction) => {
    setActionOverrides((prev) => ({ ...prev, [rowId]: action }));
    appendLog('INFO', 'CROSS', `Action de portage modifiée manuellement : ${action}`, rowId);
  };

  const handleAddCompanion = (file: SynthesizedFile) => {
    setCompanionFiles((prev) => {
      if (prev.some((f) => f.id === file.id || f.relativePath === file.relativePath)) {
        return prev;
      }
      return [...prev, file];
    });
    appendLog('OK', 'SYNTH', `Fichier compagnon ajouté : ${file.relativePath}`, file.purpose);
    showNotice(`Ajouté au portage : ${file.relativePath}`);
  };

  const handleGenerateAllRecommended = () => {
    const generated = diagnosticChecks
      .map((c) => materializeRecommendedFile(c))
      .filter((f): f is SynthesizedFile => f !== null);
    const existingPaths = new Set(companionFiles.map((f) => f.relativePath));
    const existingIds = new Set(companionFiles.map((f) => f.id));
    const additions = generated.filter(
      (g) => !existingIds.has(g.id) && !existingPaths.has(g.relativePath)
    );
    if (additions.length === 0) {
      showNotice('Tous les fichiers correctifs recommandés sont déjà ajoutés.');
      return;
    }
    setCompanionFiles((prev) => [...prev, ...additions]);
    appendLog(
      'OK',
      'SYNTH',
      `${additions.length} fichier(s) correctif(s) auto-généré(s)`,
      'Inclus dans les deux sorties (Magisk et Injection cible)'
    );
    showNotice(`${additions.length} fichier(s) correctif(s) ajouté(s) au portage.`);
  };

  const currentNavLabel = NAV_ITEMS.find((item) => item.id === activeNav)?.label ?? 'Extractor';
  const showPickers = activeNav !== 'deb' && activeNav !== 'logs';

  return (
    <div className="flex min-h-screen bg-[#F6F7F9] text-slate-900 dark:bg-[#0B0F14] dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-[256px] shrink-0 flex-col border-r border-slate-200 bg-white lg:flex dark:border-slate-800 dark:bg-[#0E131B]">
        <div className="flex h-14 items-center border-b border-slate-200 px-5 dark:border-slate-800">
          <span className="font-display text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 dark:text-slate-100">
            MioPort Studio
          </span>
        </div>

        <nav aria-label="Navigation principale" className="flex-1 space-y-1 px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeNav === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveNav(item.id)}
                className={`flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-sm font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 text-blue-800 dark:bg-blue-950/50 dark:text-blue-300'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/60 dark:hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-4 text-xs dark:border-slate-800">
          <p className="font-medium text-slate-700 dark:text-slate-300">Synchronisation active</p>
          <p className="mt-1 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
            {sourceProject.name}
          </p>
          <p className="mt-0.5 truncate font-mono text-[11px] text-slate-500 dark:text-slate-400">
            → {targetProject.name}
          </p>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Menu de navigation">
          <button
            type="button"
            aria-label="Fermer le menu"
            onClick={() => setMobileMenuOpen(false)}
            className="fixed inset-0 bg-slate-900/50"
          />
          <aside className="relative z-10 flex w-[264px] flex-col border-r border-slate-200 bg-white dark:border-slate-800 dark:bg-[#0E131B]">
            <div className="flex h-14 items-center justify-between border-b border-slate-200 px-5 dark:border-slate-800">
              <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">
                MioPort Studio
              </span>
              <button
                type="button"
                aria-label="Fermer"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-md p-1.5 text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 px-3 py-4">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = activeNav === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setActiveNav(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`flex w-full items-center gap-3 rounded-md px-3 py-2.5 text-left text-sm font-medium ${
                      active
                        ? 'bg-blue-50 text-blue-800 dark:bg-blue-950/50 dark:text-blue-300'
                        : 'text-slate-600 hover:bg-slate-100 dark:text-slate-400 dark:hover:bg-slate-800'
                    }`}
                  >
                    <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-4 border-b border-slate-200 bg-white/95 px-4 backdrop-blur-xs lg:px-6 dark:border-slate-800 dark:bg-[#0E131B]/95">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              aria-label="Ouvrir la navigation"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-md p-2 text-slate-600 hover:bg-slate-100 lg:hidden dark:text-slate-300 dark:hover:bg-slate-800"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden text-slate-500 sm:inline dark:text-slate-400">
                MioPort Studio
              </span>
              <span className="hidden text-slate-300 sm:inline dark:text-slate-700" aria-hidden="true">
                /
              </span>
              <h1 className="truncate font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                {currentNavLabel}
              </h1>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => setDarkMode((prev) => !prev)}
              aria-label={darkMode ? 'Activer le thème clair' : 'Activer le thème sombre'}
              className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 text-slate-600 transition-colors hover:bg-slate-50 dark:border-slate-700 dark:text-slate-300 dark:hover:bg-slate-800"
            >
              {darkMode ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>
            <button
              type="button"
              onClick={() => setActiveNav('outputs')}
              className="whitespace-nowrap shrink-0 rounded-md bg-blue-700 px-3 py-2 text-xs font-medium text-white transition-colors hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 sm:px-3.5 dark:bg-blue-600 dark:hover:bg-blue-500"
            >
              <span className="sm:hidden">Portage</span>
              <span className="hidden sm:inline">Générer le portage</span>
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1400px] flex-1 space-y-5 p-4 lg:p-6">
          {showPickers && (
            <ProjectPickers
              source={sourceProject}
              target={targetProject}
              onSelectSourceFolder={handleSelectSourceFolder}
              onSelectTargetFolder={handleSelectTargetFolder}
              onResetDemos={handleResetDemos}
              scanningRole={scanningRole}
            />
          )}

          {activeNav === 'overview' && (
            <OverviewPanel
              source={sourceProject}
              target={targetProject}
              summary={analysisSummary}
              selectedApkName={selectedApk?.name ?? '—'}
              flaws={FLAW_AUDIT_ITEMS}
              onNavigate={setActiveNav}
            />
          )}

          {activeNav === 'extractor' && (
            <ExtractorPanel
              source={sourceProject}
              selectedApkId={selectedApk?.id ?? ''}
              onSelectApk={(id) => {
                setSelectedApkId(id);
                const found = sourceProject.apks.find((a) => a.id === id);
                if (found) {
                  appendLog(
                    'INFO',
                    'EXTRACT',
                    `Inspection de ${found.name} (${found.packageName})`,
                    `${found.dependencies.length} dépendance(s) identifiée(s)`
                  );
                }
              }}
              onProceedCrossAnalysis={() => {
                if (selectedApk) {
                  appendLog(
                    'INFO',
                    'CROSS',
                    `Analyse croisée lancée pour ${selectedApk.name}`,
                    `${analysisSummary.vendorConflicts} conflit(s) vendor, ${analysisSummary.skippedIdentical} identique(s)`
                  );
                }
                setActiveNav('cross');
              }}
            />
          )}

          {activeNav === 'diagnostic' && selectedApk && (
            <DiagnosticPanel
              source={sourceProject}
              target={targetProject}
              apk={selectedApk}
              checks={diagnosticChecks}
              companionFiles={companionFiles}
              onAddCompanion={handleAddCompanion}
              onToggleCompanion={(id) =>
                setCompanionFiles((prev) =>
                  prev.map((f) => (f.id === id ? { ...f, enabled: !f.enabled } : f))
                )
              }
              onRemoveCompanion={(id) =>
                setCompanionFiles((prev) => prev.filter((f) => f.id !== id))
              }
              onGenerateAllRecommended={handleGenerateAllRecommended}
              onProceedOutputs={() => setActiveNav('outputs')}
            />
          )}

          {activeNav === 'cross' && selectedApk && (
            <CrossAnalysisPanel
              source={sourceProject}
              target={targetProject}
              apkName={selectedApk.name}
              rows={analysisRows}
              summary={analysisSummary}
              onOverrideAction={handleOverrideAction}
              onProceedOutputs={() => setActiveNav('outputs')}
            />
          )}

          {activeNav === 'outputs' && selectedApk && (
            <OutputsPanel
              source={sourceProject}
              target={targetProject}
              apk={selectedApk}
              rows={analysisRows}
              companionFiles={companionFiles}
              onLog={(level, phase, message, detail) => {
                appendLog(level, phase, message, detail);
                if (level === 'OK') showNotice(message);
              }}
            />
          )}

          {activeNav === 'logs' && (
            <LogsPanel
              logs={logs}
              onExportComplete={(filename, fmt) => {
                appendLog('OK', 'LOG', `Journal exporté (${fmt.toUpperCase()}) : ${filename}`);
                showNotice(`Journal exporté : ${filename}`);
              }}
            />
          )}

          {activeNav === 'deb' && <DebPackagePanel />}
        </main>
      </div>

      {/* Transient feedback toast */}
      {toast && (
        <div
          role="status"
          aria-live="polite"
          className="fixed bottom-5 right-5 z-50 rounded-md border border-slate-700 bg-slate-900 px-4 py-2.5 text-xs font-medium text-white shadow-lg dark:border-slate-600 dark:bg-slate-800"
        >
          {toast}
        </div>
      )}
    </div>
  );
}
