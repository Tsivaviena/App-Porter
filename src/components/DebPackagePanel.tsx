import { useEffect, useState } from 'react';
import { Check, Copy, Download } from 'lucide-react';
import { formatBytes } from '../engine/security';

interface RepoFile {
  path: string;
  sizeBytes: number;
  language: string;
  content: string;
}

interface RepoResponse {
  repoName: string;
  fileCount: number;
  totalBytes: number;
  files: RepoFile[];
}

export function DebPackagePanel() {
  const [repo, setRepo] = useState<RepoResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activePath, setActivePath] = useState('.github/workflows/build-deb.yml');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    let mounted = true;
    fetch('/api/linux-repo/files')
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<RepoResponse>;
      })
      .then((data) => {
        if (!mounted) return;
        setRepo(data);
        if (!data.files.some((f) => f.path === activePath) && data.files[0]) {
          setActivePath(data.files[0].path);
        }
        setLoading(false);
      })
      .catch((err) => {
        if (!mounted) return;
        setError(err instanceof Error ? err.message : 'Erreur chargement dépôt');
        setLoading(false);
      });
    return () => {
      mounted = false;
    };
  }, []);

  const activeFile = repo?.files.find((f) => f.path === activePath) || repo?.files[0];

  const handleCopy = async () => {
    if (!activeFile) return;
    await navigator.clipboard.writeText(activeFile.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="space-y-5">
      {/* Header & download CTA */}
      <div className="flex flex-col justify-between gap-4 rounded-lg border border-slate-200 bg-white p-5 lg:flex-row lg:items-center dark:border-slate-800 dark:bg-[#111720]">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Logiciel Linux installable (.deb) · 100% offline & &lt; 70 Mo
          </h2>
          <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
            Application native Python 3.11+ / PyQt6 avec CLI <span className="font-mono">mioport</span> (
            <span className="font-mono">diagnose</span>, <span className="font-mono">synthesize</span>,{' '}
            <span className="font-mono">port</span>), zéro dépendance réseau et contrôle CI strict de taille{' '}
            <span className="font-mono">&lt;= 70 Mo</span>.
          </p>
          {repo && (
            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {repo.fileCount} fichiers sources · {formatBytes(repo.totalBytes)} · Limite .deb : 70 Mo · Licence MIT
            </p>
          )}
        </div>
        <a
          href="/api/linux-repo/download"
          download="mioport-studio-linux-deb-github-ready.zip"
          className="inline-flex shrink-0 items-center justify-center gap-2 whitespace-nowrap rounded-md bg-blue-700 px-4 py-2.5 text-xs font-medium text-white transition-colors hover:bg-blue-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600 dark:bg-blue-600 dark:hover:bg-blue-500"
        >
          <Download className="h-3.5 w-3.5" aria-hidden="true" />
          Télécharger le dépôt GitHub (.zip)
        </a>
      </div>

      {/* Quick GitHub push instructions */}
      <div className="rounded-lg border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111720]">
        <h3 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
          Déploiement rapide vers GitHub Actions
        </h3>
        <pre className="mt-2 overflow-x-auto rounded-md bg-[#0F172A] p-3 font-mono text-xs leading-relaxed text-slate-100">
{`unzip mioport-studio-linux-deb-github-ready.zip && cd mioport-studio
git init && git add . && git commit -m "Initial MioPort Studio Linux .deb release"
git remote add origin https://github.com/VOTRE_COMPTE/mioport-studio.git
git branch -M main && git push -u origin main
# Pour publier une Release GitHub avec le .deb attaché :
git tag v1.0.0 && git push origin v1.0.0`}
        </pre>
      </div>

      {/* Live Repository Explorer */}
      <section className="grid grid-cols-1 overflow-hidden rounded-lg border border-slate-200 bg-white lg:grid-cols-12 dark:border-slate-800 dark:bg-[#111720]">
        {loading ? (
          <div className="col-span-12 p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            Chargement de l’arborescence du paquet Linux...
          </div>
        ) : error ? (
          <div className="col-span-12 p-8 text-center text-xs text-red-700 dark:text-red-400">
            Impossible de charger les fichiers du dépôt : {error}
          </div>
        ) : (
          <>
            <div className="max-h-[500px] overflow-y-auto border-b border-slate-200 lg:col-span-4 lg:border-b-0 lg:border-r dark:border-slate-800">
              <div className="border-b border-slate-200 px-4 py-2.5 text-xs font-medium text-slate-500 dark:border-slate-800 dark:text-slate-400">
                Fichiers du dépôt Linux ({repo?.fileCount})
              </div>
              <ul className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {repo?.files.map((file) => {
                  const selected = activeFile?.path === file.path;
                  return (
                    <li key={file.path}>
                      <button
                        type="button"
                        onClick={() => setActivePath(file.path)}
                        className={`flex w-full items-center justify-between gap-2 px-4 py-2 text-left text-[11px] transition-colors ${
                          selected
                            ? 'bg-blue-50 font-medium text-blue-800 dark:bg-blue-950/40 dark:text-blue-300'
                            : 'text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800/40'
                        }`}
                      >
                        <span className="truncate font-mono" title={file.path}>
                          {file.path}
                        </span>
                        <span className="shrink-0 font-mono tabular-nums text-slate-400">
                          {formatBytes(file.sizeBytes)}
                        </span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            </div>

            <div className="flex flex-col lg:col-span-8">
              <div className="flex items-center justify-between gap-3 border-b border-slate-200 px-4 py-2.5 dark:border-slate-800">
                <span className="truncate font-mono text-xs text-slate-700 dark:text-slate-300">
                  {activeFile?.path}
                </span>
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex shrink-0 items-center gap-1.5 rounded border border-slate-300 px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800"
                >
                  {copied ? (
                    <>
                      <Check className="h-3 w-3 text-emerald-600" aria-hidden="true" />
                      Copié
                    </>
                  ) : (
                    <>
                      <Copy className="h-3 w-3" aria-hidden="true" />
                      Copier
                    </>
                  )}
                </button>
              </div>
              <pre className="max-h-[460px] flex-1 overflow-auto bg-[#0F172A] p-4 font-mono text-xs leading-relaxed text-slate-100">
                {activeFile?.content}
              </pre>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
