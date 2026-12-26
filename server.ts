import express from 'express';
import fs from 'fs';
import path from 'path';
import JSZip from 'jszip';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const LINUX_APP_DIR = path.resolve(__dirname, 'linux-app');

interface RepoFileEntry {
  path: string;
  sizeBytes: number;
  language: string;
  content: string;
}

function detectLanguage(filePath: string): string {
  if (filePath.endsWith('.py')) return 'python';
  if (filePath.endsWith('.yml') || filePath.endsWith('.yaml')) return 'yaml';
  if (filePath.endsWith('.sh') || filePath.endsWith('postinst') || filePath.endsWith('prerm')) return 'bash';
  if (filePath.endsWith('.toml')) return 'toml';
  if (filePath.endsWith('.md')) return 'markdown';
  if (filePath.endsWith('.svg')) return 'xml';
  if (filePath.endsWith('.desktop') || filePath.endsWith('control')) return 'ini';
  return 'text';
}

function collectRepoFiles(baseDir: string, currentDir: string, acc: RepoFileEntry[]): void {
  if (!fs.existsSync(currentDir)) return;
  const entries = fs.readdirSync(currentDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.name === '__pycache__' || entry.name === '.pytest_cache' || entry.name === 'dist' || entry.name === 'build') {
      continue;
    }
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isSymbolicLink()) continue;
    const resolved = path.resolve(fullPath);
    if (!resolved.startsWith(baseDir + path.sep) && resolved !== baseDir) continue;
    if (entry.isDirectory()) {
      collectRepoFiles(baseDir, resolved, acc);
    } else if (entry.isFile()) {
      const rel = path.relative(baseDir, resolved).replace(/\\/g, '/');
      const stats = fs.statSync(resolved);
      if (stats.size > 250_000) continue;
      const content = fs.readFileSync(resolved, 'utf-8');
      acc.push({
        path: rel,
        sizeBytes: stats.size,
        language: detectLanguage(rel),
        content,
      });
    }
  }
}

async function startServer() {
  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'mioport-studio' });
  });

  app.get('/api/linux-repo/files', (_req, res) => {
    try {
      const files: RepoFileEntry[] = [];
      collectRepoFiles(LINUX_APP_DIR, LINUX_APP_DIR, files);
      res.json({
        repoName: 'mioport-studio-linux-deb',
        fileCount: files.length,
        totalBytes: files.reduce((sum, f) => sum + f.sizeBytes, 0),
        files,
      });
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Erreur lecture dépôt' });
    }
  });

  app.get('/api/linux-repo/download', async (_req, res) => {
    try {
      const files: RepoFileEntry[] = [];
      collectRepoFiles(LINUX_APP_DIR, LINUX_APP_DIR, files);
      const zip = new JSZip();
      for (const file of files) {
        const isExec =
          file.path.endsWith('.sh') ||
          file.path.endsWith('/postinst') ||
          file.path.endsWith('/prerm');
        zip.file(`mioport-studio/${file.path}`, file.content, {
          unixPermissions: isExec ? '755' : '644',
        });
      }
      const buffer = await zip.generateAsync({
        type: 'nodebuffer',
        platform: 'UNIX',
        compression: 'DEFLATE',
        compressionOptions: { level: 6 },
      });
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader(
        'Content-Disposition',
        'attachment; filename="mioport-studio-linux-deb-github-ready.zip"'
      );
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.send(buffer);
    } catch (error) {
      res.status(500).json({ error: error instanceof Error ? error.message : 'Erreur génération ZIP' });
    }
  });

  const isProd = process.env.NODE_ENV === 'production';
  if (isProd) {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const port = Number(process.env.PORT) || 3000;
  app.listen(port, '0.0.0.0', () => {
    console.log(`MioPort Studio listening on http://localhost:${port}`);
  });
}

startServer().catch((err) => {
  console.error(err);
  process.exit(1);
});
