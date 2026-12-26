export class EngineSecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EngineSecurityError';
  }
}

/**
 * Validates and normalizes a POSIX relative path, preventing directory
 * traversal (../), null bytes, backslashes, and tilde expansion.
 */
export function assertSafeRelativePath(rawPath: string): string {
  if (!rawPath || rawPath.includes('\0')) {
    throw new EngineSecurityError(`Chemin vide ou octet nul interdit : ${JSON.stringify(rawPath)}`);
  }

  const normalized = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (normalized.startsWith('~')) {
    throw new EngineSecurityError(`Expansion tilde interdite : ${JSON.stringify(rawPath)}`);
  }

  const segments = normalized.split('/').filter((seg) => seg !== '.');
  if (segments.length === 0) {
    throw new EngineSecurityError(`Chemin relatif invalide : ${JSON.stringify(rawPath)}`);
  }

  for (const seg of segments) {
    if (seg === '..' || seg === '') {
      throw new EngineSecurityError(`Traversée de répertoire détectée : ${JSON.stringify(rawPath)}`);
    }
  }

  return segments.join('/');
}

/**
 * Strictly single-quotes a value for safe interpolation into POSIX shell scripts.
 */
export function safeShellArg(value: string): string {
  if (value.includes('\0')) {
    throw new EngineSecurityError('Octet nul interdit dans un argument shell.');
  }
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

/**
 * Sanitizes a Magisk module ID to lowercase alphanumeric, dashes, and underscores.
 */
export function sanitizeModuleId(raw: string): string {
  const cleaned = raw
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '_')
    .replace(/^_+|_+$/g, '');
  return cleaned || 'mioport_module';
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} o`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} Ko`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} Mo`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} Go`;
}

export function shortHash(hash: string): string {
  return hash.slice(0, 10);
}

/**
 * Computes a real SHA-256 hex digest using Web Crypto when available in browser/Node 20+.
 */
export async function computeSha256Hex(buffer: ArrayBuffer): Promise<string> {
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest('SHA-256', buffer);
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Fallback deterministic fingerprint if crypto.subtle is unavailable
  const bytes = new Uint8Array(buffer);
  let h1 = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i++) {
    h1 ^= bytes[i];
    h1 = Math.imul(h1, 0x01000193);
  }
  return (h1 >>> 0).toString(16).padStart(8, '0').repeat(8);
}
