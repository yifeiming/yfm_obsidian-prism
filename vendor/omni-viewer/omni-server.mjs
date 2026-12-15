// Obsidian Prism — Omni Local Streaming Gateway & Sandbox RPC (127.0.0.1 loopback)

import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

function readPackageVersion(fallback = '1.0.9') {
  try {
    const pkgPath = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'package.json');
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    if (pkg && typeof pkg.version === 'string' && pkg.version.trim()) return pkg.version.trim();
  } catch {}
  return fallback;
}

export const OMNI_VERSION = readPackageVersion();
export const OMNI_BINDING = '__agPrismOmniCall';

const MAX_TEXT_SLICE_BYTES = 2 * 1024 * 1024;
const DEFAULT_HEAD_BYTES = 262144;
const MAX_SANDBOX_MOUNTS = 64;
const DEFAULT_SANDBOX_TTL_MS = 30 * 60 * 1000;

const VIEWER_CSP = [
  "default-src 'self' blob: data:",
  "script-src 'unsafe-inline' 'self' blob:",
  "style-src 'unsafe-inline' 'self'",
  "img-src 'self' data: blob: http: https:",
  "media-src 'self' data: blob:",
  "font-src 'self' data: blob:",
  "connect-src 'self'",
  "frame-src 'self' blob: data:",
  "object-src 'none'",
  "base-uri 'none'",
].join('; ');

export const SANDBOX_HTML_CSP = "sandbox allow-scripts; connect-src 'none'; form-action 'none'; navigate-to 'none'";
const SUPPORTED_VIEWER_LANGS = Object.freeze(['zh-CN', 'zh-TW', 'en', 'ja', 'ko', 'es', 'fr', 'de', 'tr']);
function normalizeViewerLang(raw) {
  const s = String(raw || '').trim();
  if (!s) return 'zh-CN';
  const lo = s.toLowerCase();
  if (lo === 'yue' || lo.startsWith('yue-') || lo === 'zh-yue' || lo.includes('cantonese')) return 'zh-CN';
  if (lo === 'zh-hk' || lo === 'zh-mo' || lo === 'zh-tw' || lo.startsWith('zh-hant')) return 'zh-TW';
  if (lo === 'tr' || lo.startsWith('tr-') || lo === 'turkish' || lo === 'türkçe') return 'tr';
  return SUPPORTED_VIEWER_LANGS.includes(s) ? s : 'zh-CN';
}

const MIME_BY_EXT = Object.freeze({
  '.mp4': 'video/mp4',
  '.m4v': 'video/mp4',
  '.mov': 'video/quicktime',
  '.webm': 'video/webm',
  '.mkv': 'video/x-matroska',
  '.ogv': 'video/ogg',
  '.avi': 'video/x-msvideo',
  '.mp3': 'audio/mpeg',
  '.wav': 'audio/wav',
  '.ogg': 'audio/ogg',
  '.opus': 'audio/opus',
  '.m4a': 'audio/mp4',
  '.aac': 'audio/aac',
  '.flac': 'audio/flac',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.avif': 'image/avif',
  '.bmp': 'image/bmp',
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.pdf': 'application/pdf',
  '.csv': 'text/csv; charset=utf-8',
  '.tsv': 'text/tab-separated-values; charset=utf-8',
  '.jsonl': 'application/x-ndjson; charset=utf-8',
  '.ndjson': 'application/x-ndjson; charset=utf-8',
  '.ttf': 'font/ttf',
  '.otf': 'font/otf',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.mmd': 'text/plain; charset=utf-8',
  '.mermaid': 'text/plain; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.cjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.xml': 'application/xml; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.log': 'text/plain; charset=utf-8',
  '.yml': 'text/yaml; charset=utf-8',
  '.yaml': 'text/yaml; charset=utf-8',
});

const KIND_BY_EXT = Object.freeze({
  '.mp4': 'video',
  '.m4v': 'video',
  '.mov': 'video',
  '.webm': 'video',
  '.mkv': 'video',
  '.ogv': 'video',
  '.avi': 'video',
  '.mp3': 'audio',
  '.wav': 'audio',
  '.ogg': 'audio',
  '.opus': 'audio',
  '.m4a': 'audio',
  '.aac': 'audio',
  '.flac': 'audio',
  '.svg': 'svg',
  '.png': 'image',
  '.jpg': 'image',
  '.jpeg': 'image',
  '.webp': 'image',
  '.gif': 'image',
  '.ico': 'image',
  '.avif': 'image',
  '.bmp': 'image',
  '.html': 'html',
  '.htm': 'html',
  '.pdf': 'pdf',
  '.csv': 'table',
  '.tsv': 'table',
  '.jsonl': 'table',
  '.ndjson': 'table',
  '.ttf': 'font',
  '.otf': 'font',
  '.woff': 'font',
  '.woff2': 'font',
  '.mmd': 'mermaid',
  '.mermaid': 'mermaid',
});

const BLOCKED_EXTERNAL_EXEC_EXTS = new Set([
  '.bat', '.cmd', '.ps1', '.psm1', '.psd1', '.vbs', '.vbe', '.wsf', '.wsh', '.ws', '.sct',
  '.hta', '.scr', '.pif', '.com', '.msi', '.msp', '.reg', '.lnk', '.url', '.scf', '.exe',
  '.dll', '.cpl', '.msc', '.jar', '.jse', '.js', '.cjs', '.mjs', '.appref-ms', '.search-ms',
  '.library-ms', '.app', '.command', '.terminal', '.chm', '.iso', '.img', '.vhd', '.vhdx', '.inf',
]);

const SENSITIVE_BASENAMES = new Set([
  'keys.txt',
  'secrets.json',
  '.npmrc',
  '.pypirc',
  '.git-credentials',
  '.netrc',
  '.envrc',
  '.pgpass',
  '.bash_history',
  'consolehost_history.txt',
  'hosts.yml',
  'logins.json',
  'key4.db',
  'obsidian-prism-sidebar.json',
  'credentials.json',
  'kubeconfig',
  'cookies',
  'cookies-journal',
  'login data',
  'login data-journal',
  'local state',
  'web data',
]);

const SENSITIVE_EXTS = new Set([
  '.pem', '.key', '.pfx', '.p12', '.kdbx', '.jks', '.keystore', '.ppk', '.ovpn',
]);

const SENSITIVE_DIR_SEGMENTS = new Set(['.ssh', '.aws', '.gnupg', '.kube']);

// 拦截远程 Windows UNC / SMB 路径（防 NetNTLMv2 哈希泄露，仅放行本地盘符或 WSL 回路）
export function isBlockedUncPath(rawInput) {
  if (!rawInput || typeof rawInput !== 'string') return false;
  let s = rawInput.trim();
  if (!s) return false;
  if (s.startsWith('@') && s.length > 1 && !s.startsWith('@/')) s = s.slice(1).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    s = s.slice(1, -1).trim();
  }
  if (/^file:\/\//i.test(s)) {
    const afterScheme = s.slice(7);
    if (!afterScheme.startsWith('/')) {
      const host = afterScheme.split(/[/?#\\]/)[0].toLowerCase();
      if (
        host &&
        host !== 'localhost' &&
        host !== '127.0.0.1' &&
        host !== '[::1]' &&
        host !== 'wsl.localhost' &&
        host !== 'wsl$' &&
        !/^[a-z]:$/i.test(host)
      ) {
        return true;
      }
    }
    try {
      s = decodeURIComponent(afterScheme);
    } catch {
      s = afterScheme;
    }
  }
  if (/^[\\/]{2}/.test(s)) {
    const rest = s.replace(/^[\\/]+/, '');
    if (/^[?.][\\/]/.test(rest)) {
      const inner = rest.slice(2).replace(/^[\\/]+/, '');
      if (/^[A-Za-z]:(?:[\\/]|$)/.test(inner)) {
        return false;
      }
      const uncMatch = inner.match(/^(?:global[\\/]+)*unc[\\/]+(.+)$/i);
      if (uncMatch) {
        const uncHost = uncMatch[1].split(/[\\/]/)[0].toLowerCase();
        return uncHost !== 'localhost' && uncHost !== '127.0.0.1' && uncHost !== 'wsl.localhost' && uncHost !== 'wsl$';
      }
      // 除本地盘符与本地回环 UNC 白名单外，拦截全部 NT 设备路径（如 GLOBALROOT\Device\LanmanRedirector / WebDavRedirector / Mup 等）
      return true;
    }
    const host = rest.split(/[\\/]/)[0].toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === 'wsl.localhost' || host === 'wsl$') {
      return false;
    }
    return true;
  }
  return false;
}

// 敏感凭据文件统一黑名单校验
export function isSensitiveFilePath(filePath) {
  if (!filePath || typeof filePath !== 'string') return false;
  const normalized = filePath.replace(/\\/g, '/').replace(/\/+$/, '');
  const base = path.posix.basename(normalized).toLowerCase();
  if (!base) return false;
  if (base === '.env' || base.startsWith('.env.')) return true;
  if (/^obsidian-prism-thought.*\.json(?:\.tmp)?$/i.test(base)) return true;
  if (SENSITIVE_BASENAMES.has(base)) return true;
  const ext = path.posix.extname(base);
  if (ext && SENSITIVE_EXTS.has(ext)) return true;
  if (/^id_(?:rsa|ed25519|ecdsa|dsa)(?:\.pem|\.key)?$/.test(base)) return true;
  const segs = normalized.toLowerCase().split('/');
  for (let i = 0; i < segs.length; i++) {
    if (SENSITIVE_DIR_SEGMENTS.has(segs[i])) return true;
    if (segs[i] === 'thought-translator' && base.endsWith('.json')) return true;
  }
  return false;
}

export function detectPreviewKind(filePath, mime = '') {
  const ext = path.extname(String(filePath || '')).toLowerCase();
  if (KIND_BY_EXT[ext]) return KIND_BY_EXT[ext];
  const lowMime = String(mime || '').toLowerCase();
  if (lowMime.startsWith('video/')) return 'video';
  if (lowMime.startsWith('audio/')) return 'audio';
  if (lowMime === 'image/svg+xml') return 'svg';
  if (lowMime.startsWith('image/')) return 'image';
  if (lowMime.startsWith('text/html')) return 'html';
  if (lowMime === 'application/pdf') return 'pdf';
  if (lowMime.startsWith('font/')) return 'font';
  return 'text';
}

export function lookupMimeType(filePath, isBinary = false) {
  const ext = path.extname(String(filePath || '')).toLowerCase();
  if (MIME_BY_EXT[ext]) return MIME_BY_EXT[ext];
  return isBinary ? 'application/octet-stream' : 'text/plain; charset=utf-8';
}

// 解析本地路径、file:// URI 以及 #L10-L20 / :10:5 / (10,5) 行号定位
export function parseRawPathInput(rawInput, workspaceHint = '') {
  let raw = String(rawInput || '').trim();
  if (!raw || raw.includes('\0')) {
    return { cleanPath: '', blockedUnc: false, lineStart: null, lineEnd: null, col: null };
  }
  if (isBlockedUncPath(raw)) {
    return { cleanPath: '', blockedUnc: true, lineStart: null, lineEnd: null, col: null };
  }
  if (raw.startsWith('@') && raw.length > 1 && !raw.startsWith('@/')) {
    raw = raw.slice(1).trim();
  }
  if ((raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'"))) {
    raw = raw.slice(1, -1).trim();
  }

  let lineStart = null;
  let lineEnd = null;
  const hashMatch = /#L?(\d+)(?:-(?:L)?(\d+))?$/i.exec(raw);
  if (hashMatch) {
    lineStart = parseInt(hashMatch[1], 10);
    lineEnd = hashMatch[2] ? parseInt(hashMatch[2], 10) : lineStart;
    raw = raw.slice(0, hashMatch.index);
  }

  if (/^file:\/\//i.test(raw)) {
    try {
      const u = new URL(raw);
      raw = fileURLToPath(u);
    } catch {
      raw = decodeURIComponent(raw.replace(/^file:\/\/\/?/i, ''));
      if (process.platform === 'win32' && /^\/[A-Za-z]:/.test(raw)) {
        raw = raw.slice(1);
      }
    }
  } else {
    try {
      if (/%[0-9A-Fa-f]{2}/.test(raw)) raw = decodeURIComponent(raw);
    } catch {}
  }

  if (isBlockedUncPath(raw)) {
    return { cleanPath: '', blockedUnc: true, lineStart, lineEnd, col: null };
  }

  let col = null;
  if (lineStart === null) {
    const parenMatch = /\((\d+)(?:,\s*(\d+))?\)$/.exec(raw);
    if (parenMatch) {
      lineStart = parseInt(parenMatch[1], 10);
      lineEnd = lineStart;
      if (parenMatch[2]) col = parseInt(parenMatch[2], 10);
      raw = raw.slice(0, parenMatch.index);
    } else {
      const colonMatch = /^(.*?):(\d+)(?:(?:-(\d+))|(?::(\d+)))?$/.exec(raw);
      if (colonMatch && colonMatch[1] && !/^[A-Za-z]$/.test(colonMatch[1])) {
        raw = colonMatch[1];
        lineStart = parseInt(colonMatch[2], 10);
        lineEnd = colonMatch[3] ? parseInt(colonMatch[3], 10) : lineStart;
        if (colonMatch[4]) col = parseInt(colonMatch[4], 10);
      }
    }
  }

  raw = raw.trim();
  if (!raw) return { cleanPath: '', blockedUnc: false, lineStart, lineEnd, col };
  if (isBlockedUncPath(raw)) {
    return { cleanPath: '', blockedUnc: true, lineStart, lineEnd, col };
  }

  let wsRoot = '';
  if (workspaceHint && typeof workspaceHint === 'string' && !isBlockedUncPath(workspaceHint)) {
    const parsedWs = /^file:\/\//i.test(workspaceHint.trim())
      ? parseRawPathInput(workspaceHint.trim(), '').cleanPath
      : workspaceHint.trim();
    if (parsedWs && !isBlockedUncPath(parsedWs)) wsRoot = path.resolve(parsedWs);
  }

  let absPath;
  if (path.isAbsolute(raw) || (process.platform === 'win32' && /^[A-Za-z]:[\\/]/.test(raw))) {
    absPath = path.resolve(raw);
  } else if (wsRoot) {
    absPath = path.resolve(wsRoot, raw);
  } else {
    absPath = path.resolve(raw);
  }

  if (isBlockedUncPath(absPath)) {
    return { cleanPath: '', blockedUnc: true, lineStart, lineEnd, col };
  }

  let relPath = '';
  if (wsRoot) {
    const rel = path.relative(wsRoot, absPath);
    if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
      relPath = rel.replace(/\\/g, '/');
    }
  }

  return { cleanPath: absPath, blockedUnc: false, wsRoot, relPath, lineStart, lineEnd, col };
}

function constantTimeTokenMatch(expectedHex, providedStr) {
  if (typeof expectedHex !== 'string' || typeof providedStr !== 'string') return false;
  if (expectedHex.length === 0 || expectedHex.length !== providedStr.length) return false;
  const a = Buffer.from(expectedHex, 'utf8');
  const b = Buffer.from(providedStr, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

// 回退切片尾部未闭合的 UTF-8 多字节序列（1~3 字节），避免跨分片拼接出现 \uFFFD 乱码
function trimIncompleteUtf8Tail(buf) {
  const len = buf.length;
  if (len < 4) return len;
  let contCount = 0;
  let idx = len - 1;
  while (idx >= 0 && contCount < 3 && (buf[idx] & 0xc0) === 0x80) {
    contCount++;
    idx--;
  }
  if (idx < 0) return len;
  const lead = buf[idx];
  if (lead < 0x80) {
    // 若最后几个是孤立延续字节，保留原长；正常 ASCII 结尾无需截断
    return len;
  }
  let expectedTotal = 0;
  if (lead >= 0xc2 && lead <= 0xdf) expectedTotal = 2;
  else if (lead >= 0xe0 && lead <= 0xef) expectedTotal = 3;
  else if (lead >= 0xf0 && lead <= 0xf4) expectedTotal = 4;
  else return len;

  const actualBytes = 1 + contCount;
  if (actualBytes < expectedTotal && idx > 0) {
    return idx;
  }
  return len;
}

async function resolveSafeFileRealPath(absPath, { allowDir = false } = {}) {
  if (!absPath || isBlockedUncPath(absPath)) {
    const err = new Error('Blocked unsafe or remote UNC path');
    err.statusCode = 403;
    throw err;
  }
  if (isSensitiveFilePath(absPath)) {
    const err = new Error('Access to sensitive file blocked');
    err.statusCode = 403;
    throw err;
  }
  let realTarget;
  try {
    realTarget = await fs.promises.realpath(absPath);
  } catch (e) {
    const err = new Error('Target file not found');
    err.code = e?.code || 'ENOENT';
    err.statusCode = 404;
    throw err;
  }
  if (isBlockedUncPath(realTarget) || isSensitiveFilePath(realTarget)) {
    const err = new Error('Access to sensitive target blocked');
    err.statusCode = 403;
    throw err;
  }
  const st = await fs.promises.stat(realTarget);
  if (!st.isFile() && !(allowDir && st.isDirectory())) {
    const err = new Error('Target is not a regular file');
    err.statusCode = 400;
    throw err;
  }
  return { realTarget, stat: st };
}

async function readSafeFileSlice(absPath, offset = 0, maxBytes = DEFAULT_HEAD_BYTES) {
  const { realTarget, stat: st } = await resolveSafeFileRealPath(absPath, { allowDir: false });
  const rawOff = Math.floor(Number(offset) || 0);
  const safeOffset = rawOff > 0 ? (rawOff < st.size ? rawOff : st.size) : 0;
  const rawMax = Math.floor(Number(maxBytes) || DEFAULT_HEAD_BYTES);
  const clampedMax = rawMax > 0 && rawMax <= MAX_TEXT_SLICE_BYTES ? rawMax : DEFAULT_HEAD_BYTES;
  const avail = st.size > safeOffset ? st.size - safeOffset : 0;
  const toRead = avail < clampedMax ? avail : clampedMax;
  if (!(toRead >= 0 && toRead <= MAX_TEXT_SLICE_BYTES)) {
    throw new RangeError('Slice size out of bounds');
  }

  const buf = Buffer.alloc(toRead);
  let fh = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      fh = await fs.promises.open(realTarget, 'r');
      break;
    } catch (e) {
      if (attempt < 2 && (e?.code === 'EBUSY' || e?.code === 'EPERM')) {
        await new Promise((r) => setTimeout(r, 15));
        continue;
      }
      throw e;
    }
  }
  let bytesRead = 0;
  try {
    if (toRead > 0) {
      const res = await fh.read(buf, 0, toRead, safeOffset);
      bytesRead = res.bytesRead;
    }
  } finally {
    await fh.close();
  }

  let sliceBuf = buf.subarray(0, bytesRead);
  let hasNullByte = false;
  const probeLen = Math.min(sliceBuf.length, 4096);
  for (let i = 0; i < probeLen; i++) {
    if (sliceBuf[i] === 0) {
      hasNullByte = true;
      break;
    }
  }

  const rawTruncated = safeOffset + bytesRead < st.size;
  if (!hasNullByte && rawTruncated) {
    const cleanLen = trimIncompleteUtf8Tail(sliceBuf);
    if (cleanLen > 0 && cleanLen < sliceBuf.length) {
      sliceBuf = sliceBuf.subarray(0, cleanLen);
      bytesRead = cleanLen;
    }
  }

  const nextOffset = safeOffset + bytesRead;
  const truncated = nextOffset < st.size;
  return {
    realTarget,
    stat: st,
    buffer: sliceBuf,
    hasNullByte,
    offset: safeOffset,
    bytesRead,
    truncated,
    nextOffset: truncated ? nextOffset : null,
  };
}

function parseHttpByteRange(rangeHeader, totalSize) {
  if (!rangeHeader || typeof rangeHeader !== 'string' || !rangeHeader.startsWith('bytes=')) {
    return null;
  }
  if (totalSize <= 0) return { unsatisfiable: true };
  const spec = rangeHeader.slice('bytes='.length).split(',')[0].trim();
  const m = /^(\d*)-(\d*)$/.exec(spec);
  if (!m || (m[1] === '' && m[2] === '')) return { unsatisfiable: true };

  let start;
  let end;
  if (m[1] === '') {
    const suffixLen = parseInt(m[2], 10);
    if (!Number.isFinite(suffixLen) || suffixLen <= 0) return { unsatisfiable: true };
    start = Math.max(0, totalSize - suffixLen);
    end = totalSize - 1;
  } else {
    start = parseInt(m[1], 10);
    end = m[2] !== '' ? parseInt(m[2], 10) : totalSize - 1;
    if (!Number.isFinite(start) || !Number.isFinite(end) || start < 0 || start >= totalSize || end < start) {
      return { unsatisfiable: true };
    }
    end = Math.min(end, totalSize - 1);
  }
  return { start, end, length: end - start + 1 };
}

function buildFallbackViewerHtml(ctx) {
  const esc = (s) =>
    String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  return `<!doctype html><html lang="${esc(ctx.lang || 'zh-CN')}" data-theme="${esc(ctx.theme || 'dark')}" data-ag-cs-corners="${esc(ctx.corners || 'balanced')}"><head><meta charset="utf-8"><title>${esc(ctx.name || 'Omni Workbench')}</title></head><body><main data-kind="${esc(ctx.kind)}" data-stream="${esc(ctx.streamUrl || '')}">${esc(ctx.name || ctx.kind)}</main></body></html>`;
}

export class OmniServer {
  constructor(options = {}) {
    this.host = '127.0.0.1';
    this.requestedPort = Number.isInteger(options.port) && options.port >= 0 ? options.port : 0;
    this.token =
      typeof options.token === 'string' && options.token.length >= 32
        ? options.token
        : crypto.randomBytes(32).toString('hex');
    this.sandboxSecret = crypto.randomBytes(32);
    this.sandboxTtlMs =
      Number.isFinite(Number(options.sandboxTtlMs)) && Number(options.sandboxTtlMs) > 0
        ? Math.floor(Number(options.sandboxTtlMs))
        : DEFAULT_SANDBOX_TTL_MS;
    this.version = options.version || OMNI_VERSION;
    this.execHooks = options.execHooks || null;
    this.customWorkbenchRenderer = options.renderWorkbenchHtml || null;
    this.server = null;
    this.port = 0;
    this.baseUrl = '';
    this.sockets = new Set();
    this.sandboxMounts = new Map();
    this._workbenchModPromise = null;
    this._officeProc = null;
    this._officeInfo = null;
    this._officeStarting = null;
  }

  get running() {
    return Boolean(this.server && this.port > 0);
  }

  async start() {
    if (this.server && this.port > 0) return this.getServerInfo();

    const srv = http.createServer((req, res) => {
      void this._handleHttpRequest(req, res);
    });

    srv.on('connection', (socket) => {
      this.sockets.add(socket);
      socket.on('close', () => this.sockets.delete(socket));
    });

    await new Promise((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(this.requestedPort, this.host, () => {
        srv.removeListener('error', reject);
        resolve();
      });
    });

    const addr = srv.address();
    this.server = srv;
    this.port = typeof addr === 'object' && addr ? addr.port : this.requestedPort;
    this.baseUrl = `http://127.0.0.1:${this.port}`;
    return this.getServerInfo();
  }

  async stop() {
    const srv = this.server;
    this.server = null;
    this.port = 0;
    this.baseUrl = '';
    this.sandboxMounts.clear();
    for (const sock of this.sockets) {
      try {
        sock.destroy();
      } catch {}
    }
    this.sockets.clear();
    if (this._officeProc) {
      try {
        this._officeProc.kill();
      } catch {}
      this._officeProc = null;
    }
    this._officeInfo = null;
    this._officeStarting = null;
    if (srv) {
      await new Promise((resolve) => srv.close(() => resolve()));
    }
  }

  _checkOfficeHealth(info) {
    if (!info?.baseUrl) return Promise.resolve(false);
    return new Promise((resolve) => {
      try {
        const req = http.get(`${info.baseUrl}/healthz`, { timeout: 700 }, (res) => {
          res.resume();
          resolve(res.statusCode === 200);
        });
        req.on('error', () => resolve(false));
        req.on('timeout', () => {
          try { req.destroy(); } catch {}
          resolve(false);
        });
      } catch {
        resolve(false);
      }
    });
  }

  async ensureOfficeServer() {
    if (this._officeInfo && (await this._checkOfficeHealth(this._officeInfo))) {
      return this._officeInfo;
    }
    if (this._officeStarting) return this._officeStarting;

    this._officeStarting = (async () => {
      const sidecarScript = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'office-viewer', 'dist', 'sidecar-server.mjs');
      if (!fs.existsSync(sidecarScript)) {
        return { ok: false, error: 'office-viewer_not_installed' };
      }
      if (this._officeProc) {
        try { this._officeProc.kill(); } catch {}
        this._officeProc = null;
      }
      this._officeInfo = null;

      const officeToken = crypto.randomBytes(24).toString('hex');
      const child = spawn(process.execPath, [sidecarScript, '--port=0', `--token=${officeToken}`], {
        cwd: path.dirname(sidecarScript),
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: {
          ...process.env,
          NODE_USE_ENV_PROXY: '0',
        },
      });
      this._officeProc = child;

      return await new Promise((resolve) => {
        let settled = false;
        let buf = '';
        const finish = (val) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve(val);
        };
        const timer = setTimeout(() => {
          finish({ ok: false, error: 'office-viewer_start_timeout' });
        }, 8000);

        const onChunk = (chunk) => {
          buf += String(chunk || '');
          const m = /http:\/\/127\.0\.0\.1:(\d+)/.exec(buf);
          if (m) {
            const port = Number(m[1]);
            const info = { ok: true, baseUrl: `http://127.0.0.1:${port}`, token: officeToken, port };
            this._officeInfo = info;
            finish(info);
          }
        };

        child.stdout?.on('data', onChunk);
        child.stderr?.on('data', onChunk);
        child.on('error', (err) => {
          if (this._officeProc === child) {
            this._officeProc = null;
            this._officeInfo = null;
          }
          finish({ ok: false, error: err?.message || 'office-viewer_spawn_failed' });
        });
        child.on('exit', () => {
          if (this._officeProc === child) {
            this._officeProc = null;
            this._officeInfo = null;
          }
          finish({ ok: false, error: 'office-viewer_exited' });
        });
      });
    })().finally(() => {
      this._officeStarting = null;
    });

    return this._officeStarting;
  }

  async convertWordToPdf(localDocPath) {
    const ext = path.extname(localDocPath).toLowerCase();
    if (ext !== '.docx' && ext !== '.doc') return null;
    const isValidPdf = (p) => {
      try {
        const st = fs.statSync(p);
        if (!st.isFile() || st.size < 8) return false;
        const fd = fs.openSync(p, 'r');
        const head = Buffer.alloc(5);
        const n = fs.readSync(fd, head, 0, 5, 0);
        fs.closeSync(fd);
        return n === 5 && head.toString('ascii') === '%PDF-';
      } catch {
        return false;
      }
    };
    let hash = '';
    try {
      const buf = await fs.promises.readFile(localDocPath);
      hash = crypto.createHash('sha256').update(buf).digest('hex').slice(0, 16);
    } catch {
      return null;
    }
    const cachePdf = `${localDocPath}.${hash}.pdf`;
    if (isValidPdf(cachePdf)) return cachePdf;

    if (!this._wordPdfInFlight) this._wordPdfInFlight = new Map();
    if (this._wordPdfInFlight.has(cachePdf)) {
      return await this._wordPdfInFlight.get(cachePdf);
    }

    const tmpPdf = `${cachePdf}.${process.pid}.${Date.now()}.tmp.pdf`;
    const job = (async () => {
      try {
        if (process.platform === 'win32') {
          const psScript = [
            '$ErrorActionPreference = "Stop"',
            '$src = $env:AG_WORD_SRC',
            '$dst = $env:AG_WORD_DST',
            '$app = $null; $doc = $null; $used = ""',
            'foreach ($prog in @("KWPS.Application", "Word.Application")) {',
            '  try { $app = New-Object -ComObject $prog; $used = $prog; break } catch {}',
            '}',
            'if (-not $app) { exit 2 }',
            'try {',
            '  $app.Visible = $false',
            '  try { $app.DisplayAlerts = 0 } catch {}',
            '  try { $app.ScreenUpdating = $false } catch {}',
            '  if ($used -eq "KWPS.Application") {',
            '    $doc = $app.Documents.Open($src, $false, $true)',
            '    $doc.ExportAsFixedFormat($dst, 17)',
            '  } else {',
            '    $doc = $app.Documents.Open($src, $false, $true, $false, "", "", $true)',
            '    $doc.ExportAsFixedFormat($dst, 17, $false, 1, 0, 1, 1, 0, $false, $false, 0, $false, $false, $false)',
            '  }',
            '} finally {',
            '  $noSave = 0',
            '  if ($doc) { try { $doc.Close([ref]$noSave) } catch { try { $doc.Close($false) } catch { try { $doc.Close() } catch {} } } }',
            '  if ($app) { try { $app.Quit([ref]$noSave) } catch { try { $app.Quit() } catch {} } }',
            '}',
          ].join('\n');
          const encodedCmd = Buffer.from(psScript, 'utf16le').toString('base64');
          await new Promise((resolve, reject) => {
            const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encodedCmd], {
              stdio: ['ignore', 'pipe', 'pipe'],
              windowsHide: true,
              env: { ...process.env, AG_WORD_SRC: localDocPath, AG_WORD_DST: tmpPdf },
            });
            let stderr = '';
            child.stderr?.on('data', (c) => { stderr += c.toString('utf8'); });
            const timer = setTimeout(() => {
              try { child.kill(); } catch {}
              reject(new Error('word_pdf_timeout'));
            }, 90000);
            child.on('error', (err) => { clearTimeout(timer); reject(err); });
            child.on('close', (code) => {
              clearTimeout(timer);
              if (isValidPdf(tmpPdf)) resolve();
              else reject(new Error(`word_pdf_exit_${code}: ${stderr.trim().slice(0, 240)}`));
            });
          });
          await fs.promises.rename(tmpPdf, cachePdf);
          return cachePdf;
        }
        // macOS / Linux fallback via LibreOffice if installed
        const outDir = path.dirname(localDocPath);
        await new Promise((resolve, reject) => {
          const child = spawn('soffice', ['--headless', '--convert-to', 'pdf', '--outdir', outDir, localDocPath], {
            stdio: ['ignore', 'pipe', 'pipe'],
          });
          const timer = setTimeout(() => { try { child.kill(); } catch {} reject(new Error('soffice_timeout')); }, 90000);
          child.on('error', (err) => { clearTimeout(timer); reject(err); });
          child.on('close', (code) => { clearTimeout(timer); code === 0 ? resolve() : reject(new Error(`soffice_exit_${code}`)); });
        });
        const loOut = path.join(outDir, `${path.basename(localDocPath, ext)}.pdf`);
        if (isValidPdf(loOut)) {
          await fs.promises.rename(loOut, cachePdf);
          return cachePdf;
        }
        return null;
      } catch {
        try { fs.rmSync(tmpPdf, { force: true }); } catch {}
        return null;
      }
    })().finally(() => {
      this._wordPdfInFlight.delete(cachePdf);
    });

    this._wordPdfInFlight.set(cachePdf, job);
    return await job;
  }

  async fetchRemoteOfficeFile(remoteHost, remotePath) {
    const host = String(remoteHost || '').trim();
    const rPath = String(remotePath || '').trim();
    if (!host || host.startsWith('-') || !/^[a-zA-Z0-9._:@-]+$/.test(host)) {
      throw new Error('Invalid remoteHost');
    }
    if (!rPath.startsWith('/') || rPath.includes('\0')) {
      throw new Error('Invalid remotePath');
    }
    const ext = path.extname(rPath).toLowerCase();
    if (!['.docx', '.doc', '.xlsx', '.xls', '.pptx'].includes(ext)) {
      throw new Error(`Unsupported remote Office extension: ${ext}`);
    }
    const sq = `'${rPath.replace(/'/g, "'\\''")}'`;
    const sshBaseArgs = ['-o', 'BatchMode=yes', '-o', 'ClearAllForwardings=yes', '-o', 'ConnectTimeout=5', '--', host];

    const statOut = await new Promise((resolve, reject) => {
      const child = spawn('ssh', [...sshBaseArgs, `stat -c '%Y %s' -- ${sq}`], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let out = '';
      let err = '';
      const timer = setTimeout(() => { try { child.kill(); } catch {} reject(new Error('Remote stat timeout')); }, 10000);
      child.stdout?.on('data', (c) => { out += String(c); });
      child.stderr?.on('data', (c) => { err += String(c); });
      child.on('error', (e) => { clearTimeout(timer); reject(e); });
      child.on('close', (code) => {
        clearTimeout(timer);
        if (code !== 0) reject(new Error(err.trim() || `Remote stat exited ${code}`));
        else resolve(out.trim());
      });
    });

    const parts = statOut.split(/\s+/);
    const mtime = parts[0] || '0';
    const size = Number(parts[1] || '0');
    if (!Number.isFinite(size) || size <= 0) throw new Error('Remote file is empty or unreadable');
    if (size > 100 * 1024 * 1024) throw new Error('Remote Office file exceeds 100MB limit');

    const key = crypto.createHash('sha256').update(`${host}\0${rPath}\0${mtime}\0${size}`).digest('hex').slice(0, 16);
    const safeName = path.basename(rPath).replace(/[<>:"/\\|?*\x00-\x1f]/g, '_') || `remote${ext}`;
    const cacheDir = path.join(os.tmpdir(), 'ag-prism-remote-office', key);
    const localPath = path.join(cacheDir, safeName);

    try {
      const existing = await fs.promises.stat(localPath);
      if (existing.isFile() && existing.size === size) return localPath;
    } catch {}

    await fs.promises.mkdir(cacheDir, { recursive: true });
    const tmpPath = `${localPath}.${process.pid}.${Date.now()}.tmp`;
    await new Promise((resolve, reject) => {
      const child = spawn('ssh', [...sshBaseArgs, `cat -- ${sq}`], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      const ws = fs.createWriteStream(tmpPath);
      let err = '';
      const timer = setTimeout(() => {
        try { child.kill(); } catch {}
        try { ws.destroy(); } catch {}
        reject(new Error('Remote file download timeout'));
      }, 45000);
      child.stdout.pipe(ws);
      child.stderr?.on('data', (c) => { err += String(c); });
      let failed = false;
      const fail = (e) => {
        if (failed) return;
        failed = true;
        clearTimeout(timer);
        try { ws.destroy(); } catch {}
        fs.promises.unlink(tmpPath).catch(() => {});
        reject(e);
      };
      ws.on('error', fail);
      child.on('error', fail);
      child.on('close', (code) => {
        if (failed) return;
        if (code !== 0) return fail(new Error(err.trim() || `Remote cat exited ${code}`));
        ws.end(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    });

    await fs.promises.rename(tmpPath, localPath);
    return localPath;
  }

  getServerInfo() {
    return {
      ok: Boolean(this.server && this.port > 0),
      baseUrl: this.baseUrl,
      token: this.token,
      port: this.port,
      pid: process.pid,
      version: this.version,
    };
  }

  _deriveSandboxToken(mountId) {
    return crypto
      .createHmac('sha256', this.sandboxSecret)
      .update(`omni-sandbox-v1:${mountId}`)
      .digest('hex');
  }

  _pruneExpiredSandboxMounts(now = Date.now()) {
    for (const [id, entry] of this.sandboxMounts.entries()) {
      if (!entry || entry.expiresAt <= now) {
        this.sandboxMounts.delete(id);
      }
    }
  }

  _registerSandboxDir(realRootDir) {
    const now = Date.now();
    this._pruneExpiredSandboxMounts(now);
    const mountId = crypto.createHash('sha256').update(realRootDir).digest('hex').slice(0, 16);
    if (this.sandboxMounts.has(mountId)) {
      this.sandboxMounts.delete(mountId);
    } else if (this.sandboxMounts.size >= MAX_SANDBOX_MOUNTS) {
      const oldestKey = this.sandboxMounts.keys().next().value;
      if (oldestKey !== undefined) this.sandboxMounts.delete(oldestKey);
    }
    this.sandboxMounts.set(mountId, { realRootDir, expiresAt: now + this.sandboxTtlMs });
    return mountId;
  }

  _resolveSandboxRoot(mountId) {
    const entry = this.sandboxMounts.get(mountId);
    if (!entry) return null;
    const now = Date.now();
    if (entry.expiresAt <= now) {
      this.sandboxMounts.delete(mountId);
      return null;
    }
    entry.expiresAt = now + this.sandboxTtlMs;
    return entry.realRootDir;
  }

  _isValidHostHeader(req) {
    const rawHost = typeof req.headers.host === 'string' ? req.headers.host.trim().toLowerCase() : '';
    if (!rawHost) return false;
    return rawHost === `127.0.0.1:${this.port}` || rawHost === '127.0.0.1';
  }

  _isTrustedLocalOrigin(origin) {
    if (typeof origin !== 'string' || !origin || origin === 'null' || /[\r\n\s]/.test(origin)) {
      return false;
    }
    const lowOrigin = origin.toLowerCase();
    if (/^(?:vscode-file|app):\/\/[a-z0-9._-]+$/.test(lowOrigin)) {
      return true;
    }
    return /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/.test(lowOrigin);
  }

  _resolveCorsHeaders(req, { isSandbox = false } = {}) {
    const rawOrigin = typeof req.headers?.origin === 'string' ? req.headers.origin.trim() : '';
    const corsHeaders = { Vary: 'Origin' };
    if (!rawOrigin) {
      return corsHeaders;
    }
    if (rawOrigin === 'null') {
      if (isSandbox) {
        corsHeaders['Access-Control-Allow-Origin'] = 'null';
      }
      return corsHeaders;
    }
    if (this._isTrustedLocalOrigin(rawOrigin)) {
      corsHeaders['Access-Control-Allow-Origin'] = rawOrigin;
    }
    return corsHeaders;
  }

  _isTrustedOriginAndFetchSite(req, { isSandbox = false, isViewerOrStream = false } = {}) {
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    let trustedLocalOrigin = false;
    if (origin && origin !== 'null') {
      if (this._isTrustedLocalOrigin(origin)) {
        trustedLocalOrigin = true;
      } else {
        return false;
      }
    }
    const fetchSite = typeof req.headers['sec-fetch-site'] === 'string' ? req.headers['sec-fetch-site'].trim().toLowerCase() : '';
    if (fetchSite === 'cross-site' && !isSandbox) {
      const fetchDest = typeof req.headers['sec-fetch-dest'] === 'string' ? req.headers['sec-fetch-dest'].trim().toLowerCase() : '';
      const fetchMode = typeof req.headers['sec-fetch-mode'] === 'string' ? req.headers['sec-fetch-mode'].trim().toLowerCase() : '';
      // 允许本地桌面宿主 (vscode-file:// / https://127.0.0.1) 通过 iframe/video/audio 嵌入 /viewer 与 /stream，拒绝跨站 API 探测
      if (isViewerOrStream && (trustedLocalOrigin || fetchMode === 'navigate' || fetchDest === 'iframe' || fetchDest === 'video' || fetchDest === 'audio' || fetchDest === 'font' || fetchDest === 'image')) {
        return true;
      }
      if (!trustedLocalOrigin) return false;
    }
    return true;
  }

  async _loadWorkbenchModule() {
    if (this.customWorkbenchRenderer) {
      return { renderWorkbenchHtml: this.customWorkbenchRenderer };
    }
    if (!this._workbenchModPromise) {
      this._workbenchModPromise = import('./workbench-page.mjs').catch(() => {
        this._workbenchModPromise = null;
        return null;
      });
    }
    return this._workbenchModPromise;
  }

  _sendJson(res, statusCode, obj, extraHeaders = {}) {
    if (res.headersSent) return;
    const body = Buffer.from(JSON.stringify(obj), 'utf8');
    res.writeHead(statusCode, {
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Length': body.length,
      'Cache-Control': 'no-store',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders,
    });
    res.end(body);
  }

  async _serveFileStream(req, res, absPath, { isSandbox = false } = {}) {
    let realTarget;
    let st;
    try {
      const resolved = await resolveSafeFileRealPath(absPath, { allowDir: false });
      realTarget = resolved.realTarget;
      st = resolved.stat;
    } catch (err) {
      const code = err?.statusCode || (err?.code === 'ENOENT' ? 404 : 400);
      return this._sendJson(res, code, { ok: false, error: err?.message || 'File unavailable' });
    }

    const ext = path.extname(realTarget).toLowerCase();
    const mime = MIME_BY_EXT[ext] || 'application/octet-stream';
    const baseHeaders = {
      'Content-Type': mime,
      'Accept-Ranges': 'bytes',
      'Cache-Control': 'private, max-age=0, must-revalidate',
      'Referrer-Policy': 'no-referrer',
      ...this._resolveCorsHeaders(req, { isSandbox }),
      'Access-Control-Expose-Headers': 'Accept-Ranges, Content-Range, Content-Length',
      'X-Content-Type-Options': 'nosniff',
    };
    if (isSandbox && (ext === '.html' || ext === '.htm')) {
      delete baseHeaders['X-Content-Type-Options'];
      baseHeaders['Content-Security-Policy'] = SANDBOX_HTML_CSP;
    } else if (ext === '.html' || ext === '.htm' || ext === '.xhtml' || ext === '.svg') {
      baseHeaders['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox";
    }

    const rangeInfo = parseHttpByteRange(req.headers.range, st.size);
    if (rangeInfo && rangeInfo.unsatisfiable) {
      res.writeHead(416, {
        ...baseHeaders,
        'Content-Range': `bytes */${st.size}`,
        'Content-Length': 0,
      });
      res.end();
      return;
    }

    const isHead = req.method === 'HEAD';
    if (rangeInfo) {
      res.writeHead(206, {
        ...baseHeaders,
        'Content-Range': `bytes ${rangeInfo.start}-${rangeInfo.end}/${st.size}`,
        'Content-Length': rangeInfo.length,
      });
      if (isHead) {
        res.end();
        return;
      }
      const stream = fs.createReadStream(realTarget, { start: rangeInfo.start, end: rangeInfo.end });
      const cleanup = () => {
        if (!stream.destroyed) stream.destroy();
      };
      req.once('close', cleanup);
      res.once('close', cleanup);
      stream.on('error', () => {
        cleanup();
        if (!res.headersSent) this._sendJson(res, 500, { ok: false, error: 'Stream read error' });
        else res.destroy();
      });
      stream.pipe(res);
      return;
    }

    res.writeHead(200, {
      ...baseHeaders,
      'Content-Length': st.size,
    });
    if (isHead || st.size === 0) {
      res.end();
      return;
    }
    const stream = fs.createReadStream(realTarget);
    const cleanup = () => {
      if (!stream.destroyed) stream.destroy();
    };
    req.once('close', cleanup);
    res.once('close', cleanup);
    stream.on('error', () => {
      cleanup();
      if (!res.headersSent) this._sendJson(res, 500, { ok: false, error: 'Stream read error' });
      else res.destroy();
    });
    stream.pipe(res);
  }

  async _handleHttpRequest(req, res) {
    try {
      if (!this._isValidHostHeader(req)) {
        return this._sendJson(res, 403, { ok: false, error: 'Forbidden Host header' });
      }

      const rawUrl = req.url || '/';
      const rawPathname = rawUrl.split('?')[0];
      const u = new URL(rawUrl, `http://127.0.0.1:${this.port || 80}`);
      const pathname = u.pathname;
      const isSandboxRoute = pathname.startsWith('/sandbox/');
      const isStreamOrViewer = pathname === '/stream' || pathname === '/viewer';

      if (!this._isTrustedOriginAndFetchSite(req, { isSandbox: isSandboxRoute, isViewerOrStream: isStreamOrViewer })) {
        return this._sendJson(res, 403, { ok: false, error: 'Cross-site request blocked' });
      }

      if (req.method === 'OPTIONS') {
        if (isSandboxRoute || pathname === '/stream') {
          res.writeHead(204, {
            ...this._resolveCorsHeaders(req, { isSandbox: isSandboxRoute }),
            'Access-Control-Allow-Headers': 'Range, Content-Type',
            'Access-Control-Allow-Methods': 'GET, HEAD, OPTIONS',
            'Access-Control-Max-Age': '600',
            'Referrer-Policy': 'no-referrer',
          });
          res.end();
          return;
        }
        res.writeHead(204, { 'Referrer-Policy': 'no-referrer' });
        res.end();
        return;
      }

      if (req.method !== 'GET' && req.method !== 'HEAD') {
        return this._sendJson(res, 405, { ok: false, error: 'Method not allowed' });
      }

      // 1. 单目录只读子令牌沙盒路由: /sandbox/<sandboxTok>/<mountId>/<relPath...>
      if (isSandboxRoute) {
        const rawSegs = rawPathname.slice('/sandbox/'.length).split('/');
        if (rawSegs.length < 3) {
          return this._sendJson(res, 404, { ok: false, error: 'Invalid sandbox path' });
        }
        let pathTok = '';
        let mountId = '';
        let decodedRelSegs;
        try {
          pathTok = decodeURIComponent(rawSegs[0]);
          mountId = decodeURIComponent(rawSegs[1]);
          decodedRelSegs = rawSegs.slice(2).map((s) => decodeURIComponent(s));
        } catch {
          return this._sendJson(res, 400, { ok: false, error: 'Malformed URI encoding' });
        }
        if (!/^[0-9a-f]{16}$/.test(mountId)) {
          return this._sendJson(res, 404, { ok: false, error: 'Invalid sandbox mount' });
        }
        const expectedSandboxTok = this._deriveSandboxToken(mountId);
        if (!constantTimeTokenMatch(expectedSandboxTok, pathTok)) {
          return this._sendJson(res, 401, { ok: false, error: 'Unauthorized sandbox token' });
        }
        if (decodedRelSegs.some((seg) => seg === '..' || seg.includes('\0') || seg.includes('\\'))) {
          return this._sendJson(res, 403, { ok: false, error: 'Sandbox path traversal blocked' });
        }
        const realRoot = this._resolveSandboxRoot(mountId);
        if (!realRoot) {
          return this._sendJson(res, 404, { ok: false, error: 'Sandbox mount expired or not found' });
        }
        const subRel = decodedRelSegs.filter(Boolean).join(path.sep);
        if (!subRel) {
          return this._sendJson(res, 404, { ok: false, error: 'Missing sandbox file path' });
        }
        const candidate = path.resolve(realRoot, subRel);
        const relToRoot = path.relative(realRoot, candidate);
        if (!relToRoot || relToRoot.startsWith('..') || path.isAbsolute(relToRoot)) {
          return this._sendJson(res, 403, { ok: false, error: 'Sandbox path traversal blocked' });
        }
        if (isSensitiveFilePath(candidate)) {
          return this._sendJson(res, 403, { ok: false, error: 'Access to sensitive file blocked' });
        }
        let realTarget;
        try {
          realTarget = await fs.promises.realpath(candidate);
        } catch {
          return this._sendJson(res, 404, { ok: false, error: 'Sandbox asset not found' });
        }
        if (isSensitiveFilePath(realTarget)) {
          return this._sendJson(res, 403, { ok: false, error: 'Access to sensitive file blocked' });
        }
        const realRel = path.relative(realRoot, realTarget);
        if (!realRel || realRel.startsWith('..') || path.isAbsolute(realRel)) {
          return this._sendJson(res, 403, { ok: false, error: 'Sandbox symlink escape blocked' });
        }
        return await this._serveFileStream(req, res, realTarget, { isSandbox: true });
      }

      // 2. 主鉴权令牌常量时间校验（沙盒子令牌在此 100% 拒绝）
      const headerTok = typeof req.headers['x-prism-token'] === 'string' ? req.headers['x-prism-token'].trim() : '';
      const queryTok = u.searchParams.get('token') || '';
      const providedTok = headerTok || queryTok;
      if (!constantTimeTokenMatch(this.token, providedTok)) {
        return this._sendJson(res, 401, { ok: false, error: 'Unauthorized' });
      }

      if (pathname === '/health') {
        return this._sendJson(res, 200, { ok: true, pid: process.pid, version: this.version });
      }

      if (pathname === '/office-info') {
        const off = await this.ensureOfficeServer();
        return this._sendJson(res, off?.ok ? 200 : 503, off || { ok: false, error: 'office-viewer_unavailable' });
      }

      if (pathname === '/meta') {
        const rawPath = u.searchParams.get('path') || '';
        const parsed = parseRawPathInput(rawPath);
        if (parsed.blockedUnc) return this._sendJson(res, 403, { ok: false, error: 'Blocked remote UNC path' });
        const absPath = parsed.cleanPath;
        if (!absPath) return this._sendJson(res, 400, { ok: false, error: 'Missing path parameter' });

        const headBytes = u.searchParams.has('headBytes')
          ? parseInt(u.searchParams.get('headBytes'), 10)
          : DEFAULT_HEAD_BYTES;
        const offset = u.searchParams.has('offset') ? parseInt(u.searchParams.get('offset'), 10) : 0;

        let sliceRes;
        try {
          sliceRes = await readSafeFileSlice(absPath, offset, headBytes);
        } catch (err) {
          const code = err?.statusCode || (err?.code === 'ENOENT' ? 404 : 400);
          return this._sendJson(res, code, { ok: false, error: err?.message || 'Unable to read file metadata' });
        }

        const ext = path.extname(absPath).toLowerCase();
        const previewKind = detectPreviewKind(absPath, MIME_BY_EXT[ext] || '');
        const forceBinary =
          previewKind === 'video' || previewKind === 'audio' || previewKind === 'pdf' || previewKind === 'font' ||
          (previewKind === 'image' && ext !== '.svg');
        const isBinary = forceBinary || sliceRes.hasNullByte;
        const mime = lookupMimeType(absPath, isBinary);

        const payload = {
          ok: true,
          path: absPath,
          name: path.basename(absPath),
          ext,
          size: sliceRes.stat.size,
          mtimeMs: sliceRes.stat.mtimeMs,
          mime,
          isBinary,
          previewKind,
        };
        if (!isBinary) {
          payload.textSlice = sliceRes.buffer.toString('utf8');
          payload.truncated = sliceRes.truncated;
          payload.nextOffset = sliceRes.nextOffset;
        }
        return this._sendJson(res, 200, payload);
      }

      if (pathname === '/stream') {
        const rawPath = u.searchParams.get('path') || '';
        const parsed = parseRawPathInput(rawPath);
        if (parsed.blockedUnc) return this._sendJson(res, 403, { ok: false, error: 'Blocked remote UNC path' });
        const absPath = parsed.cleanPath;
        if (!absPath) return this._sendJson(res, 400, { ok: false, error: 'Missing path parameter' });
        return await this._serveFileStream(req, res, absPath, { isSandbox: false });
      }

      if (pathname === '/sandbox-init') {
        const rawPath = u.searchParams.get('path') || '';
        const parsed = parseRawPathInput(rawPath);
        if (parsed.blockedUnc) return this._sendJson(res, 403, { ok: false, error: 'Blocked remote UNC path' });
        const absPath = parsed.cleanPath;
        if (!absPath) return this._sendJson(res, 400, { ok: false, error: 'Missing path parameter' });

        let realHtmlPath;
        try {
          const resolved = await resolveSafeFileRealPath(absPath, { allowDir: false });
          realHtmlPath = resolved.realTarget;
        } catch (err) {
          const code = err?.statusCode || (err?.code === 'ENOENT' ? 404 : 400);
          return this._sendJson(res, code, { ok: false, error: err?.message || 'HTML file unavailable' });
        }

        const realRootDir = path.dirname(realHtmlPath);
        const fileName = path.basename(realHtmlPath);
        const mountId = this._registerSandboxDir(realRootDir);
        const sandboxTok = this._deriveSandboxToken(mountId);
        const sandboxUrl = `${this.baseUrl}/sandbox/${sandboxTok}/${mountId}/${encodeURIComponent(fileName)}`;
        return this._sendJson(res, 200, {
          ok: true,
          mountId,
          fileName,
          url: sandboxUrl,
          sandboxUrl,
        });
      }

      if (pathname === '/viewer') {
        const rawPath = u.searchParams.get('path') || '';
        const reqKind = (u.searchParams.get('kind') || 'auto').trim().toLowerCase();
        const remoteHost = String(u.searchParams.get('remoteHost') || '').trim();

        if (remoteHost && rawPath) {
          let remotePosixPath = String(rawPath).trim();
          if (/^file:\/\//i.test(remotePosixPath)) {
            try { remotePosixPath = decodeURIComponent(new URL(remotePosixPath).pathname); } catch {}
          }
          remotePosixPath = remotePosixPath.replace(/\\/g, '/');
          if (['.docx', '.doc', '.xlsx', '.xls', '.pptx'].includes(path.extname(remotePosixPath).toLowerCase())) {
            try {
              const localCached = await this.fetchRemoteOfficeFile(remoteHost, remotePosixPath);
              const openMode = (u.searchParams.get('openMode') || 'browser').trim().toLowerCase();
              if (openMode === 'app') {
                await this.handleRpcAction('openExternal', { target: localCached });
                const okHtml = Buffer.from(
                  '<!doctype html><meta charset="utf-8"><title>Opened in Default App</title><body style="background:#0b0b0e;color:#e5e7eb;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;font-size:14px">已用本机默认程序打开，可关闭此标签页。<script>setTimeout(function(){window.close();},300);</script></body>',
                  'utf8'
                );
                res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': okHtml.length, 'Cache-Control': 'no-store' });
                res.end(okHtml);
                return;
              }
              const off = await this.ensureOfficeServer();
              if (off?.ok && off.baseUrl) {
                const targetUrl = `${off.baseUrl}/ui.html?path=${encodeURIComponent(localCached)}&token=${encodeURIComponent(off.token || '')}`;
                res.writeHead(302, { Location: targetUrl, 'Cache-Control': 'no-store' });
                res.end();
                return;
              }
            } catch (err) {
              return this._sendJson(res, 502, { ok: false, error: err?.message || 'Remote Office fetch failed' });
            }
          }
        }

        const parsed = rawPath ? parseRawPathInput(rawPath) : { cleanPath: '', blockedUnc: false };
        if (parsed.blockedUnc) {
          return this._sendJson(res, 403, { ok: false, error: 'Blocked remote UNC path' });
        }
        const absPath = parsed.cleanPath;

        let st = null;
        let realTargetPath = '';
        if (absPath) {
          try {
            const resolved = await resolveSafeFileRealPath(absPath, { allowDir: false });
            realTargetPath = resolved.realTarget;
            st = resolved.stat;
          } catch (err) {
            if (err?.statusCode === 403) {
              return this._sendJson(res, 403, { ok: false, error: err.message });
            }
            st = null;
          }
          if (!st && reqKind !== 'mermaid') {
            return this._sendJson(res, 404, { ok: false, error: 'Target file not found' });
          }
        } else if (reqKind !== 'mermaid') {
          return this._sendJson(res, 400, { ok: false, error: 'Missing path parameter' });
        }

        const wbMod = await this._loadWorkbenchModule();
        const mime = absPath ? lookupMimeType(absPath, false) : 'text/plain; charset=utf-8';
        let resolvedKind = reqKind;
        if (!resolvedKind || resolvedKind === 'auto') {
          if (wbMod && typeof wbMod.detectWorkbenchKind === 'function') {
            resolvedKind = wbMod.detectWorkbenchKind(absPath, mime) || detectPreviewKind(absPath, mime);
          } else {
            resolvedKind = detectPreviewKind(absPath, mime);
          }
        }

        const officeExt = absPath ? path.extname(absPath).toLowerCase() : '';
        if (resolvedKind === 'office' || ['.docx', '.doc', '.xlsx', '.xls', '.pptx'].includes(officeExt)) {
          const off = await this.ensureOfficeServer();
          if (off?.ok && off.baseUrl) {
            const targetUrl = `${off.baseUrl}/ui.html?path=${encodeURIComponent(absPath)}&token=${encodeURIComponent(off.token || '')}`;
            res.writeHead(302, { Location: targetUrl, 'Cache-Control': 'no-store' });
            res.end();
            return;
          }
        }

        let sandboxUrl = '';
        if (resolvedKind === 'html' && realTargetPath && st) {
          const mountId = this._registerSandboxDir(path.dirname(realTargetPath));
          const sandboxTok = this._deriveSandboxToken(mountId);
          sandboxUrl = `${this.baseUrl}/sandbox/${sandboxTok}/${mountId}/${encodeURIComponent(path.basename(realTargetPath))}`;
        }

        const theme = u.searchParams.get('theme') === 'light' ? 'light' : 'dark';
        const rawPal = u.searchParams.get('palette') || 'obsidian';
        const palette = rawPal === 'warm' || rawPal === 'host' ? rawPal : 'obsidian';
        const lightPreset = u.searchParams.get('lightPreset') === 'alabaster' ? 'alabaster' : 'crystal';
        const rawAccent = u.searchParams.get('accent') || 'follow';
        const accent = ['follow', 'cobalt', 'iris', 'amber', 'mono'].includes(rawAccent) ? rawAccent : 'follow';
        const rawCorners = u.searchParams.get('corners') || 'balanced';
        const corners = ['sharp', 'balanced', 'soft'].includes(rawCorners) ? rawCorners : 'balanced';
        const rawLang = u.searchParams.get('lang') || 'zh-CN';
        const lang = normalizeViewerLang(rawLang);

        const ctx = {
          baseUrl: this.baseUrl,
          port: this.port,
          token: this.token,
          path: absPath,
          filePath: absPath,
          name: absPath ? path.basename(absPath) : u.searchParams.get('name') || 'Mermaid Diagram',
          fileName: absPath ? path.basename(absPath) : u.searchParams.get('name') || 'Mermaid Diagram',
          ext: absPath ? path.extname(absPath).toLowerCase() : '',
          size: st ? st.size : 0,
          mtimeMs: st ? st.mtimeMs : 0,
          mime,
          kind: resolvedKind,
          previewKind: resolvedKind,
          streamUrl: absPath
            ? `${this.baseUrl}/stream?token=${encodeURIComponent(this.token)}&path=${encodeURIComponent(absPath)}`
            : '',
          metaUrl: absPath
            ? `${this.baseUrl}/meta?token=${encodeURIComponent(this.token)}&path=${encodeURIComponent(absPath)}`
            : '',
          sandboxInitUrl: absPath
            ? `${this.baseUrl}/sandbox-init?token=${encodeURIComponent(this.token)}&path=${encodeURIComponent(absPath)}`
            : '',
          sandboxUrl,
          theme,
          palette,
          lightPreset,
          accent,
          accentTone: accent,
          corners,
          cornerStyle: corners,
          lang,
          language: lang,
          version: this.version,
        };

        const html =
          wbMod && typeof wbMod.renderWorkbenchHtml === 'function'
            ? await wbMod.renderWorkbenchHtml(ctx)
            : buildFallbackViewerHtml(ctx);
        const bodyBuf = Buffer.from(String(html || ''), 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Length': bodyBuf.length,
          'Cache-Control': 'no-store',
          'Referrer-Policy': 'no-referrer',
          'X-Content-Type-Options': 'nosniff',
          'Content-Security-Policy': VIEWER_CSP,
        });
        if (req.method === 'HEAD') res.end();
        else res.end(bodyBuf);
        return;
      }

      return this._sendJson(res, 404, { ok: false, error: 'Route not found' });
    } catch (err) {
      if (!res.headersSent) {
        this._sendJson(res, 500, { ok: false, error: err?.message || 'Internal server error' });
      } else {
        res.destroy();
      }
    }
  }

  // ── CDP Binding RPC Dispatcher (`__agPrismOmniCall`) ──────────────────────
  async handleRpcAction(action, rawParams = {}) {
    const act = String(action || rawParams?.action || 'getServerInfo').trim();
    if (act === 'getServerInfo') {
      await this.start();
      return this.getServerInfo();
    }

    if (act === 'getOfficeServerInfo') {
      return await this.ensureOfficeServer();
    }

    if (act === 'openRemoteOffice') {
      const remoteHost = String(rawParams.remoteHost || '').trim();
      let remotePosixPath = String(rawParams.remotePath || rawParams.path || '').trim();
      if (/^file:\/\//i.test(remotePosixPath)) {
        try { remotePosixPath = decodeURIComponent(new URL(remotePosixPath).pathname); } catch {}
      }
      remotePosixPath = remotePosixPath.replace(/\\/g, '/');
      const openMode = String(rawParams.openMode || 'browser').trim().toLowerCase();
      const localCached = await this.fetchRemoteOfficeFile(remoteHost, remotePosixPath);
      if (openMode === 'app') {
        return await this.handleRpcAction('openExternal', { target: localCached });
      }
      const off = await this.ensureOfficeServer();
      if (!off?.ok || !off.baseUrl) {
        return { ok: false, error: off?.error || 'office-viewer_unavailable' };
      }
      const targetUrl = `${off.baseUrl}/ui.html?path=${encodeURIComponent(localCached)}&token=${encodeURIComponent(off.token || '')}`;
      return await this.handleRpcAction('openExternal', { target: targetUrl });
    }

    if (act === 'renderRemoteOffice') {
      const remoteHost = String(rawParams.remoteHost || '').trim();
      let remotePosixPath = String(rawParams.remotePath || rawParams.path || '').trim();
      if (/^file:\/\//i.test(remotePosixPath)) {
        try { remotePosixPath = decodeURIComponent(new URL(remotePosixPath).pathname); } catch {}
      }
      remotePosixPath = remotePosixPath.replace(/\\/g, '/');
      const theme = rawParams.theme === 'light' ? 'light' : 'dark';
      const localCached = await this.fetchRemoteOfficeFile(remoteHost, remotePosixPath);
      const ext = path.extname(localCached).toLowerCase();
      const escHtml = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
      const safeScript = (code) => String(code || '').replace(/<\/script>/gi, '<\\/script>');

      if (ext === '.docx' || ext === '.doc') {
        const pdfPath = await this.convertWordToPdf(localCached);
        if (pdfPath) {
          if (!this._pdfEngineScript) {
            const pdfEngPath = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'office-viewer', 'dist', 'assets', 'pdf-engine.js');
            try {
              if (fs.existsSync(pdfEngPath)) {
                this._pdfEngineScript = safeScript(fs.readFileSync(pdfEngPath, 'utf8'));
              }
            } catch {}
          }
          const pdfBuf = await fs.promises.readFile(pdfPath);
          const pdfB64 = pdfBuf.toString('base64');
          if (this._pdfEngineScript) {
            const isDark = theme === 'dark';
            const title = path.basename(localCached);
            const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>${escHtml(title)}</title><style>
              :root{color-scheme:${isDark ? 'dark' : 'light'}}
              *{box-sizing:border-box}
              html,body{margin:0;padding:0;height:100%;overflow:hidden;display:flex;flex-direction:column;background:${isDark ? '#14161b' : '#e8ecf2'};color:${isDark ? '#e6e8ee' : '#1b1f24'};font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
              .tb{flex:0 0 auto;display:flex;align-items:center;gap:6px;padding:7px 12px;background:${isDark ? 'rgba(22,24,30,.96)' : 'rgba(248,250,252,.96)'};border-bottom:1px solid ${isDark ? 'rgba(255,255,255,.08)' : 'rgba(15,23,42,.08)'};font-size:12px}
              .tb-title{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1 1 auto;min-width:60px;opacity:.9}
              .tb-page{flex:0 0 auto;opacity:.75;font-variant-numeric:tabular-nums;margin-right:4px}
              .tb button{flex:0 0 auto;appearance:none;border:1px solid ${isDark ? 'rgba(255,255,255,.14)' : 'rgba(15,23,42,.14)'};background:${isDark ? 'rgba(255,255,255,.06)' : '#fff'};color:inherit;border-radius:6px;padding:3px 8px;cursor:pointer;font-size:12px;line-height:1.4}
              .tb button:hover{background:${isDark ? 'rgba(255,255,255,.14)' : '#f1f5f9'}}
              .tb-zoom{flex:0 0 auto;min-width:42px;text-align:center;font-variant-numeric:tabular-nums;opacity:.85}
              #stage{flex:1 1 auto;overflow:auto;padding:16px 12px 48px;display:flex;flex-direction:column;align-items:center;gap:14px}
              #status{padding:36px 20px;font-size:13.5px;opacity:.75}
              .pdf-page{position:relative;background:#fff;box-shadow:0 6px 26px rgba(0,0,0,${isDark ? '.45' : '.14'});border-radius:3px;overflow:hidden;flex:0 0 auto}
              .pdf-page canvas{display:block;width:100%;height:100%}
            </style></head><body>
              <div class="tb">
                <span class="tb-title">${escHtml(title)}</span>
                <span class="tb-page" id="p-info"></span>
                <button id="z-out" title="缩小">−</button>
                <span class="tb-zoom" id="z-val">100%</span>
                <button id="z-in" title="放大">+</button>
                <button id="z-fit" title="适应窗口宽度">适应</button>
              </div>
              <div id="stage"><div id="status">正在渲染原版 PDF 页面...</div></div>
              <script>${this._pdfEngineScript}</script>
              <script>(async()=>{
                const stageEl=document.getElementById('stage');
                const statusEl=document.getElementById('status');
                const zValEl=document.getElementById('z-val');
                const pInfoEl=document.getElementById('p-info');
                let pdfDoc=null;
                let basePageWidth=612;
                let scale=1;
                let slots=[];
                let renderGen=0;
                let io=null;

                async function renderSlot(slot, gen){
                  if(!pdfDoc||slot.renderedGen===gen||slot.renderingGen===gen) return;
                  slot.renderingGen=gen;
                  try{
                    const page=await pdfDoc.getPage(slot.num);
                    if(gen!==renderGen) return;
                    const vp=page.getViewport({scale});
                    const dpr=Math.min(window.devicePixelRatio||1, 2);
                    slot.el.style.width=Math.round(vp.width)+'px';
                    slot.el.style.height=Math.round(vp.height)+'px';
                    const canvas=slot.canvas;
                    canvas.width=Math.max(1,Math.floor(vp.width*dpr));
                    canvas.height=Math.max(1,Math.floor(vp.height*dpr));
                    const ctx=canvas.getContext('2d',{alpha:false});
                    ctx.setTransform(dpr,0,0,dpr,0,0);
                    ctx.fillStyle='#ffffff';
                    ctx.fillRect(0,0,vp.width,vp.height);
                    await page.render({canvasContext:ctx,viewport:vp}).promise;
                    if(gen===renderGen) slot.renderedGen=gen;
                  }catch(e){
                    console.error('pdf page render error',e);
                  }finally{
                    if(slot.renderingGen===gen) slot.renderingGen=0;
                  }
                }

                function updatePageIndicator(){
                  if(!slots.length) return;
                  const top=stageEl.scrollTop+stageEl.clientHeight*0.25;
                  let cur=1;
                  for(const s of slots){
                    if(s.el.offsetTop<=top) cur=s.num;
                    else break;
                  }
                  pInfoEl.textContent=cur+' / '+slots.length+' 页';
                }

                async function layoutAll(newScale){
                  if(!pdfDoc) return;
                  scale=Math.max(0.5,Math.min(3.0,newScale));
                  renderGen++;
                  const gen=renderGen;
                  zValEl.textContent=Math.round((scale/fitScale())*100)+'%';
                  if(io) io.disconnect();
                  const firstPage=await pdfDoc.getPage(1);
                  const defVp=firstPage.getViewport({scale});
                  for(const s of slots){
                    s.renderedGen=0;
                    s.renderingGen=0;
                    s.el.style.width=Math.round(defVp.width)+'px';
                    s.el.style.height=Math.round(defVp.height)+'px';
                  }
                  io=new IntersectionObserver((entries)=>{
                    for(const ent of entries){
                      if(!ent.isIntersecting) continue;
                      const idx=Number(ent.target.dataset.idx);
                      if(slots[idx]) void renderSlot(slots[idx], gen);
                    }
                  },{root:stageEl,rootMargin:'600px 0px'});
                  for(const s of slots) io.observe(s.el);
                  // Eagerly render first 2 pages immediately
                  for(let i=0;i<Math.min(2,slots.length);i++) void renderSlot(slots[i], gen);
                  updatePageIndicator();
                }

                function fitScale(){
                  const avail=Math.max(320,(stageEl.clientWidth||window.innerWidth)-32);
                  return avail/basePageWidth;
                }

                document.getElementById('z-out').onclick=()=>void layoutAll(scale*0.85);
                document.getElementById('z-in').onclick=()=>void layoutAll(scale*1.18);
                document.getElementById('z-fit').onclick=()=>void layoutAll(fitScale());
                stageEl.addEventListener('scroll',updatePageIndicator,{passive:true});

                try{
                  const b64=${JSON.stringify(pdfB64)};
                  const bin=atob(b64);
                  const bytes=new Uint8Array(bin.length);
                  for(let i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);
                  const eng=window.__OFFICE_PDF_ENGINE__;
                  if(!eng||!eng.getDocument) throw new Error('PDF 引擎未初始化');
                  pdfDoc=await eng.getDocument({data:bytes,useSystemFonts:true,isEvalSupported:false}).promise;
                  const p1=await pdfDoc.getPage(1);
                  basePageWidth=p1.getViewport({scale:1}).width||612;
                  statusEl.remove();
                  slots=[];
                  for(let n=1;n<=pdfDoc.numPages;n++){
                    const el=document.createElement('div');
                    el.className='pdf-page';
                    el.dataset.idx=String(n-1);
                    const canvas=document.createElement('canvas');
                    el.appendChild(canvas);
                    stageEl.appendChild(el);
                    slots.push({num:n,el,canvas,renderedGen:0,renderingGen:0});
                  }
                  await layoutAll(fitScale());
                }catch(err){
                  statusEl.textContent='原版 PDF 渲染失败：'+(err&&err.message?err.message:String(err));
                }
              })();</script>
            </body></html>`;
            return { ok: true, mode: 'html', engine: 'word-pdf-pdfjs', html };
          }
          return { ok: true, mode: 'pdf', engine: 'word-pdf', pdfBase64: pdfB64 };
        }
      }

      if (ext === '.docx') {
        if (!this._docxPreviewBundle) {
          const officeRoot = path.join(os.homedir(), '.gemini', 'config', 'plugins', 'office-viewer', 'node_modules');
          const jszipPath = path.join(officeRoot, 'jszip', 'dist', 'jszip.min.js');
          const docxPath = path.join(officeRoot, 'docx-preview', 'dist', 'docx-preview.min.js');
          try {
            if (fs.existsSync(jszipPath) && fs.existsSync(docxPath)) {
              this._docxPreviewBundle = {
                jszip: safeScript(fs.readFileSync(jszipPath, 'utf8')),
                docxPreview: safeScript(fs.readFileSync(docxPath, 'utf8')),
              };
            }
          } catch {}
        }
        if (this._docxPreviewBundle) {
          const buf = await fs.promises.readFile(localCached);
          const b64 = buf.toString('base64');
          const isDark = theme === 'dark';
          const title = path.basename(localCached);
          const html = `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>${escHtml(title)}</title><style>
            :root{color-scheme:${isDark ? 'dark' : 'light'}}
            *{box-sizing:border-box}
            html,body{margin:0;padding:0;height:100%;background:${isDark ? '#14161b' : '#e8ecf2'};color:${isDark ? '#e6e8ee' : '#1b1f24'};font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
            .tb{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:8px;padding:7px 14px;background:${isDark ? 'rgba(22,24,30,.92)' : 'rgba(248,250,252,.94)'};backdrop-filter:blur(10px);border-bottom:1px solid ${isDark ? 'rgba(255,255,255,.08)' : 'rgba(15,23,42,.08)'};font-size:12px}
            .tb-title{font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1;opacity:.88}
            .tb button{appearance:none;border:1px solid ${isDark ? 'rgba(255,255,255,.14)' : 'rgba(15,23,42,.14)'};background:${isDark ? 'rgba(255,255,255,.06)' : '#fff'};color:inherit;border-radius:6px;padding:3px 9px;cursor:pointer;font-size:12px;line-height:1.4}
            .tb button:hover{background:${isDark ? 'rgba(255,255,255,.14)' : '#f1f5f9'}}
            .tb-zoom{min-width:44px;text-align:center;font-variant-numeric:tabular-nums;opacity:.85}
            #stage{width:100%;overflow:auto;padding:16px 12px 48px;display:flex;flex-direction:column;align-items:center}
            #zoom-wrap{transform-origin:top center;transition:transform .08s ease-out}
            #status{padding:36px 20px;font-size:13.5px;opacity:.75}
            .docx-wrapper{background:transparent!important;padding:0!important;display:flex;flex-direction:column;align-items:center;gap:18px}
            .docx-wrapper>section.docx{background:#fff!important;color:#111!important;box-shadow:0 6px 26px rgba(0,0,0,${isDark ? '.45' : '.14'})!important;margin:0!important;border-radius:3px}
          </style></head><body>
            <div class="tb">
              <span class="tb-title">${escHtml(title)}</span>
              <button id="z-out" title="缩小">−</button>
              <span class="tb-zoom" id="z-val">100%</span>
              <button id="z-in" title="放大">+</button>
              <button id="z-fit" title="适应窗口宽度">适应宽度</button>
              <button id="z-100" title="原始大小">100%</button>
            </div>
            <div id="stage"><div id="status">正在按 Word 原版式渲染文档...</div><div id="zoom-wrap"><div id="doc-root"></div></div></div>
            <script>${this._docxPreviewBundle.jszip}</script>
            <script>${this._docxPreviewBundle.docxPreview}</script>
            <script>(async()=>{
              const statusEl=document.getElementById('status');
              const rootEl=document.getElementById('doc-root');
              const wrapEl=document.getElementById('zoom-wrap');
              const stageEl=document.getElementById('stage');
              const zValEl=document.getElementById('z-val');
              let zoom=1;
              let baseWidth=0;
              function applyZoom(z){
                zoom=Math.max(0.35,Math.min(2.5,z));
                wrapEl.style.transform=zoom===1?'':'scale('+zoom+')';
                zValEl.textContent=Math.round(zoom*100)+'%';
                const h=rootEl.scrollHeight||0;
                if(h>0) wrapEl.style.height=(zoom<1?Math.ceil(h*zoom)+'px':'');
              }
              function fitWidth(){
                const sec=rootEl.querySelector('section.docx');
                if(!sec) return applyZoom(1);
                baseWidth=sec.offsetWidth||baseWidth||816;
                const avail=Math.max(320,(stageEl.clientWidth||window.innerWidth)-32);
                applyZoom(avail<baseWidth?avail/baseWidth:1);
              }
              document.getElementById('z-out').onclick=()=>applyZoom(zoom-0.1);
              document.getElementById('z-in').onclick=()=>applyZoom(zoom+0.1);
              document.getElementById('z-fit').onclick=()=>fitWidth();
              document.getElementById('z-100').onclick=()=>applyZoom(1);
              window.addEventListener('resize',()=>{if(baseWidth&&(stageEl.clientWidth-32)<baseWidth)fitWidth();});
              try{
                const b64=${JSON.stringify(b64)};
                const bin=atob(b64);
                const bytes=new Uint8Array(bin.length);
                for(let i=0;i<bin.length;i++) bytes[i]=bin.charCodeAt(i);
                await window.docx.renderAsync(bytes,rootEl,null,{
                  className:'docx',
                  inWrapper:true,
                  ignoreWidth:false,
                  ignoreHeight:false,
                  breakPages:true,
                  useBase64URL:true
                });
                statusEl.remove();
                fitWidth();
              }catch(err){
                statusEl.textContent='Word 排版渲染失败：'+(err&&err.message?err.message:String(err));
              }
            })();</script>
          </body></html>`;
          return { ok: true, mode: 'html', engine: 'docx-preview', html };
        }
      }

      const off = await this.ensureOfficeServer();
      if (!off?.ok || !off.baseUrl) {
        return { ok: false, error: off?.error || 'office-viewer_unavailable' };
      }
      const wrapDocHtml = (title, bodyHtml) => {
        const isDark = theme === 'dark';
        return `<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><title>${escHtml(title)}</title><style>
          :root{color-scheme:${isDark ? 'dark' : 'light'}}
          *{box-sizing:border-box}
          body{margin:0;padding:24px 18px 56px;background:${isDark ? '#111216' : '#f1f3f6'};color:${isDark ? '#e6e8ee' : '#1b1f24'};font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;line-height:1.7;font-size:14.5px}
          .page{max-width:860px;margin:0 auto;padding:36px 42px;background:${isDark ? '#181a20' : '#ffffff'};border:1px solid ${isDark ? 'rgba(255,255,255,.08)' : 'rgba(15,23,42,.08)'};border-radius:10px;box-shadow:0 8px 30px rgba(0,0,0,${isDark ? '.35' : '.06'})}
          h1,h2,h3,h4{line-height:1.35;margin:1.25em 0 .55em;color:${isDark ? '#f5f7fb' : '#111827'}}
          h1{font-size:1.55em;border-bottom:1px solid ${isDark ? 'rgba(255,255,255,.1)' : '#e5e7eb'};padding-bottom:.35em}
          p{margin:.55em 0}
          img{max-width:100%;height:auto;display:block;margin:14px auto;border-radius:6px;background:#fff}
          table{width:100%;border-collapse:collapse;margin:14px 0;font-size:13px;overflow-x:auto;display:block}
          th,td{border:1px solid ${isDark ? 'rgba(255,255,255,.14)' : '#d0d7de'};padding:6px 10px;text-align:left;vertical-align:top}
          th{background:${isDark ? 'rgba(255,255,255,.06)' : '#f6f8fa'};font-weight:600}
          pre,code{font-family:Consolas,"Cascadia Code",monospace;background:${isDark ? 'rgba(255,255,255,.06)' : '#f3f4f6'};border-radius:4px}
          code{padding:1px 5px;font-size:0.9em}
          .slide{margin-bottom:24px;padding:24px 28px;border-radius:10px;background:${isDark ? '#1e2129' : '#fff'};border:1px solid ${isDark ? 'rgba(255,255,255,.1)' : '#e2e8f0'}}
          .slide-num{font-size:12px;opacity:.65;margin-bottom:8px;font-weight:600}
          .notes{margin-top:12px;padding-top:10px;border-top:1px dashed ${isDark ? 'rgba(255,255,255,.12)' : '#cbd5e1'};font-size:12.5px;opacity:.8}
        </style></head><body><main class="page">${bodyHtml}</main></body></html>`;
      };

      if (ext === '.docx' || ext === '.doc') {
        const resp = await fetch(`${off.baseUrl}/api/reading?path=${encodeURIComponent(localCached)}&token=${encodeURIComponent(off.token)}`);
        const data = await resp.json();
        if (!resp.ok || !data?.html) {
          return { ok: false, error: data?.error || `reading failed (${resp.status})` };
        }
        return { ok: true, mode: 'html', html: wrapDocHtml(path.basename(localCached), data.html) };
      }

      const resp = await fetch(`${off.baseUrl}/api/view?path=${encodeURIComponent(localCached)}&token=${encodeURIComponent(off.token)}`);
      const data = await resp.json();
      if (!resp.ok) return { ok: false, error: data?.error || `view failed (${resp.status})` };

      if (ext === '.xlsx' || ext === '.xls') {
        const rows = Array.isArray(data.rows) ? data.rows : [];
        const tbl = `<h2>${escHtml(data.activeSheet || path.basename(localCached))}</h2><table>` +
          rows.map((r, ri) => `<tr>${(Array.isArray(r) ? r : []).map((c) => (ri === 0 ? `<th>${escHtml(c)}</th>` : `<td>${escHtml(c)}</td>`)).join('')}</tr>`).join('') +
          '</table>';
        return { ok: true, mode: 'html', html: wrapDocHtml(path.basename(localCached), tbl) };
      }

      const slides = Array.isArray(data.slides) ? data.slides : [];
      const slidesHtml = slides.map((sl, i) => {
        const texts = Array.isArray(sl.texts) ? sl.texts.map((t) => `<p>${escHtml(t)}</p>`).join('') : '';
        const notes = sl.notes ? `<div class="notes"><strong>备注：</strong>${escHtml(sl.notes)}</div>` : '';
        return `<section class="slide"><div class="slide-num">Slide ${sl.index || i + 1}</div>${texts}${notes}</section>`;
      }).join('');
      return { ok: true, mode: 'html', html: wrapDocHtml(path.basename(localCached), slidesHtml || '<p>无可显示的幻灯片内容</p>') };
    }

    if (act === 'resolvePath') {
      const parsed = parseRawPathInput(rawParams.rawPath ?? rawParams.path ?? '', rawParams.workspaceHint || '');
      if (parsed.blockedUnc) {
        return {
          ok: false,
          blockedUnc: true,
          error: 'Blocked remote UNC path',
          exists: false,
          path: '',
          absPath: '',
          relPath: '',
          line: null,
          endLine: null,
          col: null,
          lineStart: null,
          lineEnd: null,
          isDir: false,
          size: 0,
          ext: '',
        };
      }
      if (!parsed.cleanPath) {
        return {
          ok: false,
          exists: false,
          path: '',
          absPath: '',
          relPath: '',
          line: null,
          endLine: null,
          col: null,
          lineStart: null,
          lineEnd: null,
          isDir: false,
          size: 0,
          ext: '',
        };
      }
      let isSens = isSensitiveFilePath(parsed.cleanPath);
      let st = null;
      try {
        st = await fs.promises.stat(parsed.cleanPath);
        if (st && !isSens) {
          const realP = await fs.promises.realpath(parsed.cleanPath).catch(() => '');
          if (realP && (isSensitiveFilePath(realP) || isBlockedUncPath(realP))) {
            isSens = true;
          }
        }
      } catch {
        st = null;
      }
      const exists = Boolean(st);
      const isDir = Boolean(st && st.isDirectory());
      const size = st && st.isFile() ? st.size : 0;
      const ext = isDir ? '' : path.extname(parsed.cleanPath).toLowerCase();
      return {
        ok: true,
        exists,
        path: parsed.cleanPath,
        absPath: parsed.cleanPath,
        relPath: parsed.relPath || path.basename(parsed.cleanPath),
        name: path.basename(parsed.cleanPath),
        line: parsed.lineStart,
        endLine: parsed.lineEnd,
        col: parsed.col ?? null,
        lineStart: parsed.lineStart,
        lineEnd: parsed.lineEnd,
        isDir,
        size,
        ext,
        previewKind: isDir ? 'directory' : detectPreviewKind(parsed.cleanPath),
        isSensitive: isSens,
      };
    }

    if (act === 'revealInFolder') {
      const parsed = parseRawPathInput(rawParams.path ?? rawParams.rawPath ?? '', rawParams.workspaceHint || '');
      if (parsed.blockedUnc) return { ok: false, error: 'Blocked remote UNC path' };
      if (!parsed.cleanPath) return { ok: false, error: 'Invalid path' };
      let realTarget;
      let st;
      try {
        realTarget = await fs.promises.realpath(parsed.cleanPath);
        if (isBlockedUncPath(realTarget)) return { ok: false, error: 'Blocked remote UNC target' };
        st = await fs.promises.stat(realTarget);
      } catch {
        return { ok: false, error: 'Target path does not exist' };
      }
      const absPath = parsed.cleanPath;
      const isDir = st.isDirectory();
      if (this.execHooks && typeof this.execHooks.revealInFolder === 'function') {
        await this.execHooks.revealInFolder(absPath, { isDir });
        return { ok: true, absPath, isDir };
      }
      if (process.platform === 'win32') {
        const winPath = realTarget.replace(/\//g, '\\');
        const args = isDir ? [winPath] : [`/select,${winPath}`];
        const child = spawn('explorer.exe', args, { detached: true, stdio: 'ignore', windowsHide: false });
        child.on('error', () => {});
        child.unref();
      } else if (process.platform === 'darwin') {
        const args = isDir ? [realTarget] : ['-R', realTarget];
        const child = spawn('open', args, { detached: true, stdio: 'ignore' });
        child.on('error', () => {});
        child.unref();
      } else {
        const targetDir = isDir ? realTarget : path.dirname(realTarget);
        const child = spawn('xdg-open', [targetDir], { detached: true, stdio: 'ignore' });
        child.on('error', () => {});
        child.unref();
      }
      return { ok: true, absPath, isDir };
    }

    if (act === 'openExternal') {
      const rawTarget = String(rawParams.target ?? rawParams.url ?? rawParams.path ?? '').trim();
      if (!rawTarget || /[\x00-\x1f\x7f]/.test(rawTarget)) {
        return { ok: false, blocked: true, error: 'Invalid or unsafe target' };
      }
      if (isBlockedUncPath(rawTarget)) {
        return { ok: false, blocked: true, error: 'Blocked remote UNC path' };
      }

      // 分支 A: 网页或邮件协议白名单 (http / https / mailto)
      if (/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawTarget) && !/^[A-Za-z]:[\\/]/.test(rawTarget)) {
        let parsedUrl;
        try { parsedUrl = new URL(rawTarget); } catch {
          return { ok: false, blocked: true, error: 'Malformed URL' };
        }
        const proto = parsedUrl.protocol.toLowerCase();
        if (proto !== 'http:' && proto !== 'https:' && proto !== 'mailto:') {
          return { ok: false, blocked: true, error: `Blocked unsafe protocol: ${proto}` };
        }
        const safeHref = parsedUrl.href;
        if (/[\x00-\x1f\x7f]/.test(safeHref)) return { ok: false, blocked: true, error: 'Invalid or unsafe target' };
        const hooks = this.execHooks;
        if (typeof hooks?.openExternal === 'function') {
          await hooks.openExternal(safeHref, { kind: 'url' });
          return { ok: true, target: safeHref, kind: 'url' };
        }
        const spawnExternal = typeof hooks?.spawnExternal === 'function' ? hooks.spawnExternal : spawn;
        const targetPlatform = typeof hooks?.platform === 'string' ? hooks.platform : process.platform;
        const opts = { detached: true, stdio: 'ignore' };
        const child = targetPlatform === 'win32'
          ? spawnExternal('explorer.exe', [safeHref.replace(/"/g, '%22').replace(/,/g, '%2C')], { ...opts, windowsHide: true })
          : targetPlatform === 'darwin'
            ? spawnExternal('open', ['--', safeHref], opts)
            : spawnExternal('xdg-open', [safeHref], opts);
        child?.on?.('error', () => {});
        child?.unref?.();
        return { ok: true, target: safeHref, kind: 'url' };
      }

      // 分支 B: 已存在且非敏感、非可执行脚本/快捷方式的本地文件（经 realpath 双重校验）
      const parsed = parseRawPathInput(rawTarget, rawParams.workspaceHint || '');
      if (parsed.blockedUnc) return { ok: false, blocked: true, error: 'Blocked remote UNC path' };
      if (!parsed.cleanPath) return { ok: false, error: 'Invalid file path' };
      if (isSensitiveFilePath(parsed.cleanPath)) {
        return { ok: false, blocked: true, error: 'Blocked sensitive file' };
      }
      const lexExt = path.extname(parsed.cleanPath).toLowerCase();
      if (BLOCKED_EXTERNAL_EXEC_EXTS.has(lexExt)) {
        return { ok: false, blocked: true, error: `Blocked executable extension: ${lexExt}` };
      }
      let realTarget;
      let st;
      try {
        const resolved = await resolveSafeFileRealPath(parsed.cleanPath, { allowDir: true });
        realTarget = resolved.realTarget;
        st = resolved.stat;
      } catch (err) {
        return { ok: false, blocked: /blocked|sensitive|unc/i.test(String(err?.message || '')), error: err?.message || 'Target file does not exist' };
      }
      const realExt = path.extname(realTarget).toLowerCase();
      if (BLOCKED_EXTERNAL_EXEC_EXTS.has(realExt)) {
        return { ok: false, blocked: true, error: `Blocked executable target extension: ${realExt}` };
      }
      if (!st.isFile() && !st.isDirectory()) {
        return { ok: false, error: 'Unsupported target type' };
      }
      if (this.execHooks && typeof this.execHooks.openExternal === 'function') {
        await this.execHooks.openExternal(realTarget, { kind: 'file' });
        return { ok: true, target: realTarget, kind: 'file' };
      }
      if (process.platform === 'win32') {
        const winPath = realTarget.replace(/\//g, '\\');
        const child = spawn('explorer.exe', [winPath], { detached: true, stdio: 'ignore', windowsHide: false });
        child.on('error', () => {});
        child.unref();
      } else if (process.platform === 'darwin') {
        const child = spawn('open', [realTarget], { detached: true, stdio: 'ignore' });
        child.on('error', () => {});
        child.unref();
      } else {
        const child = spawn('xdg-open', [realTarget], { detached: true, stdio: 'ignore' });
        child.on('error', () => {});
        child.unref();
      }
      return { ok: true, target: realTarget, kind: 'file' };
    }

    if (act === 'readTextSlice') {
      const parsed = parseRawPathInput(rawParams.path ?? rawParams.rawPath ?? '', rawParams.workspaceHint || '');
      if (parsed.blockedUnc) return { ok: false, status: 403, error: 'Blocked remote UNC path' };
      if (!parsed.cleanPath) return { ok: false, error: 'Missing path' };
      try {
        const res = await readSafeFileSlice(parsed.cleanPath, rawParams.offset || 0, rawParams.maxBytes || DEFAULT_HEAD_BYTES);
        const text = res.buffer.toString('utf8');
        return {
          ok: true,
          path: parsed.cleanPath,
          size: res.stat.size,
          text,
          textSlice: text,
          truncated: res.truncated,
          nextOffset: res.nextOffset,
        };
      } catch (err) {
        return { ok: false, status: err?.statusCode || 400, error: err?.message || 'Failed to read text slice' };
      }
    }

    return { ok: false, error: `Unknown Omni RPC action: ${act}` };
  }
}
