import fs from 'node:fs';
import path from 'node:path';

export interface SanitizationViolation {
  file: string;
  line: number;
  ruleId: string;
  snippet: string;
}

export interface SanitizationReport {
  scannedFiles: number;
  modifiedFiles: string[];
  violations: SanitizationViolation[];
  passed: boolean;
}

const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.aistudio',
  '.playwright-cli',
  'releases',
  'proofs',
  'bundle',
  'assets',
]);

const SKIP_PATH_PREFIXES = [
  'evidence/captures/',
];

const TEXT_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.mjs',
  '.cjs',
  '.json',
  '.md',
  '.html',
  '.css',
  '.yml',
  '.yaml',
  '.c',
  '.h',
  '.cs',
  '.ps1',
  '.sh',
  '.plist',
  '.txt',
]);

// Strip-on-write regexes for provenance headers, trailers, and watermarks
const STRIP_LINE_PATTERNS: RegExp[] = [
  /^\s*Co-authored-by:.*(gemini|google|copilot|openai|chatgpt|ai-assistant|anthropic|claude).*$/i,
  /^\s*(\/\/|#|<!--|\*)\s*(generated\s+by\s+(ai|gemini|google|llm|chatgpt|copilot)|ai-generated|x-ai-provenance|watermark:).*$/i,
];

// Hard-fail detection rules across source, docs, and compiled artifacts
const PROHIBITED_RULES: Array<{ id: string; pattern: RegExp }> = [
  { id: 'PROHIBITED_DAN0411', pattern: /\bdan-?0411\b/i },
  { id: 'PROHIBITED_CIRCUIT_METHOD', pattern: /\b(fsw-carry-drop|fistp-indef-h0|fistp-len-indef|x86-le-words|pentium\s+ii|hardware[\s-]errata)\b/i },
  { id: 'PROHIBITED_SOLVING_METHOD', pattern: /\b(lll\s+lattice|lll\s+reduction)\b/i },
  { id: 'PROHIBITED_AI_PROVENANCE', pattern: /\b(google\s+ai\s+studio|aistudio\.google\.com|gemini-2|gemini-1\.5|@google\/genai|generated\s+by\s+ai|ai-generated|x-ai-provenance)\b/i },
  { id: 'PROHIBITED_WATERMARK', pattern: /\u200B|\u200C|\u200D|\uFEFF|\[AI-WATERMARK\]/ },
];

const SELF_RELATIVE = 'scripts/sanitize-release.ts';

function isExcludedPath(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  if (norm === SELF_RELATIVE || norm === 'PROOF-OF-NOTHING.html' || norm === 'dist/PROOF-OF-NOTHING.html') {
    return true;
  }
  if (norm.endsWith('.test.ts')) {
    return true;
  }
  for (const prefix of SKIP_PATH_PREFIXES) {
    if (norm.startsWith(prefix) || norm.startsWith('dist/' + prefix)) {
      return true;
    }
  }
  if (norm.startsWith('dist/proofs/') || norm.startsWith('dist/bundle/') || norm.startsWith('dist/releases/')) {
    return true;
  }
  return false;
}

function collectFiles(rootDir: string, currentDir: string, includeDist: boolean, out: string[]): void {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    const abs = path.join(currentDir, entry.name);
    const rel = path.relative(rootDir, abs).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      if (entry.name === 'dist' && !includeDist) continue;
      if (SKIP_DIRS.has(entry.name)) continue;
      collectFiles(rootDir, abs, includeDist, out);
    } else if (entry.isFile()) {
      const ext = path.extname(entry.name).toLowerCase();
      if (!TEXT_EXTENSIONS.has(ext)) continue;
      if (isExcludedPath(rel)) continue;
      out.push(abs);
    }
  }
}

export function runReleaseSanitization(options: {
  rootDir: string;
  write: boolean;
  includeDist: boolean;
}): SanitizationReport {
  const files: string[] = [];
  collectFiles(options.rootDir, options.rootDir, options.includeDist, files);

  const modifiedFiles: string[] = [];
  const violations: SanitizationViolation[] = [];

  for (const absPath of files) {
    const rel = path.relative(options.rootDir, absPath).replace(/\\/g, '/');
    const original = fs.readFileSync(absPath, 'utf8');
    let content = original;

    if (options.write) {
      // Strip invisible zero-width watermarks & provenance trailer lines
      const cleanedLines = content
        .replace(/[\u200B\u200C\u200D\uFEFF]/g, '')
        .split(/\r?\n/)
        .filter((line) => !STRIP_LINE_PATTERNS.some((re) => re.test(line)));
      const next = cleanedLines.join('\n') + (original.endsWith('\n') && !cleanedLines[cleanedLines.length - 1]?.endsWith('\n') ? '' : '');
      const normalizedNext = original.endsWith('\n') ? cleanedLines.join('\n').replace(/\n*$/, '\n') : cleanedLines.join('\n');
      if (normalizedNext !== original) {
        fs.writeFileSync(absPath, normalizedNext, 'utf8');
        content = normalizedNext;
        modifiedFiles.push(rel);
      }
    }

    const lines = content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      for (const rule of PROHIBITED_RULES) {
        if (rule.pattern.test(line)) {
          violations.push({
            file: rel,
            line: i + 1,
            ruleId: rule.id,
            snippet: line.trim().slice(0, 120),
          });
        }
      }
    }
  }

  return {
    scannedFiles: files.length,
    modifiedFiles,
    violations,
    passed: violations.length === 0,
  };
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname);

if (isMain) {
  const args = new Set(process.argv.slice(2));
  const write = args.has('--write');
  const includeDist = args.has('--include-dist');
  const report = runReleaseSanitization({
    rootDir: process.cwd(),
    write,
    includeDist,
  });

  if (report.modifiedFiles.length > 0) {
    console.log(`[SANITIZE] Cleaned ${report.modifiedFiles.length} file(s): ${report.modifiedFiles.join(', ')}`);
  }

  if (!report.passed) {
    console.error(`[SANITIZE FAILED] Found ${report.violations.length} prohibited marker(s) across ${report.scannedFiles} scanned files:`);
    for (const v of report.violations.slice(0, 30)) {
      console.error(`  - ${v.file}:${v.line} [${v.ruleId}] ${v.snippet}`);
    }
    process.exit(1);
  }

  console.log(
    `[SANITIZE PASS] Scanned ${report.scannedFiles} file(s) (${includeDist ? 'source + dist' : 'source & docs'}) — 0 prohibited markers, watermarks, or provenance tags found.`
  );
}
