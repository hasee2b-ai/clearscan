// @vitest-environment node
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';

const repo = process.cwd();
const EXAMPLE_PATH = path.join(repo, '.env.example');
const plantedDummy = 'dummy-secret-value-0123456789abcdef0123456789abcdef';

const alwaysSkipped = new Set([
  'node_modules',
  '.git',
  'coverage',
  'test-results',
  'playwright-report',
]);
const generatedNames = new Set(['package-lock.json', 'tsconfig.tsbuildinfo']);
const nextBuildRoot = path.join(repo, '.next');

function walk(directory: string, skipNext = true): string[] {
  if (!fs.existsSync(directory)) {
    return [];
  }
  return fs.readdirSync(directory, { withFileTypes: true }).flatMap((entry) => {
    if (alwaysSkipped.has(entry.name) || generatedNames.has(entry.name)) {
      return [];
    }
    if (skipNext && entry.name === '.next') {
      return [];
    }
    // These are development caches, not deployable bundles. Keep scanning the
    // production server and static output under .next.
    if (directory === nextBuildRoot && (entry.name === 'cache' || entry.name === 'dev')) {
      return [];
    }
    const full = path.join(directory, entry.name);
    return entry.isDirectory() ? walk(full, skipNext) : [full];
  });
}

function readText(file: string): string {
  try {
    return fs.readFileSync(file, 'utf8');
  } catch {
    return '';
  }
}

function relative(file: string): string {
  return path.relative(repo, file).replace(/\\/g, '/');
}

/** Only file names are ever reported; line contents are never included. */
function violationMessage(label: string, files: readonly string[]): string {
  return `Secret guard failed (${label}): ${files.map(relative).join(', ')}`;
}

const assignmentPattern = new RegExp('(KEY|SECRET|TOKEN|PASSWORD)\\s*=\\s*[A-Za-z0-9+/_-]{32,}');
const MIN_SECRET_LENGTH = 12;

interface SensitiveValue {
  readonly name: string;
  readonly value: string;
}

/** Values shorter than 12 characters are placeholders and cause false positives. */
function sensitiveValues(text: string): SensitiveValue[] {
  const found: SensitiveValue[] = [];
  for (const line of text.split(/\r?\n/)) {
    const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
    const name = assignment?.[1] ?? '';
    const value = assignment?.[2]?.trim() ?? '';
    if (/(KEY|SECRET|TOKEN)/.test(name) && value.length >= MIN_SECRET_LENGTH) {
      found.push({ name, value });
    }
  }
  return found;
}

describe('secrets guard', () => {
  it('has an empty value for every sensitive variable in .env.example', () => {
    const example = EXAMPLE_PATH;
    const offenders: string[] = [];
    const suspiciousStrings: string[] = [];

    for (const line of readText(example).split(/\r?\n/)) {
      const assignment = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/.exec(line);
      const name = assignment?.[1] ?? '';
      const value = assignment?.[2]?.trim() ?? '';
      if (/(KEY|SECRET|TOKEN|PASSWORD)/.test(name) && value !== '') {
        offenders.push(example);
      }
      if (/(?:[A-Fa-f0-9]{32,}|[A-Za-z0-9+/_-]{40,})/.test(line)) {
        suspiciousStrings.push(example);
      }
    }

    expect(offenders).toEqual([]);
    expect(suspiciousStrings).toEqual([]);
  });

  it('keeps FILL placeholders out of README.md and SECURITY.md', () => {
    const docs = ['README.md', 'SECURITY.md'].map((name) => path.join(repo, name));
    const offenders = docs.filter((file) => readText(file).includes('FILL'));

    expect(violationMessage('documentation placeholders', offenders)).toBe(
      'Secret guard failed (documentation placeholders): ',
    );
    expect(offenders).toEqual([]);
  });

  it('actually checks the .env.example file', () => {
    const example = readText(EXAMPLE_PATH);
    expect(example).toContain('VT_API_KEY=');
    expect(example).toContain('UPSTASH_REDIS_REST_TOKEN=');
  });

  it('finds no secret-looking assignment in repository files', () => {
    const offenders = walk(repo)
      .filter((file) => path.basename(file) !== '.env.local')
      .filter((file) => assignmentPattern.test(readText(file)));

    expect(violationMessage('assignment', offenders)).toBe('Secret guard failed (assignment): ');
    expect(offenders).toEqual([]);
  });

  it('keeps every runtime KEY/SECRET/TOKEN value out of every other file', () => {
    const local = path.join(repo, '.env.local');
    if (!fs.existsSync(local)) {
      console.info('SKIP: .env.local does not exist; no runtime values to check.');
      return;
    }

    const values = sensitiveValues(readText(local));
    if (values.length === 0) {
      console.info('SKIP: .env.local has no sensitive runtime values.');
      return;
    }
    console.info(
      `Secret guard scanned runtime values for: ${values.map((item) => item.name).join(', ')}`,
    );

    const needles = values.map((item) => Buffer.from(item.value));
    const offenders = walk(repo, false)
      .filter((file) => file !== local)
      .filter((file) => {
        const bytes = fs.readFileSync(file);
        return needles.some((needle) => bytes.includes(needle));
      });

    expect(violationMessage('runtime values', offenders)).toBe(
      'Secret guard failed (runtime values): ',
    );
    expect(offenders).toEqual([]);
  }, 20_000);

  it('keeps Redis variable names out of the client bundle', () => {
    const staticDir = path.join(repo, '.next', 'static');
    if (!fs.existsSync(staticDir)) {
      console.info('SKIP: no client bundle has been built.');
      return;
    }
    const names = [
      'UPSTASH_REDIS_REST_URL',
      'UPSTASH_REDIS_REST_TOKEN',
      'KV_REST_API_URL',
      'KV_REST_API_TOKEN',
    ];
    const offenders = walk(staticDir, false).filter((file) => {
      const bytes = fs.readFileSync(file);
      return names.some((name) => bytes.includes(Buffer.from(name)));
    });
    expect(violationMessage('client redis vars', offenders)).toBe(
      'Secret guard failed (client redis vars): ',
    );
    expect(offenders).toEqual([]);
  }, 20_000);

  it('skips values shorter than 12 characters and reports only variable names', () => {
    const short = 'short';
    const long = 'x'.repeat(20);
    const info = vi.spyOn(console, 'info').mockImplementation(() => undefined);
    const values = sensitiveValues(
      `SHORT_TOKEN=${short}\nLONG_TOKEN=${long}\nSITE_URL=https://example.com\n`,
    );
    expect(values.map((item) => item.name)).toEqual(['LONG_TOKEN']);
    console.info(
      `Secret guard scanned runtime values for: ${values.map((item) => item.name).join(', ')}`,
    );
    const output = info.mock.calls.flat().join(' ');
    expect(output).toContain('LONG_TOKEN');
    expect(output).not.toContain(short);
    expect(output).not.toContain(long);
  });

  it('failure messages contain file names only, never the planted dummy value', () => {
    const message = violationMessage('dummy', ['.env.example', 'tests/unit/example.test.ts']);
    expect(message).toContain('.env.example');
    expect(message).not.toContain(plantedDummy);
    expect(message).not.toContain('=' + plantedDummy);
    expect(message).not.toContain('\n');
  });
});
