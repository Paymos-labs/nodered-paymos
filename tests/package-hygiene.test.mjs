import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.join(__dirname, '..');
const pkg = JSON.parse(fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8'));

describe('npm package & Node-RED Flow Library hygiene', () => {
  it('declares valid flows.nodered.org metadata and zero runtime dependencies', () => {
    expect(pkg.name).toBe('node-red-contrib-paymos');
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.license).toBe('MIT');
    expect(pkg.dependencies).toEqual({});
    expect(pkg.keywords).toContain('node-red');
    expect(pkg.homepage).toBe('https://paymos.io/docs/overview');
    expect(pkg.author).toBe('Paymos Labs <alex@paymos.io>');
    expect(pkg.engines.node).toBe('>=20.0.0');
    expect(pkg['node-red'].version).toBe('>=3.0.0');

    const registeredNodes = pkg['node-red'].nodes;
    expect(Object.keys(registeredNodes).sort()).toEqual([
      'paymos-balance',
      'paymos-config',
      'paymos-invoice',
      'paymos-webhook',
    ]);

    for (const [nodeName, relJsPath] of Object.entries(registeredNodes)) {
      const jsPath = path.join(pkgDir, relJsPath);
      const htmlPath = jsPath.replace(/\.js$/, '.html');
      expect(fs.existsSync(jsPath), `${nodeName} JS`).toBe(true);
      expect(fs.existsSync(htmlPath), `${nodeName} HTML`).toBe(true);
    }
  });

  it('npm pack --dry-run ships only allowlisted runtime files (zero tests, fixtures, or CI)', () => {
    const rawJson = execSync('npm pack --dry-run --json', {
      cwd: pkgDir,
      encoding: 'utf8',
    });
    const packed = JSON.parse(rawJson);
    expect(Array.isArray(packed)).toBe(true);
    expect(packed).toHaveLength(1);

    const filePaths = packed[0].files.map((f) => f.path);
    expect(filePaths.length).toBeGreaterThan(10);

    const allowedTopLevel = new Set([
      'package.json',
      'README.md',
      'LICENSE',
      'CHANGELOG.md',
      'PRIVACY.md',
      'SECURITY.md',
    ]);

    for (const filePath of filePaths) {
      const isAllowed =
        allowedTopLevel.has(filePath) ||
        filePath.startsWith('lib/') ||
        filePath.startsWith('nodes/');
      expect(isAllowed, `Unexpected file in npm tarball: ${filePath}`).toBe(true);
      expect(filePath).not.toMatch(/^tests\//);
      expect(filePath).not.toContain('contract.json');
      expect(filePath).not.toMatch(/^\.github\//);
    }

    expect(filePaths).toContain('nodes/paymos-config.js');
    expect(filePaths).toContain('nodes/paymos-config.html');
    expect(filePaths).toContain('nodes/paymos-invoice.js');
    expect(filePaths).toContain('nodes/paymos-invoice.html');
    expect(filePaths).toContain('nodes/paymos-balance.js');
    expect(filePaths).toContain('nodes/paymos-balance.html');
    expect(filePaths).toContain('nodes/paymos-webhook.js');
    expect(filePaths).toContain('nodes/paymos-webhook.html');
    expect(filePaths).toContain('nodes/icons/paymos.svg');
    expect(filePaths).toContain('README.md');
    expect(filePaths).toContain('LICENSE');
    expect(filePaths).toContain('CHANGELOG.md');
    expect(filePaths).toContain('PRIVACY.md');
    expect(filePaths).toContain('SECURITY.md');
  });
});
