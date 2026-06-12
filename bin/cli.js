#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const core = require('../src/core.js');
const report = require('../src/report.js');

const VERSION = require('../package.json').version;

// ----- tiny color helpers (no dep) -----
const useColor = process.stdout.isTTY && !process.env.NO_COLOR;
const col = (code, s) => (useColor ? `\x1b[${code}m${s}\x1b[0m` : s);
const COLORS = {
  red: (s) => col('31', s), green: (s) => col('32', s), yellow: (s) => col('33', s),
  cyan: (s) => col('36', s), dim: (s) => col('2', s), bold: (s) => col('1', s),
};
const red = COLORS.red;

const HELP = `${COLORS.bold('actionsec')} — scan GitHub Actions workflows for security issues. Zero deps.

Line-based, zero-config security pass over your workflow files. Catches the
highest-impact mistakes: unpinned actions, script injection, over-broad token
permissions, and the pull_request_target footgun.

${COLORS.bold('Usage')}
  actionsec                       scan ./.github/workflows
  actionsec path/to/repo          scan a repo's workflows
  actionsec ci.yml release.yml    scan specific files
  actionsec --min-severity high   only high + critical
  actionsec --format json         machine-readable output

${COLORS.bold('Checks')}
  unpinned-action               uses: a mutable tag/branch instead of a commit SHA
  script-injection              untrusted \${{ github.event.* }} in a run step
  broad-permissions             permissions: write-all
  missing-permissions           no permissions: block at all
  pull-request-target-checkout  PR code checked out under pull_request_target

${COLORS.bold('Options')}
  --min-severity <sev>   low | medium | high | critical (default: low)
  --format text|json     output format (default: text)
  -v, --version
  -h, --help

${COLORS.bold('Exit')}  0 clean · 1 issues found · 2 error
`;

function fail(msg) {
  process.stderr.write(red(`actionsec: ${msg}\n`));
  process.exit(2);
}

function flag(args, name) {
  const i = args.indexOf(name);
  return i !== -1 ? args[i + 1] : undefined;
}
function has(args, name) { return args.includes(name); }

function isDir(p) {
  try { return fs.statSync(p).isDirectory(); } catch { return false; }
}
function isFile(p) {
  try { return fs.statSync(p).isFile(); } catch { return false; }
}

function workflowsIn(dir) {
  const wfDir = path.join(dir, '.github', 'workflows');
  let entries = [];
  try { entries = fs.readdirSync(wfDir); } catch { return []; }
  return entries
    .filter((f) => /\.ya?ml$/i.test(f))
    .sort()
    .map((f) => path.join(wfDir, f));
}

// Resolve the list of workflow files to scan from positional args.
function resolveFiles(positionals) {
  if (positionals.length === 0) {
    // default: cwd/.github/workflows, or treat cwd as a workflows dir if it is one
    const found = workflowsIn(process.cwd());
    if (found.length) return found;
    if (/workflows$/.test(process.cwd())) {
      return fs.readdirSync(process.cwd())
        .filter((f) => /\.ya?ml$/i.test(f)).sort()
        .map((f) => path.join(process.cwd(), f));
    }
    return [];
  }
  const files = [];
  for (const p of positionals) {
    if (isFile(p)) files.push(p);
    else if (isDir(p)) {
      const found = workflowsIn(p);
      if (found.length) files.push(...found);
      else {
        // maybe the dir itself holds the yml files
        const direct = fs.readdirSync(p).filter((f) => /\.ya?ml$/i.test(f)).sort()
          .map((f) => path.join(p, f));
        files.push(...direct);
      }
    } else fail(`no such file or directory: ${p}`);
  }
  return files;
}

function main() {
  const args = process.argv.slice(2);
  if (has(args, '-h') || has(args, '--help')) { process.stdout.write(HELP); process.exit(0); }
  if (has(args, '-v') || has(args, '--version')) { process.stdout.write(VERSION + '\n'); process.exit(0); }

  const minSev = flag(args, '--min-severity') || 'low';
  if (!core.SEVERITIES.includes(minSev)) {
    fail(`--min-severity must be one of: ${core.SEVERITIES.join(', ')}`);
  }
  const format = flag(args, '--format') || 'text';
  if (!['text', 'json'].includes(format)) fail('--format must be text or json');

  const valueFlags = new Set(['--min-severity', '--format']);
  const positionals = args.filter((a, i) => !a.startsWith('--') && !valueFlags.has(args[i - 1]));

  const files = resolveFiles(positionals);
  if (files.length === 0) {
    fail('no workflow files found. Looked in .github/workflows — pass a path or file explicitly');
  }

  const minRank = core.SEVERITY_ORDER[minSev];
  const results = files.map((file) => {
    let content;
    try { content = fs.readFileSync(file, 'utf8'); }
    catch (e) { return fail(`could not read ${file}: ${e.message}`); }
    const r = core.scanWorkflow(content, file);
    r.findings = r.findings.filter((f) => core.SEVERITY_ORDER[f.severity] >= minRank);
    return r;
  });

  if (format === 'json') {
    process.stdout.write(report.formatJson(results) + '\n');
  } else {
    process.stdout.write(report.formatText(results, useColor ? COLORS : report.PLAIN) + '\n');
  }

  const anyIssues = results.some((r) => r.findings.length > 0);
  process.exit(anyIssues ? 1 : 0);
}

main();
