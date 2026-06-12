'use strict';

/** Formatting for actionsec. Pure: per-file results + color palette -> string. */

const { SEVERITY_ORDER } = require('./core.js');

const PLAIN = {
  red: (s) => s, green: (s) => s, yellow: (s) => s,
  cyan: (s) => s, dim: (s) => s, bold: (s) => s,
};

const SEV_COLOR = { critical: 'red', high: 'red', medium: 'yellow', low: 'dim' };

function pad(s, w) {
  s = String(s);
  return s.length >= w ? s : s + ' '.repeat(w - s.length);
}

/**
 * @param {Array<{file:string, findings:Array}>} results
 * @param {object} [c] color palette
 */
function formatText(results, c = PLAIN) {
  const lines = [];
  const totals = { critical: 0, high: 0, medium: 0, low: 0 };
  let fileCount = 0;
  let issueCount = 0;

  for (const { file, findings } of results) {
    if (findings.length === 0) {
      lines.push(`${c.green('✓')} ${c.bold(file)} ${c.dim('— no issues')}`);
      continue;
    }
    fileCount++;
    lines.push(`${c.bold(file)}`);
    const sevW = Math.max(...findings.map((f) => f.severity.length));
    const ruleW = Math.max(...findings.map((f) => f.rule.length));
    for (const f of findings) {
      issueCount++;
      totals[f.severity]++;
      const paint = c[SEV_COLOR[f.severity] || 'dim'];
      const loc = f.line ? `L${f.line}` : '—';
      lines.push(`  ${paint('✗')} ${paint(pad(f.severity, sevW))}  `
        + `${c.dim(pad(loc, 5))} ${c.cyan(pad(f.rule, ruleW))}  ${f.message}`);
    }
    lines.push('');
  }

  if (issueCount === 0) {
    lines.push(c.green(`✓ no issues across ${results.length} workflow file(s)`));
  } else {
    const bits = [];
    for (const s of ['critical', 'high', 'medium', 'low']) {
      if (totals[s]) bits.push(`${totals[s]} ${s}`);
    }
    lines.push(c.red(`✗ ${issueCount} issue(s) in ${fileCount} of ${results.length} file(s)`)
      + c.dim(` — ${bits.join(', ')}`));
  }
  return lines.join('\n');
}

/** Machine-readable report for CI. */
function formatJson(results) {
  const totals = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of results) for (const f of r.findings) totals[f.severity]++;
  const issues = results.reduce((n, r) => n + r.findings.length, 0);
  return JSON.stringify({
    files: results.length,
    issues,
    totals,
    results: results.map((r) => ({ file: r.file, findings: r.findings })),
  }, null, 2);
}

module.exports = { formatText, formatJson, PLAIN, SEVERITY_ORDER };
