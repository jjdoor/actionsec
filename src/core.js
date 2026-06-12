'use strict';

/**
 * actionsec core — pure GitHub Actions workflow security scanning. No fs, no
 * network. Works on the raw text of a workflow file.
 *
 * Deliberately does NOT parse YAML into a tree — GitHub workflows are YAML, and
 * neither Node nor Python ships a stdlib YAML parser, so a tree parser would mean
 * a dependency (and the whole point is zero deps). Instead it scans line by line
 * with light block-awareness, which is plenty for the highest-value security
 * checks because each risky pattern is textually distinctive:
 *
 *   - unpinned-action            `uses:` a mutable tag/branch instead of a SHA
 *   - script-injection           untrusted `${{ github.event.* }}` in a run step
 *   - broad-permissions          `permissions: write-all`
 *   - missing-permissions        no `permissions:` block at all
 *   - pull-request-target-checkout  PR head code checked out under pull_request_target
 *
 * It is a fast, zero-config security pass — not a YAML validator (use actionlint
 * for syntax) and not a deep dataflow analyzer (use zizmor for that).
 */

const SEVERITIES = ['low', 'medium', 'high', 'critical'];
const SEVERITY_ORDER = { low: 1, medium: 2, high: 3, critical: 4 };

// A pinned action ref is a full 40-char commit SHA (allow 64 for sha256-style).
const FULL_SHA_RE = /^[0-9a-f]{40}([0-9a-f]{24})?$/i;

// Expression contexts an attacker controls — dangerous when interpolated into a
// `run:` step, where GitHub substitutes the value into the script before the
// shell runs it. From GitHub's own script-injection guidance.
const INJECTION_NEEDLES = [
  'github.head_ref',
  'github.event.issue.title', 'github.event.issue.body',
  'github.event.pull_request.title', 'github.event.pull_request.body',
  'github.event.pull_request.head.ref', 'github.event.pull_request.head.label',
  'github.event.comment.body',
  'github.event.review.body', 'github.event.review_comment.body',
  'github.event.discussion.title', 'github.event.discussion.body',
  'github.event.head_commit.message',
  'github.event.head_commit.author.email', 'github.event.head_commit.author.name',
  'github.event.pages',
];

function indentOf(line) {
  const m = /^([ \t]*)/.exec(line);
  return m[1].replace(/\t/g, '        ').length;
}

/**
 * Classify a `uses:` action ref and push a finding if it isn't SHA-pinned.
 * Third-party actions are the real supply-chain risk (high); GitHub-owned
 * `actions/*` and `github/*` on a tag are common and lower risk (medium).
 */
function checkPin(ref, lineNo, findings) {
  if (ref.startsWith('./') || ref.startsWith('../')) return; // local action
  if (ref.startsWith('docker://')) {
    if (!/@sha256:[0-9a-f]{64}$/i.test(ref)) {
      findings.push({
        rule: 'unpinned-action', severity: 'medium', line: lineNo,
        message: `docker image \`${ref}\` is not pinned to a @sha256 digest`,
      });
    }
    return;
  }
  const owner = ref.split('/')[0];
  const official = owner === 'actions' || owner === 'github';
  const at = ref.lastIndexOf('@');
  if (at === -1) {
    findings.push({
      rule: 'unpinned-action', severity: 'high', line: lineNo,
      message: `\`${ref}\` has no version — it runs the action's default branch (mutable). Pin to a full commit SHA`,
    });
    return;
  }
  const version = ref.slice(at + 1);
  if (FULL_SHA_RE.test(version)) return; // SHA-pinned — good
  findings.push({
    rule: 'unpinned-action', severity: official ? 'medium' : 'high', line: lineNo,
    message: `\`${ref}\` is pinned to \`${version}\` (a mutable tag/branch). Pin to a full commit SHA to prevent supply-chain tampering`,
  });
}

function scanInjection(text, lineNo, findings) {
  if (!text.includes('${{')) return;
  for (const needle of INJECTION_NEEDLES) {
    const re = new RegExp('\\$\\{\\{[^}]*' + needle.replace(/\./g, '\\.') + '[^}]*\\}\\}');
    if (re.test(text)) {
      findings.push({
        rule: 'script-injection', severity: 'critical', line: lineNo,
        message: `untrusted \`${needle}\` is interpolated into a run step — an attacker can inject shell commands. Pass it through an \`env:\` var and reference "$VAR" instead`,
      });
      return; // one finding per line is enough
    }
  }
}

/**
 * Scan one workflow file's text. Returns { file, findings }.
 * @param {string} content
 * @param {string} [filename]
 */
function scanWorkflow(content, filename) {
  const lines = content.split(/\r?\n/);
  const findings = [];
  let hasPermissions = false;
  let hasPRTarget = false;
  let prHeadCheckout = null;
  let runIndent = null; // indentation of the current `run:` key, or null

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const lineNo = i + 1;
    const trimmed = raw.trim();
    if (trimmed === '') continue;
    const indent = indentOf(raw);

    // leave the current run block once indentation drops back (ignoring comments)
    if (runIndent !== null && !trimmed.startsWith('#') && indent <= runIndent) {
      runIndent = null;
    }

    const noComment = raw.replace(/(^|\s)#.*$/, '');

    if (/^\s*permissions\s*:/.test(raw)) {
      hasPermissions = true;
      if (/permissions\s*:\s*write-all\b/.test(raw)) {
        findings.push({
          rule: 'broad-permissions', severity: 'high', line: lineNo,
          message: '`permissions: write-all` gives the GITHUB_TOKEN full read/write across the repo — scope it to the minimum each job needs',
        });
      }
    }

    if (/(^|\s|\[)pull_request_target(\s|:|,|\]|$)/.test(noComment)) hasPRTarget = true;

    if (/ref\s*:\s*\$\{\{[^}]*(github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref)/.test(raw)) {
      prHeadCheckout = lineNo;
    }

    const um = /^\s*-?\s*uses\s*:\s*["']?([^"'#\s]+)["']?/.exec(raw);
    if (um) checkPin(um[1], lineNo, findings);

    const rm = /^([ \t]*)-?\s*run\s*:\s*(.*)$/.exec(raw);
    if (rm) {
      const inlineVal = rm[2];
      if (/^[|>]/.test(inlineVal.trim())) {
        runIndent = indent; // block scalar — deeper lines are the script
      } else {
        scanInjection(inlineVal, lineNo, findings); // inline run
      }
    } else if (runIndent !== null && indent > runIndent) {
      scanInjection(raw, lineNo, findings); // inside a run block scalar
    }
  }

  if (!hasPermissions) {
    findings.push({
      rule: 'missing-permissions', severity: 'low', line: null,
      message: 'no `permissions:` block — the workflow falls back to the repository default token scope. Set explicit least-privilege permissions',
    });
  }
  if (hasPRTarget && prHeadCheckout) {
    findings.push({
      rule: 'pull-request-target-checkout', severity: 'critical', line: prHeadCheckout,
      message: '`pull_request_target` checks out PR head code — untrusted code then runs with a read/write token and secrets. Use `pull_request`, or avoid building the PR code',
    });
  }

  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]
    || (a.line || 0) - (b.line || 0));
  return { file: filename || null, findings };
}

module.exports = { SEVERITIES, SEVERITY_ORDER, scanWorkflow, checkPin };
