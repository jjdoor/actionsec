'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanWorkflow, checkPin } = require('../src/core.js');

function rules(content) {
  return scanWorkflow(content, 'wf.yml').findings.map((f) => f.rule);
}
function find(content, rule) {
  return scanWorkflow(content, 'wf.yml').findings.filter((f) => f.rule === rule);
}

const BAD = `name: CI
on:
  pull_request_target:
    types: [opened]
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: some-org/risky-action@main
      - name: Greet
        run: |
          echo "Hello \${{ github.event.issue.title }}"
      - name: Inline
        run: echo "\${{ github.event.pull_request.body }}"
`;

const GOOD = `name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - name: Build
        run: npm ci && npm run build
`;

test('checkPin: SHA pinned is clean, tags/branches/missing are flagged', () => {
  const f = [];
  checkPin('actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11', 1, f);
  assert.equal(f.length, 0); // pinned
  checkPin('actions/checkout@v4', 2, f);     // official tag -> medium
  checkPin('some-org/thing@main', 3, f);     // third-party branch -> high
  checkPin('owner/repo', 4, f);              // no ref -> high
  checkPin('./local/action', 5, f);          // local -> ignored
  assert.deepEqual(f.map((x) => x.severity), ['medium', 'high', 'high']);
});

test('a hardened workflow produces no findings', () => {
  assert.deepEqual(scanWorkflow(GOOD, 'good.yml').findings, []);
});

test('unpinned-action: official tag = medium, third-party branch = high', () => {
  const ups = find(BAD, 'unpinned-action');
  const byMsg = Object.fromEntries(ups.map((f) => [f.message.includes('checkout') ? 'checkout' : 'risky', f.severity]));
  assert.equal(byMsg.checkout, 'medium');   // actions/checkout@v4
  assert.equal(byMsg.risky, 'high');        // some-org/risky-action@main
});

test('script-injection: flagged in both block and inline run steps', () => {
  const inj = find(BAD, 'script-injection');
  assert.equal(inj.length, 2);
  assert.ok(inj.every((f) => f.severity === 'critical'));
  // it should NOT flag the `ref:` line (that is a with: input, not a run step)
  assert.ok(!inj.some((f) => f.line === 12));
});

test('broad-permissions: write-all is flagged high', () => {
  const bp = find(BAD, 'broad-permissions');
  assert.equal(bp.length, 1);
  assert.equal(bp[0].severity, 'high');
});

test('pull-request-target-checkout: flagged critical when PR head is checked out', () => {
  const prt = find(BAD, 'pull-request-target-checkout');
  assert.equal(prt.length, 1);
  assert.equal(prt[0].severity, 'critical');
});

test('missing-permissions fires only when no permissions block exists', () => {
  const withPerms = `on: [push]\npermissions:\n  contents: read\njobs:\n  b:\n    steps:\n      - run: echo hi\n`;
  assert.equal(find(withPerms, 'missing-permissions').length, 0);
  const noPerms = `on: [push]\njobs:\n  b:\n    steps:\n      - run: echo hi\n`;
  assert.equal(find(noPerms, 'missing-permissions').length, 1);
  // BAD has write-all (a permissions block), so missing-permissions must NOT fire
  assert.equal(find(BAD, 'missing-permissions').length, 0);
});

test('pull_request_target alone (no PR-head checkout) does not trigger the critical', () => {
  const safe = `on:\n  pull_request_target:\njobs:\n  b:\n    permissions:\n      contents: read\n    steps:\n      - run: echo safe\n`;
  assert.ok(!rules(safe).includes('pull-request-target-checkout'));
});

test('findings are sorted by severity descending', () => {
  const sevs = scanWorkflow(BAD, 'wf.yml').findings.map((f) => f.severity);
  const rank = { low: 1, medium: 2, high: 3, critical: 4 };
  for (let i = 1; i < sevs.length; i++) {
    assert.ok(rank[sevs[i - 1]] >= rank[sevs[i]], `out of order at ${i}: ${sevs}`);
  }
});
