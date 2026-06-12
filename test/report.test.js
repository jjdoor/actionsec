'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { scanWorkflow } = require('../src/core.js');
const { formatText, formatJson } = require('../src/report.js');

const BAD = `on:
  pull_request_target:
permissions: write-all
jobs:
  b:
    steps:
      - uses: some-org/x@main
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "\${{ github.event.issue.title }}"
`;

const GOOD = `on: [push]
permissions:
  contents: read
jobs:
  b:
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
      - run: echo hi
`;

function results() {
  return [scanWorkflow(BAD, 'bad.yml'), scanWorkflow(GOOD, 'good.yml')];
}

test('formatText shows findings, severities, rules and a clean file', () => {
  const out = formatText(results());
  assert.match(out, /bad\.yml/);
  assert.match(out, /critical/);
  assert.match(out, /unpinned-action/);
  assert.match(out, /script-injection/);
  assert.match(out, /✓ good\.yml — no issues/);
  assert.match(out, /issue\(s\) in 1 of 2 file\(s\)/);
});

test('formatJson carries totals and per-file findings', () => {
  const parsed = JSON.parse(formatJson(results()));
  assert.equal(parsed.files, 2);
  assert.ok(parsed.issues >= 4);
  assert.ok(parsed.totals.critical >= 1);
  assert.equal(parsed.results[1].file, 'good.yml');
  assert.deepEqual(parsed.results[1].findings, []);
});
