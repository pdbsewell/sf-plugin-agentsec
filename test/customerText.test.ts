import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { auditCustomerText } from '../lib/auditors/customerText.js';
import { analyzeTaint, loadApexForTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';
import { loadTextSources, TextSources } from '../lib/core/textSources.js';
import { REVIEW, SAFE, SECOND_SAFE, SECOND_UNSAFE, type TextCase, UNFOLLOWED, UNSAFE } from './fixtures/customer-text-cases.ts';

function run({ agent, files }: Pick<TextCase, 'agent' | 'files'>): ReturnType<typeof auditCustomerText> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-text-'));
  try {
    for (const [name, content] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    const program = parseProgramText(agent);
    return auditCustomerText(program, new TextSources(loadTextSources(dir)), analyzeTaint(program, loadApexForTaint(dir)).edges);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function matches(c: TextCase): void {
  const { findings, gaps } = run(c);
  const severities = findings.map((f) => f.severity);
  const seen = JSON.stringify({ findings: findings.map((f) => f.evidence), gaps: gaps.map((g) => g.reason) }, null, 1);
  if (c.expect === 'gap') assert.ok(severities.length === 0 && gaps.length > 0, seen);
  else if (c.expect === 'none') assert.deepEqual([severities, gaps.length], [[], 0], seen);
  else if (c.expect === 'quiet') assert.ok(!severities.includes('high'), seen);
  else if (c.expect === 'flag') assert.equal(severities.length, 1, seen);
  else assert.deepEqual(severities, [c.expect], seen);
}

describe('Customer-written text that can steer an agent (#75)', () => {
  for (const c of UNSAFE) it(`reports: ${c.name}`, () => matches(c));
  for (const c of UNFOLLOWED) it(`lists a coverage gap: ${c.name}`, () => matches(c));
  for (const c of SECOND_UNSAFE) it(`reports, second set: ${c.name}`, () => matches(c));
  for (const c of SECOND_SAFE) it(`second set: ${c.name}`, () => matches(c));
  for (const c of REVIEW) it(`${c.expect}, from the review: ${c.name}`, () => matches(c));
  for (const c of SAFE) it(`stays quiet: ${c.name}`, () => matches(c));
});
