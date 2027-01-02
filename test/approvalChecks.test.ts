import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { auditApprovalChecks } from '../lib/auditors/approvalChecks.js';
import { ActionFactReader } from '../lib/core/actionFacts.js';
import { parseProgramText } from '../lib/core/agentProgram.js';
import { loadTextSources, TextSources } from '../lib/core/textSources.js';
import { type ApprovalCase, SAFE, FOURTH, SECOND, THIRD, UNREADABLE, UNSAFE } from './fixtures/approval-cases.ts';

function matches(c: ApprovalCase): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-approval-'));
  try {
    for (const [name, content] of Object.entries(c.files)) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    const { findings, gaps } = auditApprovalChecks(parseProgramText(c.agent), new TextSources(loadTextSources(dir)));
    const seen = JSON.stringify({ findings: findings.map((f) => `${f.ruleId} ${f.severity}: ${f.evidence}`), gaps: gaps.map((g) => g.reason) }, null, 1);
    assert.deepEqual([...new Set(findings.map((f) => f.ruleId))].sort(), c.expect, seen);
    assert.equal(gaps.length > 0, c.gap ?? false, seen);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Approval and identity checks (#76)', () => {
  for (const c of UNSAFE) it(`reports: ${c.name}`, () => matches(c));
  for (const c of SAFE) it(`stays quiet: ${c.name}`, () => matches(c));
  for (const c of SECOND) it(`second set, ${c.expect.join() || 'quiet'}: ${c.name}`, () => matches(c));
  for (const c of FOURTH) it(`fourth set, ${c.expect.join() || 'quiet'}: ${c.name}`, () => matches(c));
  for (const c of THIRD) it(`third set, ${c.expect.join() || 'quiet'}: ${c.name}`, () => matches(c));
  for (const c of UNREADABLE) it(`lists a coverage gap: ${c.name}`, () => matches(c));

  it('reads type checks and types with brackets inside conditions', () => {
    const apex = [
      `public class Work { @InvocableMethod public static void run(List<String> refs) {
        Object found = lookup(refs[0]);
        Boolean isText = found instanceof String;
        if (!(found instanceof Id) && !isText) { return; }
        if (new List<String>(refs).isEmpty()) { return; }
        update new Order__c(Id = refs[0]);
      } }`,
    ];
    const read = new ActionFactReader(new TextSources({ ...loadTextSources(os.devNull), apex })).of('apex', 'Work', ['refs']);
    assert.ok(read?.facts.some((f) => f.kind === 'test'));
    // Only the isEmpty(), not the brackets of the type
    assert.equal(read.facts.filter((f) => f.kind === 'compare').length, 1);
    assert.ok(read.facts.some((f) => f.kind === 'change'));
  });
});
