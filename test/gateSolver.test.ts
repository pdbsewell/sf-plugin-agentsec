import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  BOOL,
  NUM,
  S_EMPTY,
  S_LIT,
  S_OTHER,
  solveGate,
  type AttackerModel,
  type VarModel,
} from '../lib/core/gateSolver.js';
import { parseGate } from '../lib/core/agentProgram.js';

describe('gateSolver', () => {
  const vm: VarModel = {
    domains: {
      isVerified: [BOOL(true), BOOL(false)],
      override: [BOOL(true), BOOL(false)],
      accountNumber: [S_EMPTY, S_LIT('A-123'), S_OTHER],
      verifiedAccount: [S_EMPTY, S_LIT('A-123'), S_OTHER],
      attemptCount: [NUM(0), NUM(3), NUM(4)],
    },
    notes: [],
  };

  const am: AttackerModel = {
    isVerified: { label: 'earned' },
    override: { label: 'attacker' },
    accountNumber: { label: 'attacker' },
    verifiedAccount: { label: 'earned' },
    attemptCount: { label: 'attacker' },
  };

  it('decides unambiguous mixed and/or gates instead of bailing to unknown', () => {
    const gate = parseGate(
      '@variables.isVerified == False and @variables.override == True or @variables.isVerified == True'
    );
    const res = solveGate(gate, vm, am, 'reach', { isVerified: BOOL(true) });
    assert.equal(res.verdict, 'open');
  });

  it('stays unknown when and_tighter and left_chain groupings disagree', () => {
    const gate = parseGate(
      '@variables.isVerified == True or @variables.override == False and @variables.isVerified == False'
    );
    const res = solveGate(gate, vm, am, 'reach', { isVerified: BOOL(true) });
    assert.equal(res.verdict, 'unknown');
    assert.ok(res.theoryGaps.some((g) => g.includes('groupings disagree')));
  });

  it('finds attacker assignment for OR-escape', () => {
    const gate = parseGate('@variables.isVerified == False or @variables.override == True');
    const res = solveGate(gate, vm, am, 'reach', { isVerified: BOOL(true) });
    assert.equal(res.verdict, 'open');
    assert.deepEqual(res.attackerChosen, { override: 'True' });
  });

  it('proves unsatisfiable AND gate closed with unsat core', () => {
    const gate = parseGate('@variables.isVerified == False and @variables.accountNumber != ""');
    const res = solveGate(gate, vm, am, 'reach', { isVerified: BOOL(true) });
    assert.equal(res.verdict, 'closed');
    assert.ok(res.core.some((c) => c.includes('isVerified == False')));
  });

  it('handles numeric thresholds and conflicts', () => {
    const open = solveGate(parseGate('@variables.attemptCount >= 3'), vm, am, 'reach');
    assert.equal(open.verdict, 'open');
    assert.equal(open.attackerChosen.attemptCount, '3');

    const closed = solveGate(
      parseGate('@variables.attemptCount >= 3 and @variables.attemptCount < 3'),
      vm,
      am,
      'reach'
    );
    assert.equal(closed.verdict, 'closed');
  });

  it('proves 2-state TOCTOU closed when verify-time snapshot pins subject', () => {
    const unpinned = solveGate(
      parseGate('@variables.isVerified == True and @variables.accountNumber != ""'),
      vm,
      am,
      'toctou',
      undefined,
      { gateVar: 'isVerified', subjectVar: 'accountNumber', snapshots: {} }
    );
    assert.equal(unpinned.verdict, 'open');

    const pinned = solveGate(
      parseGate(
        '@variables.isVerified == True and @variables.accountNumber == @variables.verifiedAccount'
      ),
      vm,
      am,
      'toctou',
      undefined,
      {
        gateVar: 'isVerified',
        subjectVar: 'accountNumber',
        snapshots: { verifiedAccount: 'subject' },
      }
    );
    assert.equal(pinned.verdict, 'closed');
  });
});
