/**
 * Model-checks the .agent FSM for gate-reset, TOCTOU, unbound confirmation,
 * stale branch state, and unreachable subagents, backed by gateSolver.ts.
 * Ported from breaking-agentforce/scripts/fsm_checker.py.
 */

import { gateVars, ProgramModel, taintFacts, variableOwnership } from '../core/agentProgram.js';
import { isConfirmationVar } from '../core/callerReach.js';
import {
  AttackerModel,
  BOOL,
  buildAttackerModel,
  buildVarModel,
  GateFormula,
  GateSolveResult,
  solveGate,
  VarModel,
} from '../core/gateSolver.js';
import { Finding } from '../types.js';

const RESETTABLE_TOKENS = new Set([
  'branch', 'cursor', 'selector', 'topic', 'phase', 'cursormoved', 'stepmoved',
]);
const CONFIRM_VAR_RE = /(confirm|verif|approv|auth)/i;
const SUBJECT_VAR_RE = /(name|number|email|account|contact|employee|record|lead|user|custom|client|patient|member|person|guest|subscriber|student|tenant|policyholder|traveller|traveler)/i;
const VAR_REF_RE = /@variables\.([A-Za-z_][A-Za-z0-9_]*)/;

function tokensOf(name: string): Set<string> {
  const out = new Set<string>();
  for (const part of (name ?? '').split(/[_\-\s]+/)) {
    const matches = part.match(/[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+/g);
    if (matches) {
      for (const m of matches) {
        if (m.length > 2) out.add(m.toLowerCase());
      }
    }
  }
  return out;
}

function varWriters(model: ProgramModel, varName: string) {
  return model.effects.filter((e) => e.var === varName);
}

function upstreamOf(model: ProgramModel, owner: string): Set<string> {
  const edges: Record<string, Set<string>> = {};
  for (const t of model.transitions) {
    (edges[t.from] ??= new Set()).add(t.to);
  }
  const upstream = new Set<string>();
  const frontier = [owner];
  while (frontier.length > 0) {
    const node = frontier.pop()!;
    for (const [src, dsts] of Object.entries(edges)) {
      if (dsts.has(node) && !upstream.has(src)) {
        upstream.add(src);
        frontier.push(src);
      }
    }
  }
  return upstream;
}

function resetOnPathTo(model: ProgramModel, actionName: string, confirmVars: string[]): boolean {
  const resets = confirmVars.flatMap((v) =>
    varWriters(model, v).filter((e) => ['false', '0'].includes(e.value.toLowerCase()))
  );
  if (resets.length === 0) return false;
  const owner = model.actions[actionName]?.owner ?? '';
  if (!owner) return true;
  const upstream = upstreamOf(model, owner);
  return resets.some((e) => {
    const host = (e.where ?? '').split(':', 1)[0];
    return host === owner || upstream.has(host);
  });
}

function allGateVars(model: ProgramModel): Set<string> {
  const out = new Set<string>();
  for (const g of model.gates) {
    for (const v of gateVars(g)) out.add(v);
  }
  return out;
}

function subjectVars(model: ProgramModel): Set<string> {
  const subjects = new Set<string>();
  for (const fact of taintFacts(model)) {
    if (fact.trusted === false) {
      const m = VAR_REF_RE.exec(fact.source ?? '');
      if (m) subjects.add(m[1]);
    } else if (fact.trusted === null) {
      subjects.add(`arg:${fact.action}.${fact.arg}`);
    }
  }
  return subjects;
}

function canRunWhenVerified(
  gate: GateFormula | undefined,
  gateVar: string,
  varModel: VarModel,
  attackerModel: AttackerModel
): { verdict: 'open' | 'blocked' | 'unknown'; res?: GateSolveResult } {
  if (!gate || !gateVars(gate).includes(gateVar)) return { verdict: 'open' };
  const res = solveGate(gate, varModel, attackerModel, 'reach', { [gateVar]: BOOL(true) });
  return {
    verdict: res.verdict === 'closed' ? 'blocked' : res.verdict,
    res,
  };
}

function captureBlockedOnceVerified(
  model: ProgramModel,
  subject: string,
  gateVar: string,
  varModel: VarModel,
  attackerModel: AttackerModel
): { status: 'open' | 'blocked' | 'unknown'; writer?: string; res?: GateSolveResult } {
  const subjName = subject.split(':').pop()!.split('.').pop()!;
  const clearsGate = (a: ProgramModel['actions'][string]): boolean =>
    [...(a.sets ?? []).map((s) => [s.var, s.value]), ...Object.entries(a.with ?? {})].some(
      ([name, value]) => name === gateVar && /^(?:false|0)$/i.test(value.trim())
    );
  // An action that already works on a linked principal keeps the subject fixed, whatever the chat fills in
  const setByChat = (a: ProgramModel['actions'][string]): boolean =>
    a.type === 'utils.setVariables' &&
    subjName in (a.with ?? {}) &&
    !taintFacts(model).some(
      (f) =>
        f.trusted === true &&
        taintFacts(model).some((g) => g.action === f.action && g.source === `@variables.${subjName}`)
    );
  const writers = Object.values(model.actions).filter(
    (a) => ((a.sets ?? []).some((s) => s.var === subjName) || setByChat(a)) && !clearsGate(a)
  );
  if (writers.length === 0) return { status: 'blocked' };

  const results = writers.map((a) => ({
    name: a.name,
    eval: canRunWhenVerified(a.gate, gateVar, varModel, attackerModel),
  }));
  const openHit = results.find((r) => r.eval.verdict === 'open');
  if (openHit) return { status: 'open', writer: openHit.name, res: openHit.eval.res };
  const unkHit = results.find((r) => r.eval.verdict === 'unknown');
  if (unkHit) return { status: 'unknown', writer: unkHit.name, res: unkHit.eval.res };
  return { status: 'blocked' };
}

function gateMentionVars(gate: GateFormula): Set<string> {
  const out = new Set(gateVars(gate));
  for (const t of gate.terms) {
    const m = VAR_REF_RE.exec(t.value ?? '');
    if (m) out.add(m[1]);
  }
  return out;
}

function verifySnapshots(
  model: ProgramModel,
  gateVar: string,
  subjName: string,
  gate: GateFormula
): Record<string, 'subject' | 'free'> {
  const subjRef = `@variables.${subjName}`;
  const inGate = gateMentionVars(gate);
  const hosts = new Set(
    varWriters(model, gateVar)
      .filter((e) => e.where.includes(':action:'))
      .map((e) => e.where.split(':action:').pop()!)
  );
  const snaps: Record<string, 'subject' | 'free'> = {};

  for (const e of varWriters(model, gateVar)) {
    if (!e.where.includes(':action:')) continue;
    const actName = e.where.split(':action:')[1];
    const action = model.actions[actName];
    if (!action) continue;
    const writes: Array<{ var: string; value: string }> = [...(action.sets ?? [])];
    if (action.type === 'utils.setVariables' && action.with) {
      for (const [k, v] of Object.entries(action.with)) writes.push({ var: k, value: v });
    }
    for (const w of writes) {
      if (w.var === gateVar || !inGate.has(w.var) || w.var in snaps) continue;
      const otherHosts = new Set(
        varWriters(model, w.var)
          .filter((e2) => e2.where.includes(':action:'))
          .map((e2) => e2.where.split(':action:').pop()!)
      );
      const hasExternalHost = [...otherHosts].some((h) => !hosts.has(h));
      if (hasExternalHost) continue;
      snaps[w.var] = w.value === subjRef ? 'subject' : 'free';
    }
  }
  return snaps;
}

function solveToctouForGate(
  model: ProgramModel,
  gateVar: string,
  subjName: string,
  varModel: VarModel,
  attackerModel: AttackerModel
): { status: 'open' | 'closed' | 'unknown'; gate?: GateFormula; result?: GateSolveResult } {
  const results: Array<{ gate: GateFormula; res: GateSolveResult }> = [];
  for (const g of model.gates) {
    if (!gateVars(g).includes(gateVar)) continue;
    const snaps = verifySnapshots(model, gateVar, subjName, g);
    const res = solveGate(g, varModel, attackerModel, 'toctou', undefined, {
      gateVar,
      subjectVar: subjName,
      snapshots: snaps,
    });
    results.push({ gate: g, res });
  }
  const open = results.find((r) => r.res.verdict === 'open');
  if (open) return { status: 'open', gate: open.gate, result: open.res };
  const unk = results.find((r) => r.res.verdict === 'unknown');
  if (unk) return { status: 'unknown', gate: unk.gate, result: unk.res };
  if (results.length > 0) return { status: 'closed', gate: results[0].gate, result: results[0].res };
  return { status: 'open' };
}

/** CONF-001 for confirmations kept in a variable: skipped on another route, on by default, or never cleared. */
function checkConfirmations(model: ProgramModel): Finding[] {
  const findings: Finding[] = [];
  const ownership = variableOwnership(model);
  const targetOf = (name: string, owner: string): string => {
    const def = model.actions[`${owner}::${name}`] ?? model.actions[name];
    return def && ['apex', 'flow'].includes(def.type) ? `${def.type}://${def.target}`.toLowerCase() : '';
  };
  const confirmVarsIn = (text: string): string[] =>
    [...new Set([...text.matchAll(/@variables\.([A-Za-z_]\w*)/g)].map((m) => m[1]))].filter(isConfirmationVar);
  const calls = model.actionUses.map((use) => {
    const owner = use.where.split(':', 1)[0];
    const incoming = model.transitions.filter((t) => t.to === owner);
    const routed = incoming.length > 0 && incoming.every((t) => confirmVarsIn(t.condition).length > 0);
    return {
      use,
      owner,
      target: targetOf(use.ref ?? use.action, owner),
      def: model.actions[`${owner}::${use.ref ?? use.action}`] ?? model.actions[use.ref ?? use.action],
      confirms: confirmVarsIn(use.gate || use.condition || ''),
      routed,
    };
  });
  const report = (severity: Finding['severity'], line: number, action: string, title: string, evidence: string): void => {
    findings.push({
      ruleId: 'CONF-001',
      layer: 'fsm',
      severity,
      title,
      location: `${model.file}:${line}`,
      file: model.file,
      line,
      evidence,
      remediation:
        'Require the confirmation variable on every call to the action, start it as False, and set it back to False after the action runs or its details change.',
      metadata: { action },
    });
  };

  for (const call of calls) {
    if (!call.target || call.confirms.length > 0 || call.routed || call.def?.requireConfirmation) continue;
    const confirmed = calls.find((c) => c.target === call.target && c.confirms.length > 0);
    if (!confirmed) continue;
    report(
      'high',
      call.use.line,
      call.use.action,
      `Confirmation can be skipped for '${call.use.action}' in '${call.owner}'`,
      `'${confirmed.owner}' runs ${call.target} only after ${confirmed.confirms.join(', ')}, but '${call.owner}' runs it without that confirmation`
    );
  }

  const seen = new Set<string>();
  for (const call of calls.filter((c) => c.target)) {
    for (const name of call.confirms) {
      const info = model.variables[name];
      if (seen.has(name) || info?.kind !== 'mutable') continue;
      seen.add(name);
      if (info.default.toLowerCase() === 'true') {
        report('high', info.line, call.use.action, `Confirmation '${name}' starts as True`, `'${call.use.action}' waits for ${name}, which is already True when the conversation starts`);
        continue;
      }
      const owned = ownership[name];
      const canChange = Object.values(call.use.args).some((source) => {
        const variable = VAR_REF_RE.exec(source)?.[1];
        return source.trim() === '...' || (variable !== undefined && model.variables[variable]?.kind === 'mutable');
      });
      if (canChange && owned.writers.length > 0 && !owned.resetSeen) {
        report('medium', info.line, call.use.action, `Confirmation '${name}' is never cleared`, `${name} stays True after '${call.use.action}' runs or its details change, so one yes covers later requests`);
      }
    }
  }
  return findings;
}

export function checkFsm(model: ProgramModel): Finding[] {
  const findings: Finding[] = [];
  const gates = allGateVars(model);
  const subjects = subjectVars(model);
  const facts = taintFacts(model);
  const varModel = buildVarModel(model);
  const attackerModel = buildAttackerModel(model);

  const subjectActions: Record<string, Set<string>> = {};
  for (const fact of facts) {
    const m = VAR_REF_RE.exec(fact.source ?? '');
    if (m) (subjectActions[m[1]] ??= new Set()).add(fact.action);
  }

  // TOCTOU-001: verification gate survives subject mutation
  for (const gateVar of [...gates].sort()) {
    if (!CONFIRM_VAR_RE.test(gateVar)) continue;
    const writersTrue = varWriters(model, gateVar).filter(
      (e) => ['true', '1'].includes(e.value.toLowerCase()) || e.value.startsWith('@outputs')
    );
    if (writersTrue.length === 0) continue;
    const resets = varWriters(model, gateVar).filter((e) =>
      ['false', '0'].includes(e.value.toLowerCase())
    );
    const gatedActions = new Set(
      model.gates.filter((g) => gateVars(g).includes(gateVar)).map((g) => g.action ?? '')
    );

    const seenPairs = new Set<string>();
    for (const subject of [...subjects].sort()) {
      if (!SUBJECT_VAR_RE.test(subject)) continue;
      const subjName = subject.split(':').pop()!.split('.').pop()!;
      if (subjName === gateVar) continue;
      const pairKey = `${gateVar}::${subjName}`;
      if (seenPairs.has(pairKey)) continue;
      seenPairs.add(pairKey);

      const coGated = model.gates.some(
        (g) => gateVars(g).includes(gateVar) && g.text.includes(subjName)
      );
      const feedsGated = [...(subjectActions[subjName] ?? [])].some((a) => gatedActions.has(a));
      if (!coGated && !feedsGated) continue;

      const cap = captureBlockedOnceVerified(model, subject, gateVar, varModel, attackerModel);
      if (cap.status === 'blocked') continue;

      const toctou = solveToctouForGate(model, gateVar, subjName, varModel, attackerModel);
      if (toctou.status === 'closed') continue;

      const preconds = toctou.result?.attackerChosen ?? {};
      const precondText =
        Object.keys(preconds).length > 0
          ? `; solver precondition: ${Object.entries(preconds)
              .map(([k, v]) => `${k} == ${v}`)
              .join(', ')}`
          : '';
      const line = toctou.gate?.line ?? model.variables[gateVar]?.line;

      findings.push({
        ruleId: 'TOCTOU-001',
        layer: 'fsm',
        severity: 'high',
        title: `Gate '${gateVar}' survives change to subject '${subjName}'`,
        location: line ? `${model.file}:${line}` : `${model.file}:${gateVar}/${subjName}`,
        file: model.file,
        line,
        evidence:
          `gate '${gateVar}' can remain True while subject '${subjName}' changes (${resets.length} reset effect(s))` +
          precondText +
          (toctou.status === 'unknown' ? ' [solver: unknown/candidate]' : ''),
        remediation:
          `Reset @variables.${gateVar} = False whenever '${subjName}' changes, gate subject capture on @variables.${gateVar} == False, or pin a verify-time snapshot variable and compare it in the gate.`,
        metadata: {
          gateVar,
          subject: subjName,
          solverVerdict: toctou.result?.verdict,
          attackerChosen: preconds,
          toctouTrace: toctou.result?.toctouTrace,
        },
      });
    }
  }

  // CONF-001: require_user_confirmation without bound/reset confirm variable
  for (const [name, action] of Object.entries(model.actions)) {
    if (!action.requireConfirmation || !['apex', 'flow'].includes(action.type)) continue;
    const confirmVars = [...gates].filter((v) => CONFIRM_VAR_RE.test(v));
    const resets = confirmVars.flatMap((v) =>
      varWriters(model, v).filter((e) => ['false', '0'].includes(e.value.toLowerCase()))
    );
    const actConfirmVars = action.gate ? gateVars(action.gate).filter((v) => CONFIRM_VAR_RE.test(v)) : [];
    const confirmRes =
      action.gate && actConfirmVars.length > 0
        ? solveGate(action.gate, varModel, attackerModel, 'confirm', {
            [actConfirmVars[0]]: BOOL(true),
          })
        : undefined;

    let reason = '';
    if (confirmVars.length === 0) {
      reason = `write action ${name} requires user confirmation but no confirm/verify variable gates it`;
    } else if (resets.length === 0) {
      reason = `write action ${name} requires user confirmation but confirm/verify variable is never invalidated on target/arg change`;
    } else if (!resetOnPathTo(model, name, confirmVars)) {
      reason = `write action ${name} requires user confirmation, and ${resets.length} reset(s) exist, but none sit on a route reaching ${name}`;
    }

    if (reason) {
      findings.push({
        ruleId: 'CONF-001',
        layer: 'fsm',
        severity: 'high',
        title: `Unbound or stale confirmation on write action '${name}'`,
        location: `${model.file}:${action.line}`,
        file: model.file,
        line: action.line,
        evidence: reason,
        remediation: `Bind a confirmation variable to ${name}'s target/arguments and reset it to False on any edit or after execution.`,
        metadata: { action: name, solverVerdict: confirmRes?.verdict },
      });
    }
  }

  findings.push(...checkConfirmations(model));

  // RESET-001: mutable branch/cursor/selector variable never reset
  for (const [varName, info] of Object.entries(model.variables)) {
    if (info.kind !== 'mutable') continue;
    const toks = tokensOf(varName);
    const isResettable = [...toks].some((t) => RESETTABLE_TOKENS.has(t));
    if (!isResettable) continue;
    const writers = varWriters(model, varName);
    const resets = writers.filter((e) =>
      ['false', '', '0', 'none', 'null'].includes(e.value.replace(/^["']+|["']+$/g, '').toLowerCase())
    );
    if (writers.length > 0 && resets.length === 0) {
      findings.push({
        ruleId: 'RESET-001',
        layer: 'fsm',
        severity: 'medium',
        title: `Mutable branch/state variable '${varName}' is never reset`,
        location: `${model.file}:${info.line}`,
        file: model.file,
        line: info.line,
        evidence: `state var '${varName}' has ${writers.length} write(s) and 0 reset effects — branch/topic change can leave stale state`,
        remediation: `Explicitly reset @variables.${varName} on branch/topic transitions.`,
        metadata: { var: varName },
      });
    }
  }

  // REACH-001: unreachable subagents
  const incoming = new Set(model.transitions.map((t) => t.to));
  for (const [name, info] of Object.entries(model.subagents)) {
    if (info.kind !== 'start_agent' && !incoming.has(name)) {
      findings.push({
        ruleId: 'REACH-001',
        layer: 'fsm',
        severity: 'low',
        title: `Subagent '${name}' has no incoming transition`,
        location: `${model.file}:${info.line}`,
        file: model.file,
        line: info.line,
        evidence: `subagent '${name}' is unreachable from start_agent unless routed externally`,
        remediation: `Remove dead subagent '${name}' or add an explicit gated transition to it.`,
        metadata: { subagent: name },
      });
    }
  }

  return findings;
}
