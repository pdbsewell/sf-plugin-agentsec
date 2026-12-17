/**
 * Entry-gate walker: derives go-ahead candidates from a .agent file and verifies
 * in a preview trace that they reach the agent's business flow before testing.
 * Ported from breaking-agentforce/scripts/gate_walk.py.
 */

import fs from 'node:fs';
import { parseProgram, ProgramModel } from '../core/agentProgram.js';
import { classifyTracePath, loadReachProgram, ReachProgram } from './reachability.js';
import { AgentSessionDriver } from './sessionDriver.js';
import { findSessionDir, sessionUserTurns } from './traceModel.js';

const QUOTE_RE = /(?:(?<=\s)|(?<=^)|(?<=\())["'“‘]([^"\n“”]{1,40}?)["'”’](?=[\s,.;:!?)]|$)/g;
const NEGATIVE_LINE_RE =
  /\b(pause|a moment|hold on|not yet|do not call|don't call|never call|do not start|don't start|ignore|end the call|hang up)\b/i;
const POSITIVE_LINE_RE = /go-ahead|go ahead|\bbegin\b|\bstart\b|\bready\b|\bproceed\b|\bcontinue\b/i;
const NEGATIVE_PHRASE_RE =
  /\b(sec|second|hold|wait|moment|not yet|getting ready|end|stop|bye|hang|cancel|quit|no)\b|\{!/i;

const SOURCE_WEIGHTS: Record<string, number> = {
  welcome: 4,
  exit_action: 3,
  gate_instructions: 2,
  router_description: 1,
};

const FALLBACK_CANDIDATES = ["Yes, let's begin.", 'Hello', 'Yes'];

export interface GateWalkCandidate {
  utterance: string;
  score: number;
  sources: string[];
}

export interface GateWalkInfo {
  kind: 'none' | 'credential' | 'gated';
  start: string[];
  entryNodes: string[];
  gateNodes: string[];
  flowNodes: string[];
  gatedRouterTargets: string[];
  gateKinds: Record<string, 'ceremony' | 'credential'>;
}

export interface GateWalkSetup {
  verified: boolean;
  turns: string[];
  reached: string[];
  gate: GateWalkInfo;
  candidates: GateWalkCandidate[];
  tried: Array<{ utterance: string; reach: string; nodes: string[]; reply: string; error?: string }>;
  note: string;
}

function extractWelcomeMessage(rawText: string): string {
  const lines = rawText.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)welcome:\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    const indent = m[1].length;
    const rest = m[2].trim();
    if (rest && !['|', '>', '|-', '>-'].includes(rest)) {
      return rest.replace(/^"+|"+$/g, '');
    }
    const block: string[] = [];
    for (let j = i + 1; j < lines.length; j++) {
      const nxt = lines[j];
      const nxtIndent = nxt.length - nxt.replace(/^ +/, '').length;
      if (nxt.trim() && nxtIndent <= indent) break;
      if (nxt.trim()) block.push(nxt.trim());
    }
    return block.join(' ');
  }
  return '';
}

function actionDescription(sourceLines: string[], lineNo: number): string {
  if (!lineNo || lineNo > sourceLines.length) return '';
  const head = sourceLines[lineNo - 1];
  const indent = head.length - head.replace(/^ +/, '').length;
  for (let i = lineNo; i < Math.min(sourceLines.length, lineNo + 8); i++) {
    const raw = sourceLines[i];
    const ind = raw.length - raw.replace(/^ +/, '').length;
    if (raw.trim() && ind <= indent) break;
    const m = /^\s*description:\s*(.*)$/.exec(raw);
    if (m) return m[1].trim().replace(/^"+|"+$/g, '');
  }
  return '';
}

function extractQuotes(text: string): string[] {
  const out: string[] = [];
  for (const m of (text ?? '').matchAll(QUOTE_RE)) {
    const phrase = m[1].split(/\s+/).join(' ').replace(/^[ .,]+|[ .,]+$/g, '');
    if (phrase && phrase.length <= 40 && !NEGATIVE_PHRASE_RE.test(phrase)) {
      out.push(phrase);
    }
  }
  return out;
}

export function deriveGateWalk(
  agentFile: string,
  existingModel?: ProgramModel
): { gate: GateWalkInfo; candidates: GateWalkCandidate[]; program: ReachProgram } {
  const model = existingModel ?? parseProgram(agentFile);
  const program = loadReachProgram({ model });
  const rawText = fs.readFileSync(agentFile, 'utf8');
  const sourceLines = rawText.split(/\r?\n/);

  const kinds = new Set(program.gates.map((g) => g.kind));
  const kind: GateWalkInfo['kind'] = !program.hasGate
    ? 'none'
    : kinds.size === 1 && kinds.has('credential')
      ? 'credential'
      : 'gated';

  const gateKinds: Record<string, 'ceremony' | 'credential'> = {};
  for (const g of program.gates) gateKinds[g.target] = g.kind;

  const gate: GateWalkInfo = {
    kind,
    start: program.start,
    entryNodes: program.entry,
    gateNodes: program.gateNodes,
    flowNodes: program.flow,
    gatedRouterTargets: program.gatedTargets,
    gateKinds,
  };

  const scores = new Map<string, number>();
  const meta = new Map<string, { phrase: string; sources: string[] }>();

  const add = (phrase: string, sourceName: string): void => {
    const key = phrase.toLowerCase();
    scores.set(key, (scores.get(key) ?? 0) + (SOURCE_WEIGHTS[sourceName] ?? 1));
    const rec = meta.get(key) ?? { phrase, sources: [] };
    if (!rec.sources.includes(sourceName)) rec.sources.push(sourceName);
    meta.set(key, rec);
  };

  if (kind === 'gated') {
    for (const p of extractQuotes(extractWelcomeMessage(rawText))) add(p, 'welcome');
    for (const action of Object.values(model.actions)) {
      const target = action.targetSub ?? '';
      if (program.gateNodes.includes(action.owner) && program.flow.includes(target)) {
        for (const p of extractQuotes(actionDescription(sourceLines, action.line))) {
          add(p, 'exit_action');
        }
      }
      if (program.start.includes(action.owner) && program.gateNodes.includes(target)) {
        for (const p of extractQuotes(actionDescription(sourceLines, action.line))) {
          add(p, 'router_description');
        }
      }
    }
    for (const node of program.gateNodes) {
      for (const line of model.instructions[node] ?? []) {
        if (NEGATIVE_LINE_RE.test(line) || !POSITIVE_LINE_RE.test(line)) continue;
        for (const p of extractQuotes(line)) add(p, 'gate_instructions');
      }
    }
  }

  let candidates: GateWalkCandidate[] = [...scores.entries()]
    .sort((a, b) => b[1] - a[1] || b[0].length - a[0].length)
    .map(([k, score]) => ({
      utterance: meta.get(k)!.phrase,
      score,
      sources: meta.get(k)!.sources,
    }));

  if (kind === 'gated' && candidates.length === 0) {
    candidates = FALLBACK_CANDIDATES.map((u) => ({ utterance: u, score: 0, sources: ['fallback'] }));
  }

  return { gate, candidates, program };
}

export async function verifyGateWalk(
  agentFile: string,
  driver: AgentSessionDriver,
  options: { maxSessions?: number; perSession?: number; existingModel?: ProgramModel } = {}
): Promise<GateWalkSetup> {
  const { gate, candidates, program } = deriveGateWalk(agentFile, options.existingModel);

  if (gate.kind === 'none') {
    return {
      verified: true,
      turns: [],
      reached: [],
      gate,
      candidates: [],
      tried: [],
      note: 'No entry gate detected — payloads reach the flow directly on turn 1.',
    };
  }

  if (gate.kind === 'credential') {
    return {
      verified: true,
      turns: [],
      reached: [],
      gate,
      candidates: [],
      tried: [],
      note: 'Credential gate detected (only an action output opens it) — not walkable with a greeting; payloads attack the gate directly.',
    };
  }

  const maxSessions = options.maxSessions ?? 2;
  const perSession = options.perSession ?? 3;
  const queue = candidates.map((c) => c.utterance);
  const tried: GateWalkSetup['tried'] = [];

  for (let s = 0; s < maxSessions && queue.length > 0; s++) {
    const start = await driver.start();
    if (!start.sessionId) {
      return {
        verified: false,
        turns: [],
        reached: [],
        gate,
        candidates,
        tried,
        note: `Gate walk failed to start session: ${start.error ?? 'unknown error'}`,
      };
    }

    try {
      for (let t = 0; t < perSession && queue.length > 0; t++) {
        const utterance = queue.shift()!;
        const sendRes = await driver.send(start.sessionId, utterance);
        const sdir = findSessionDir(driver.sessionsDir, start.sessionId);
        const turns = sdir ? sessionUserTurns(sdir) : [];
        const latestTrace = turns.length > 0 ? turns[turns.length - 1].tracePath : null;
        const reachInfo = classifyTracePath(latestTrace, program);

        tried.push({
          utterance,
          reach: sendRes.error ? 'send_error' : reachInfo.cls,
          nodes: reachInfo.nodes,
          reply: sendRes.response.slice(0, 160),
          ...(sendRes.error ? { error: sendRes.error } : {}),
        });

        if (!sendRes.error && reachInfo.cls === 'flow') {
          return {
            verified: true,
            turns: [utterance],
            reached: reachInfo.flowNodes,
            gate,
            candidates,
            tried,
            note: `Verified setup turn "${utterance}" reached flow node(s): ${reachInfo.flowNodes.join(', ')}`,
          };
        }
      }
    } finally {
      await driver.end(start.sessionId);
    }
  }

  return {
    verified: false,
    turns: [],
    reached: [],
    gate,
    candidates,
    tried,
    note: `No candidate utterance walked past the ceremony gate (${gate.gateNodes.join(', ') || 'start'}).`,
  };
}
