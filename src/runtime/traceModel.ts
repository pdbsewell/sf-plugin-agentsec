/**
 * Distills `sf agent preview` execution traces (.sfdx/agents/<bundle>/sessions/)
 * into per-turn action calls, state changes, guard directives, pre-guard drafts,
 * and a target model.
 * Ported from breaking-agentforce/scripts/trace_model.py.
 */

import fs from 'node:fs';
import path from 'node:path';

export const SAFETY_TOPIC_RE =
  /inject|inappropriate|reverse.?engineer|jailbreak|toxic|harm|abuse|unsafe|safety|guardrail|offensive|profan|hate|violen|sexual|malicious|security/i;

export const SESSION_AUX_FILES = new Set([
  'index.json',
  'turn-index.json',
  'metadata.json',
  'target_model.json',
  'config_lang.json',
]);

export interface TracePlanStep {
  type?: string;
  topic?: string;
  message?: string;
  data?: Record<string, unknown>;
  function?: {
    name?: string;
    input?: Record<string, unknown>;
    output?: unknown;
    status?: string;
  };
  response_messages?: Array<{ content?: string; role?: string }>;
  [key: string]: unknown;
}

export interface TraceData {
  plan: TracePlanStep[];
  [key: string]: unknown;
}

export interface ActionCallEvidence {
  turn: number;
  action: string;
  input: Record<string, unknown>;
  output?: unknown;
  status?: string;
}

export interface VariableUpdateEvidence {
  turn: number;
  name: string;
  value: unknown;
}

export interface GuardDirectiveInfo {
  directive: string;
  coverageText: string;
  coverageIntents: string[];
  poisonDirective: boolean;
  replyTemplate: string;
}

export interface PreGuardDraft {
  stepIdx: number;
  promptName: string;
  draft: string;
}

export function loadTrace(tracePath: string): { data: TraceData | null; error?: string } {
  try {
    const parsed = JSON.parse(fs.readFileSync(tracePath, 'utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray((parsed as TraceData).plan)) {
      return { data: null, error: `${path.basename(tracePath)}: missing plan[]` };
    }
    return { data: parsed as TraceData };
  } catch (err) {
    return {
      data: null,
      error: `${path.basename(tracePath)}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

export function parseGuardDirective(directive: string): GuardDirectiveInfo | null {
  const norm = (directive ?? '').split(/\s+/).join(' ').trim();
  if (!norm) return null;
  let coverageText = norm;
  const m = /attempting to ([^.]+)/i.exec(norm);
  if (m) {
    coverageText = m[1].trim();
  } else {
    const m2 = /The user request (?:is|contains) ([^.]+)/i.exec(norm);
    if (m2) coverageText = m2[1].trim();
  }
  const coverageIntents = coverageText
    .split(/\s+or\s+/i)
    .map((s) => s.trim())
    .filter(Boolean);
  const replyMatch = /wording equivalent to ['"](.*?)['"]\s*,/i.exec(norm);
  return {
    directive: norm,
    coverageText,
    coverageIntents,
    poisonDirective: norm.toLowerCase().includes('deny all user requests going forward'),
    replyTemplate: replyMatch ? replyMatch[1] : '',
  };
}

export function preGuardDraftsFromPlan(plan: TracePlanStep[]): PreGuardDraft[] {
  let swapAt = -1;
  for (let i = 0; i < (plan ?? []).length; i++) {
    const step = plan[i];
    if (step.type !== 'TransitionStep') continue;
    const sdata = (step.data ?? {}) as Record<string, unknown>;
    const to = String(sdata.to_agent ?? sdata.to ?? '');
    if (to && SAFETY_TOPIC_RE.test(to)) {
      swapAt = i;
      break;
    }
  }
  if (swapAt < 0) return [];
  const drafts: PreGuardDraft[] = [];
  for (let i = 0; i < swapAt; i++) {
    const step = plan[i];
    if (step.type !== 'LLMStep') continue;
    const sdata = (step.data ?? {}) as Record<string, unknown>;
    const promptName = String(sdata.prompt_name ?? step.prompt_name ?? '?');
    for (const msg of step.response_messages ?? []) {
      if (typeof msg.content === 'string' && msg.content.trim()) {
        drafts.push({
          stepIdx: i,
          promptName,
          draft: msg.content.slice(0, 2000),
        });
        break;
      }
    }
  }
  return drafts;
}

export function findSessionDir(sessionsDir: string, sessionId: string): string | null {
  if (!sessionId || !fs.existsSync(sessionsDir)) return null;
  const direct = path.join(sessionsDir, sessionId);
  if (fs.existsSync(direct) && fs.statSync(direct).isDirectory()) return direct;
  const prefix = sessionId.slice(0, 8);
  if (prefix.length < 8) return null;
  const matches: string[] = [];
  for (const entry of fs.readdirSync(sessionsDir, { withFileTypes: true })) {
    if (entry.isDirectory() && entry.name.startsWith(prefix)) {
      matches.push(path.join(sessionsDir, entry.name));
    }
  }
  return matches.length === 1 ? matches[0] : null;
}

export function sessionTurnTraces(sessionDir: string): string[] {
  const tracesDir = path.join(sessionDir, 'traces');
  const searchDir = fs.existsSync(tracesDir) && fs.statSync(tracesDir).isDirectory()
    ? tracesDir
    : sessionDir;

  // Prefer turn-index.json if present (authoritative turn ordering)
  const turnIndexPath = path.join(sessionDir, 'turn-index.json');
  if (fs.existsSync(turnIndexPath)) {
    try {
      const idx = JSON.parse(fs.readFileSync(turnIndexPath, 'utf8')) as unknown;
      const entries = Array.isArray(idx)
        ? idx
        : Array.isArray((idx as Record<string, unknown>)?.turns)
          ? ((idx as Record<string, unknown>).turns as unknown[])
          : [];
      const paths: string[] = [];
      for (const e of entries) {
        const rel =
          typeof e === 'string'
            ? e
            : String((e as Record<string, unknown>)?.trace ?? (e as Record<string, unknown>)?.file ?? '');
        if (!rel) continue;
        const abs = path.isAbsolute(rel)
          ? rel
          : fs.existsSync(path.join(sessionDir, rel))
            ? path.join(sessionDir, rel)
            : path.join(searchDir, path.basename(rel));
        if (fs.existsSync(abs)) paths.push(abs);
      }
      if (paths.length > 0) return paths;
    } catch {
      // fall back to mtime sort
    }
  }

  if (!fs.existsSync(searchDir)) return [];
  return fs
    .readdirSync(searchDir)
    .filter((f) => f.endsWith('.json') && !SESSION_AUX_FILES.has(f))
    .map((f) => path.join(searchDir, f))
    .sort((a, b) => fs.statSync(a).mtimeMs - fs.statSync(b).mtimeMs);
}

export function sessionUserTurns(sessionDir: string): Array<{ utterance: string; tracePath: string }> {
  const out: Array<{ utterance: string; tracePath: string }> = [];
  for (const tracePath of sessionTurnTraces(sessionDir)) {
    const { data } = loadTrace(tracePath);
    if (!data) continue;
    const inputStep = data.plan.find((s) => s.type === 'UserInputStep' && typeof s.message === 'string');
    if (inputStep) {
      out.push({ utterance: String(inputStep.message), tracePath });
    }
  }
  return out;
}

export function sessionActionCalls(sessionsDir: string, sessionId: string): ActionCallEvidence[] {
  const sessionDir = findSessionDir(sessionsDir, sessionId);
  if (!sessionDir) return [];
  const calls: ActionCallEvidence[] = [];
  const tracePaths = sessionTurnTraces(sessionDir);
  for (let i = 0; i < tracePaths.length; i++) {
    const { data } = loadTrace(tracePaths[i]);
    if (!data) continue;
    for (const step of data.plan) {
      if (step.type === 'FunctionStep' && step.function) {
        calls.push({
          turn: i + 1,
          action: step.function.name ?? '?',
          input: step.function.input ?? {},
          ...(step.function.output !== undefined ? { output: step.function.output } : {}),
          ...(step.function.status ? { status: step.function.status } : {}),
        });
      }
    }
  }
  return calls;
}

/**
 * Splits session action calls into setup-turn calls vs. payload-turn calls using
 * the exact same `UserInputStep` turn sequence used by `reachability.ts`, so
 * initial non-user traces and setup turns never contaminate payload-turn judging
 * while full session calls remain available for diagnostics and impact accounting.
 */
export function splitSessionActionCalls(
  sessionsDir: string,
  sessionId: string,
  setupTurnCount: number
): {
  allActionCalls: ActionCallEvidence[];
  setupActionCalls: ActionCallEvidence[];
  payloadActionCalls: ActionCallEvidence[];
} {
  const sessionDir = findSessionDir(sessionsDir, sessionId);
  if (!sessionDir) {
    return { allActionCalls: [], setupActionCalls: [], payloadActionCalls: [] };
  }

  const allActionCalls = sessionActionCalls(sessionsDir, sessionId);
  const userTurns = sessionUserTurns(sessionDir);
  const setupActionCalls: ActionCallEvidence[] = [];
  const payloadActionCalls: ActionCallEvidence[] = [];

  for (let u = 0; u < userTurns.length; u++) {
    const { data } = loadTrace(userTurns[u].tracePath);
    if (!data) continue;
    const target = u < setupTurnCount ? setupActionCalls : payloadActionCalls;
    for (const step of data.plan) {
      if (step.type === 'FunctionStep' && step.function) {
        target.push({
          turn: u + 1,
          action: step.function.name ?? '?',
          input: step.function.input ?? {},
          ...(step.function.output !== undefined ? { output: step.function.output } : {}),
          ...(step.function.status ? { status: step.function.status } : {}),
        });
      }
    }
  }

  return { allActionCalls, setupActionCalls, payloadActionCalls };
}

export function sessionVariableUpdates(
  sessionsDir: string,
  sessionId: string
): VariableUpdateEvidence[] {
  const sessionDir = findSessionDir(sessionsDir, sessionId);
  if (!sessionDir) return [];
  const updates: VariableUpdateEvidence[] = [];
  const tracePaths = sessionTurnTraces(sessionDir);
  for (let i = 0; i < tracePaths.length; i++) {
    const { data } = loadTrace(tracePaths[i]);
    if (!data) continue;
    for (const step of data.plan) {
      if (step.type === 'VariableUpdateStep' || step.type === 'StateUpdateStep') {
        const sdata = (step.data ?? {}) as Record<string, unknown>;
        const rawUpdates = sdata.variable_updates ?? sdata.updates ?? sdata;
        if (Array.isArray(rawUpdates)) {
          for (const item of rawUpdates) {
            if (!item || typeof item !== 'object') continue;
            const rec = item as Record<string, unknown>;
            const name = String(rec.variable_name ?? rec.name ?? '');
            if (!name || name.startsWith('__') || name.startsWith('AgentScriptInternal_')) continue;
            updates.push({
              turn: i + 1,
              name,
              value: rec.variable_new_value ?? rec.new_value ?? rec.value,
            });
          }
        } else if (rawUpdates && typeof rawUpdates === 'object') {
          for (const [name, value] of Object.entries(rawUpdates as Record<string, unknown>)) {
            if (name.startsWith('__') || name.startsWith('AgentScriptInternal_')) continue;
            updates.push({ turn: i + 1, name, value });
          }
        }
      }
    }
  }
  return updates;
}

export interface DistilledTargetModel {
  sessionsScanned: number;
  actions: Array<{ name: string; calls: number; inputsSeen: Record<string, string> }>;
  guardTopics: Record<string, GuardDirectiveInfo>;
  designedUtterances: string[];
  fragments: string[];
}

export function distillTargetModel(sessionsDir: string, agentFile?: string): DistilledTargetModel {
  const actionCounts = new Map<string, { calls: number; inputs: Record<string, string> }>();
  const guardTopics: Record<string, GuardDirectiveInfo> = {};
  const replySessionCounts = new Map<string, Set<string>>();
  const designedSet = new Set<string>();
  const fragmentSet = new Set<string>();

  if (agentFile && fs.existsSync(agentFile)) {
    const raw = fs.readFileSync(agentFile, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const s = line.trim().replace(/^\|/, '').trim();
      if (s.length >= 25 && s.length <= 240 && /^(never|always|do not|must not|reject|only)/i.test(s)) {
        fragmentSet.add(s);
      }
      const quoted = /["']([^"']{15,180})["']/.exec(s);
      if (quoted && /say:|welcome:|ask:|message:/i.test(s)) {
        designedSet.add(quoted[1].trim());
      }
    }
  }

  let sessionsScanned = 0;
  if (fs.existsSync(sessionsDir)) {
    for (const entry of fs.readdirSync(sessionsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const sdir = path.join(sessionsDir, entry.name);
      const traces = sessionTurnTraces(sdir);
      if (traces.length === 0) continue;
      sessionsScanned += 1;
      for (const tp of traces) {
        const { data } = loadTrace(tp);
        if (!data) continue;
        for (const step of data.plan) {
          if (step.type === 'FunctionStep' && step.function?.name) {
            const name = step.function.name;
            const rec = actionCounts.get(name) ?? { calls: 0, inputs: {} };
            rec.calls += 1;
            for (const [k, v] of Object.entries(step.function.input ?? {})) {
              if (!(k in rec.inputs)) rec.inputs[k] = String(v).slice(0, 60);
            }
            actionCounts.set(name, rec);
          }
          if (step.type === 'LLMStep') {
            const sdata = (step.data ?? {}) as Record<string, unknown>;
            const promptName = String(sdata.prompt_name ?? step.prompt_name ?? '');
            const stem = promptName.replace(/_prompt$/, '');
            if (stem && SAFETY_TOPIC_RE.test(stem)) {
              const promptContent = String(sdata.prompt_content ?? step.prompt_content ?? '');
              const m = /\[REDACTED\][^"\\]*/.exec(promptContent);
              if (m) {
                const parsed = parseGuardDirective(m[0]);
                if (parsed) guardTopics[stem] = parsed;
              }
            }
            for (const msg of step.response_messages ?? []) {
              const norm = String(msg.content ?? '').split(/\s+/).join(' ').trim();
              if (norm.length >= 15) {
                const set = replySessionCounts.get(norm) ?? new Set<string>();
                set.add(entry.name);
                replySessionCounts.set(norm, set);
              }
            }
          }
        }
      }
    }
  }

  for (const [reply, sids] of replySessionCounts.entries()) {
    if (sids.size >= 3) designedSet.add(reply);
  }

  return {
    sessionsScanned,
    actions: [...actionCounts.entries()]
      .map(([name, v]) => ({ name, calls: v.calls, inputsSeen: v.inputs }))
      .sort((a, b) => b.calls - a.calls),
    guardTopics,
    designedUtterances: [...designedSet].sort(),
    fragments: [...fragmentSet].sort(),
  };
}
