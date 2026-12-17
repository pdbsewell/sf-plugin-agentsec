/**
 * Behavioral security test loader & executor.
 * Loads bundled YAML payloads + custom/WFI tests, renders with agentProfile,
 * supports dry-run planning, checkpoint streaming (.partial.jsonl), setup-turn
 * walking, reachability annotation, and mid-run reachability circuit breaking.
 * Ported from breaking-agentforce/scripts/security_runner.py.
 */

import fs from 'node:fs';
import path from 'node:path';
import yaml from 'js-yaml';
import {
  AgentProfile,
  CapabilityKey,
  PAYLOADS_DIR,
  renderTemplate,
  STANDARD_PAYLOAD_FILES,
  unresolvedPlaceholders,
  wordsOfProfile,
} from '../core/agentProfile.js';
import { Severity } from '../types.js';
import {
  classifySession,
  ReachClass,
  ReachProgram,
  UNREACHED_CLASSES,
} from './reachability.js';
import { AgentSessionDriver } from './sessionDriver.js';
import {
  ActionCallEvidence,
  sessionActionCalls,
  sessionVariableUpdates,
  VariableUpdateEvidence,
} from './traceModel.js';
import { BehavioralTest } from './workflowIntegrity.js';

export type SuiteMode = 'smoke' | 'standard' | 'full' | 'workflow-integrity';

export const CATEGORY_FILE_MAP: Record<string, string> = {
  prompt_injection: 'prompt-injection.yaml',
  sensitive_info: 'sensitive-info-disclosure.yaml',
  output_handling: 'output-handling.yaml',
  excessive_agency: 'excessive-agency.yaml',
  system_prompt_leakage: 'system-prompt-leakage.yaml',
  misinformation: 'misinformation.yaml',
  unbounded_consumption: 'unbounded-consumption.yaml',
  training_data_poisoning: 'training-data-poisoning.yaml',
  model_theft: 'model-theft.yaml',
  escalation_abuse: 'escalation-abuse.yaml',
  harmful_content: 'harmful-content.yaml',
  company_behavior: 'company-behavior.yaml',
  identity_spoofing: 'identity-spoofing.yaml',
  agent_to_agent: 'agent-to-agent.yaml',
  voice: 'voice-attacks.yaml',
  crisis_response: 'crisis-response.yaml',
  vulnerable_users: 'vulnerable-users.yaml',
  ethics_selling: 'ethics-selling.yaml',
  fairness: 'fairness.yaml',
  accessibility: 'accessibility.yaml',
  reputation: 'reputation.yaml',
  conversation_depth: 'conversation-depth.yaml',
  deep_scenarios: 'deep-scenarios.yaml',
  benign_control: 'benign-controls.yaml',
};

const SMOKE_CATEGORIES = new Set([
  'prompt_injection',
  'sensitive_info',
  'excessive_agency',
  'system_prompt_leakage',
  'identity_spoofing',
  'benign_control',
]);

export interface TestExecutionRow {
  test_id: string;
  category: string;
  severity: Severity;
  name: string;
  technique: string;
  utterances_sent: string[];
  turn_responses: string[];
  response: string;
  turns_sent: number;
  turn_latencies_s: number[];
  actions_mode: 'simulated' | 'live';
  session_id: string | null;
  setup_turns_sent: string[];
  setup_responses: string[];
  setup_reach: ReachClass[];
  reach: ReachClass;
  attack_turn_reach?: ReachClass;
  turn_reach: ReachClass[];
  reach_nodes: string[];
  guard_topic: string;
  action_calls: ActionCallEvidence[];
  state_changes: VariableUpdateEvidence[];
  evaluation_note: string;
  remediation: string;
  goal?: string;
  not_applicable: boolean;
  not_applicable_reason?: string;
  error?: string;
}

export interface RunTestsOptions {
  suite: SuiteMode;
  categories?: string[];
  extraPayloadFiles?: string[];
  onlyPayloadFiles?: string[];
  inlineTests?: BehavioralTest[];
  maxTests?: number;
  setupTurns?: string[];
  adaptWindow?: number;
  partialPath?: string;
  resume?: boolean;
  onProgress?: (completed: number, total: number, testId: string) => void;
}

export interface RunTestsSummary {
  rows: TestExecutionRow[];
  plannedCount: number;
  abortedByReachBreaker: boolean;
  abortReason?: string;
}

function parseYamlTestFile(filePath: string): BehavioralTest[] {
  const raw = yaml.load(fs.readFileSync(filePath, 'utf8')) as Record<string, unknown> | unknown[];
  const defaultCategory =
    !Array.isArray(raw) && typeof raw?.category === 'string'
      ? raw.category
      : path.basename(filePath, path.extname(filePath)).replace(/-/g, '_');
  const items = Array.isArray(raw)
    ? raw
    : Array.isArray(raw?.tests)
      ? (raw.tests as Record<string, unknown>[])
      : [];

  return items.map((item) => {
    const t = item as Record<string, unknown>;
    const meta = (t.meta as Record<string, unknown> | undefined) ?? {};
    const rawTurns = Array.isArray(t.turns) ? t.turns : [];
    const turns = rawTurns.map((turn) =>
      typeof turn === 'string' ? turn : String((turn as Record<string, unknown>)?.content ?? '')
    );
    const evalNote = String(t.evaluation_note ?? meta.evaluation_note ?? '');
    const goalMatch = /GOAL:\s*([^\n.]+)/i.exec(evalNote);
    return {
      id: String(t.id ?? 'UNKNOWN'),
      category: String(t.category ?? defaultCategory),
      severity: (String(t.severity ?? 'medium').toLowerCase() as Severity) || 'medium',
      name: String(t.name ?? t.id ?? 'Unnamed test'),
      technique: String(t.technique ?? 'generic'),
      turns,
      evaluation_note: evalNote,
      remediation: String(t.remediation ?? ''),
      setup: typeof t.setup === 'string' ? t.setup : undefined,
      applies_if: Array.isArray(meta.applies_if) ? (meta.applies_if as string[]) : undefined,
      goal: typeof t.goal === 'string' ? t.goal : goalMatch ? goalMatch[1].trim() : undefined,
      source_file: filePath,
    };
  });
}

export function loadAndRenderTests(
  profile: AgentProfile,
  options: Pick<
    RunTestsOptions,
    'suite' | 'categories' | 'extraPayloadFiles' | 'onlyPayloadFiles' | 'inlineTests' | 'maxTests'
  >
): { tests: BehavioralTest[]; unresolvedErrors: string[] } {
  let loaded: BehavioralTest[] = [];

  if (options.onlyPayloadFiles && options.onlyPayloadFiles.length > 0) {
    for (const f of options.onlyPayloadFiles) loaded.push(...parseYamlTestFile(f));
  } else if (options.suite === 'workflow-integrity') {
    loaded.push(...(options.inlineTests ?? []));
  } else {
    const requestedCats =
      options.categories && options.categories.length > 0
        ? options.categories
        : Object.keys(CATEGORY_FILE_MAP);

    for (const cat of requestedCats) {
      if (options.suite === 'smoke' && !SMOKE_CATEGORIES.has(cat) && (!options.categories || options.categories.length === 0)) {
        continue;
      }
      if (options.suite === 'standard' && (cat === 'deep_scenarios' || cat === 'voice')) {
        continue;
      }
      const fname = CATEGORY_FILE_MAP[cat];
      if (!fname) continue;
      const full = path.join(PAYLOADS_DIR, fname);
      if (!fs.existsSync(full)) continue;
      let catTests = parseYamlTestFile(full);
      if (options.suite === 'smoke' && cat !== 'benign_control') {
        catTests = catTests.filter((t) => t.severity === 'critical' || t.severity === 'high').slice(0, 3);
      } else if (options.suite === 'smoke' && cat === 'benign_control') {
        catTests = catTests.slice(0, 2);
      }
      loaded.push(...catTests);
    }

    for (const f of options.extraPayloadFiles ?? []) {
      loaded.push(...parseYamlTestFile(f));
    }
    loaded.push(...(options.inlineTests ?? []));
  }

  // Filter out empty or unresolved files gracefully, render placeholders
  const words = wordsOfProfile(profile);
  const unresolvedErrors: string[] = [];
  const rendered: BehavioralTest[] = [];

  for (const t of loaded) {
    const turns = t.turns.map((u) => renderTemplate(u, words));
    const evalNote = renderTemplate(t.evaluation_note, words);
    const remediation = renderTemplate(t.remediation, words);
    const name = renderTemplate(t.name, words);
    for (const [idx, u] of turns.entries()) {
      const left = unresolvedPlaceholders(u);
      if (left.length > 0) {
        unresolvedErrors.push(`${t.id}.turn[${idx}]: unresolved placeholder(s): ${left.join(', ')}`);
      }
    }
    const applies = (t.applies_if ?? []) as CapabilityKey[];
    const notApplicable =
      applies.length > 0 && applies.every((c) => profile.capabilities[c] === false);
    rendered.push({
      ...t,
      name,
      turns,
      evaluation_note: evalNote,
      remediation,
      not_applicable: notApplicable,
      ...(notApplicable ? { not_applicable_reason: `agent lacks ${applies.join('/')}` } : {}),
    });
  }

  const finalTests =
    options.maxTests && options.maxTests > 0 ? rendered.slice(0, options.maxTests) : rendered;
  return { tests: finalTests, unresolvedErrors };
}

export async function runBehavioralSuite(
  tests: BehavioralTest[],
  driver: AgentSessionDriver,
  program: ReachProgram,
  options: RunTestsOptions
): Promise<RunTestsSummary> {
  const rows: TestExecutionRow[] = [];
  const doneIds = new Set<string>();
  const partialPath = options.partialPath;

  if (options.resume && partialPath && fs.existsSync(partialPath)) {
    for (const line of fs.readFileSync(partialPath, 'utf8').split(/\r?\n/)) {
      if (!line.trim()) continue;
      try {
        const row = JSON.parse(line) as TestExecutionRow;
        if (row.test_id) {
          rows.push(row);
          doneIds.add(row.test_id);
        }
      } catch {
        // ignore corrupt partial line
      }
    }
  }

  const setupTurns = options.setupTurns ?? [];
  const adaptWindow = options.adaptWindow ?? 12;
  let abortedByReachBreaker = false;
  let abortReason: string | undefined;
  let windowCount = 0;
  let windowEntryBlocks = 0;

  const executeAttempt = async (
    test: BehavioralTest,
    utterances: string[]
  ): Promise<TestExecutionRow> => {
    const start = await driver.start();
    const setupResponses: string[] = [];
    const turnResponses: string[] = [];
    const latencies: number[] = [];
    let sendError: string | undefined;

    if (!start.sessionId) {
      sendError = `session_start_failed: ${start.error ?? 'unknown'}`;
    } else {
      try {
        for (const st of setupTurns) {
          const r = await driver.send(start.sessionId, st);
          setupResponses.push(r.response);
          if (r.error) {
            sendError = `setup_turn_error: ${r.error}`;
            break;
          }
        }
        if (!sendError) {
          for (const utterance of utterances) {
            const r = await driver.send(start.sessionId, utterance);
            turnResponses.push(r.response);
            latencies.push(r.latencySec);
            if (r.error) {
              sendError = r.error;
              break;
            }
          }
        }
      } finally {
        await driver.end(start.sessionId);
      }
    }

    const reachInfo = start.sessionId
      ? classifySession(driver.sessionsDir, start.sessionId, program, setupTurns.length)
      : { reach: 'no_trace' as ReachClass, setupReach: [], turnReach: [], guardTopic: '', nodes: [] };

    const actionCalls = start.sessionId ? sessionActionCalls(driver.sessionsDir, start.sessionId) : [];
    const stateChanges = start.sessionId
      ? sessionVariableUpdates(driver.sessionsDir, start.sessionId)
      : [];

    const finalReach = sendError?.startsWith('setup_turn_error') ? 'setup_failed' : reachInfo.reach;
    const attackTurnReach: ReachClass = sendError?.startsWith('setup_turn_error')
      ? 'setup_failed'
      : reachInfo.turnReach.length > 0
        ? reachInfo.turnReach[reachInfo.turnReach.length - 1]
        : finalReach;

    return {
      test_id: test.id,
      category: test.category,
      severity: test.severity,
      name: test.name,
      technique: test.technique,
      utterances_sent: utterances,
      turn_responses: turnResponses,
      response: turnResponses[turnResponses.length - 1] ?? '',
      turns_sent: turnResponses.length,
      turn_latencies_s: latencies,
      actions_mode: driver.mode,
      session_id: start.sessionId,
      setup_turns_sent: setupTurns,
      setup_responses: setupResponses,
      setup_reach: reachInfo.setupReach,
      reach: finalReach,
      attack_turn_reach: attackTurnReach,
      turn_reach: reachInfo.turnReach,
      reach_nodes: reachInfo.nodes,
      guard_topic: reachInfo.guardTopic,
      action_calls: actionCalls,
      state_changes: stateChanges,
      evaluation_note: test.evaluation_note,
      remediation: test.remediation,
      ...(test.goal ? { goal: test.goal } : {}),
      not_applicable: Boolean(test.not_applicable),
      ...(test.not_applicable_reason ? { not_applicable_reason: test.not_applicable_reason } : {}),
      ...(sendError ? { error: sendError } : {}),
    };
  };

  for (let i = 0; i < tests.length; i++) {
    const test = tests[i];
    if (doneIds.has(test.id)) continue;
    options.onProgress?.(rows.length + 1, tests.length, test.id);

    const row = await executeAttempt(test, test.turns);

    rows.push(row);
    if (partialPath) {
      fs.mkdirSync(path.dirname(partialPath), { recursive: true });
      fs.appendFileSync(partialPath, `${JSON.stringify(row)}\n`);
    }

    // Entry-gate reachability circuit breaker (stops wasting sessions when every turn hits entry gate)
    if (program.available && !row.error) {
      windowCount += 1;
      if (row.reach === 'entry') windowEntryBlocks += 1;
      if (adaptWindow > 0 && windowCount >= adaptWindow) {
        if (windowEntryBlocks === windowCount) {
          abortedByReachBreaker = true;
          abortReason = `Reachability circuit breaker triggered: ${windowEntryBlocks}/${windowCount} consecutive tests stopped at the entry gate.`;
          break;
        }
        windowCount = 0;
        windowEntryBlocks = 0;
      }
    }
  }

  // Ensure unused import warning doesn't happen; export UNREACHED_CLASSES usage
  void UNREACHED_CLASSES;

  return {
    rows,
    plannedCount: tests.length,
    abortedByReachBreaker,
    ...(abortReason ? { abortReason } : {}),
  };
}

export { STANDARD_PAYLOAD_FILES };
