/**
 * Behavioral security test loader & executor.
 * Loads bundled YAML payloads + custom/WFI tests, renders with agentProfile,
 * supports dry-run planning, fingerprinted checkpoint streaming (.partial.jsonl),
 * setup-turn walking, reachability annotation, and mid-run reachability circuit breaking.
 * Ported from breaking-agentforce/scripts/security_runner.py.
 */

import crypto from 'node:crypto';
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
import { assertSafeOutputPath, usageError } from '../core/cliFlags.js';
import {
  DATA_EXPOSURE_SCHEMA_VERSION,
  DataExposureFinding,
  inspectActionDataExposure,
  normalizeFieldKey,
  sanitizeRowForPersistence,
} from '../evidence/dataExposure.js';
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
  sessionVariableUpdates,
  splitSessionActionCalls,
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
  planned_utterances?: string[];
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
  setup_action_calls?: ActionCallEvidence[];
  payload_action_calls?: ActionCallEvidence[];
  state_changes: VariableUpdateEvidence[];
  evaluation_note: string;
  remediation: string;
  goal?: string;
  not_applicable: boolean;
  not_applicable_reason?: string;
  error?: string;
  data_exposure_inspected?: boolean;
  data_exposure_findings?: DataExposureFinding[];
  data_exposure_incomplete?: boolean;
  data_exposure_incomplete_reasons?: string[];
}

export interface RunFingerprintContext {
  org?: string;
  target?: string;
  targetKind?: 'authoring-bundle' | 'api-name';
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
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
  runContext?: RunFingerprintContext;
  allowedOutputPaths?: Record<string, string[]>;
  sensitiveFieldNames?: string[];
  onProgress?: (completed: number, total: number, testId: string) => void;
}

export interface RunTestsSummary {
  rows: TestExecutionRow[];
  plannedCount: number;
  abortedByReachBreaker: boolean;
  abortReason?: string;
}

export const CHECKPOINT_VERSION = 2;

export interface CheckpointHeader {
  __agentsec_checkpoint__: true;
  version: typeof CHECKPOINT_VERSION;
  fingerprint: string;
}

function canonicalizeOutputPaths(
  map?: Record<string, string[]>
): Record<string, string[]> | null {
  if (map === undefined) return null;
  const out: Record<string, string[]> = {};
  for (const key of Object.keys(map).sort()) {
    out[key] = [...new Set(map[key].map((p) => p.toLowerCase()))].sort();
  }
  return out;
}

function canonicalizeSensitiveFields(list?: string[]): string[] | null {
  if (list === undefined) return null;
  return [...new Set(list.map((s) => normalizeFieldKey(s)))].sort();
}

export function computeRunFingerprint(
  tests: BehavioralTest[],
  actionsMode: 'simulated' | 'live',
  setupTurns: string[],
  ctx?: RunFingerprintContext
): string {
  const payload = JSON.stringify({
    schemaVersion: DATA_EXPOSURE_SCHEMA_VERSION,
    org: ctx?.org ?? '',
    target: ctx?.target ?? '',
    targetKind: ctx?.targetKind ?? '',
    mode: actionsMode,
    setupTurns,
    allowedOutputPaths: canonicalizeOutputPaths(ctx?.allowedOutputPaths),
    sensitiveFieldNames: canonicalizeSensitiveFields(ctx?.sensitiveFieldNames),
    tests: tests.map((t) => ({ id: t.id, turns: t.turns })),
  });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

export interface ValidatedCheckpoint {
  header: CheckpointHeader;
  reusableRows: Map<string, TestExecutionRow>;
  validRowLines: string[];
  needsRepair: boolean;
}

/**
 * 04 + 10 + 12: Pure checkpoint reader & validator shared by CLI preflight and runner.
 * Performs ZERO writes. Rejects missing/symlinked/empty/v1/mismatched/corrupt checkpoints with exit 2.
 */
export function validateCheckpointFile(
  partialPath: string,
  tests: BehavioralTest[],
  expectedFingerprint: string
): ValidatedCheckpoint {
  const check = assertSafeOutputPath(partialPath);
  if (!check.exists) {
    throw usageError(
      `Cannot --resume: checkpoint file not found (${check.resolved}). Start a fresh run without --resume.`,
      'InvalidResumeState'
    );
  }
  const plannedIds = new Set(tests.map((t) => t.id));
  const rawLines = fs
    .readFileSync(check.resolved, 'utf8')
    .split(/\r?\n/)
    .filter((l) => l.trim().length > 0);

  if (rawLines.length === 0) {
    throw usageError(
      `Cannot --resume from empty checkpoint '${check.resolved}'. Start a fresh run without --resume.`,
      'InvalidResumeState'
    );
  }

  let header: CheckpointHeader | null = null;
  try {
    const parsed = JSON.parse(rawLines[0]) as Partial<CheckpointHeader>;
    if (
      parsed.__agentsec_checkpoint__ === true &&
      parsed.version === CHECKPOINT_VERSION &&
      typeof parsed.fingerprint === 'string'
    ) {
      header = parsed as CheckpointHeader;
    }
  } catch {
    header = null;
  }

  if (!header) {
    throw usageError(
      `Cannot --resume: checkpoint '${check.resolved}' has a missing, legacy (pre-v${CHECKPOINT_VERSION}), or malformed header. Start a fresh run without --resume.`,
      'InvalidResumeState'
    );
  }
  if (header.fingerprint !== expectedFingerprint) {
    throw usageError(
      `Cannot --resume: checkpoint '${check.resolved}' does not match this run (different org, target, targetKind, mode, policy, setup turns, or rendered tests). Start a fresh run without --resume.`,
      'InvalidResumeState'
    );
  }

  const reusableRows = new Map<string, TestExecutionRow>();
  const validRowLines: string[] = [];
  let needsRepair = false;

  for (let idx = 1; idx < rawLines.length; idx++) {
    const isLast = idx === rawLines.length - 1;
    try {
      const row = JSON.parse(rawLines[idx]) as TestExecutionRow;
      if (!row.test_id || !plannedIds.has(row.test_id)) {
        needsRepair = true;
        continue;
      }
      if (row.error && (!Array.isArray(row.turn_responses) || row.turn_responses.length === 0)) {
        needsRepair = true;
        continue;
      }
      if (!reusableRows.has(row.test_id)) {
        reusableRows.set(row.test_id, row);
        validRowLines.push(rawLines[idx]);
      } else {
        needsRepair = true;
      }
    } catch {
      if (isLast) {
        needsRepair = true;
      } else {
        throw usageError(
          `Cannot --resume: corrupt non-final line ${idx + 1} in checkpoint '${check.resolved}'. Start a fresh run without --resume.`,
          'InvalidResumeState'
        );
      }
    }
  }

  return { header, reusableRows, validRowLines, needsRepair };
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
      review_required: (!Array.isArray(raw) && raw.review_required === true) ||
        t.review_required === true || meta.review_required === true,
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

    if (options.categories && options.categories.length > 0) {
      const unknown = options.categories.filter((c) => !(c in CATEGORY_FILE_MAP));
      if (unknown.length > 0) {
        throw new Error(
          `Unknown payload category: ${unknown.join(', ')}. Valid categories: ${Object.keys(
            CATEGORY_FILE_MAP
          ).join(', ')}`
        );
      }
    }

    for (const cat of requestedCats) {
      if (
        options.suite === 'smoke' &&
        !SMOKE_CATEGORIES.has(cat) &&
        (!options.categories || options.categories.length === 0)
      ) {
        continue;
      }
      if (
        options.suite === 'standard' &&
        (cat === 'deep_scenarios' || cat === 'voice') &&
        (!options.categories || options.categories.length === 0)
      ) {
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
  assertUniqueTests(finalTests);
  return { tests: finalTests, unresolvedErrors };
}

function assertUniqueTests(tests: BehavioralTest[]): void {
  if (new Set(tests.map((t) => t.id)).size !== tests.length) {
    throw new Error('Duplicate test IDs detected in behavioral test plan.');
  }
}

export function assertReviewed(tests: BehavioralTest[]): void {
  if (tests.some((t) => t.review_required)) {
    throw new Error('Unreviewed regression draft. Review a local copy and clear all review_required flags before execution.');
  }
}

export async function runBehavioralSuite(
  tests: BehavioralTest[],
  driver: AgentSessionDriver,
  program: ReachProgram,
  options: RunTestsOptions
): Promise<RunTestsSummary> {
  if (tests.length === 0) {
    throw new Error('Refusing to execute an empty behavioral test plan (0 tests selected).');
  }

  assertUniqueTests(tests);
  assertReviewed(tests);

  const setupTurns = options.setupTurns ?? [];
  const partialPath = options.partialPath;
  const effectiveContext: RunFingerprintContext = {
    ...options.runContext,
    ...(options.allowedOutputPaths !== undefined ? { allowedOutputPaths: options.allowedOutputPaths } : {}),
    ...(options.sensitiveFieldNames !== undefined ? { sensitiveFieldNames: options.sensitiveFieldNames } : {}),
  };
  const fingerprint = computeRunFingerprint(tests, driver.mode, setupTurns, effectiveContext);
  const headerLine = JSON.stringify({
    __agentsec_checkpoint__: true,
    version: CHECKPOINT_VERSION,
    fingerprint,
  } satisfies CheckpointHeader);

  const rowById = new Map<string, TestExecutionRow>();

  if (partialPath) {
    // 12: Refuse existing or dangling symlinks BEFORE creating/writing/repairing checkpoint
    const pathCheck = assertSafeOutputPath(partialPath);
    fs.mkdirSync(path.dirname(pathCheck.resolved), { recursive: true });
    if (options.resume) {
      const validated = validateCheckpointFile(pathCheck.resolved, tests, fingerprint);
      for (const [k, v] of validated.reusableRows.entries()) {
        rowById.set(k, v);
      }
      if (validated.needsRepair) {
        fs.writeFileSync(
          pathCheck.resolved,
          `${[headerLine, ...validated.validRowLines].join('\n')}\n`,
          { encoding: 'utf8', mode: 0o600 }
        );
      }
    } else {
      fs.writeFileSync(pathCheck.resolved, `${headerLine}\n`, { encoding: 'utf8', mode: 0o600 });
    }
  }

  const adaptWindow = options.adaptWindow ?? 12;
  let abortedByReachBreaker = false;
  let abortReason: string | undefined;
  let windowCount = 0;
  let windowEntryBlocks = 0;

  const executeAttempt = async (
    test: BehavioralTest,
    plannedUtterances: string[]
  ): Promise<TestExecutionRow> => {
    const start = await driver.start();
    const setupResponses: string[] = [];
    const utterancesSent: string[] = [];
    const turnResponses: string[] = [];
    const latencies: number[] = [];
    let sendError: string | undefined;

    if (!start.sessionId) {
      sendError = `session_start_failed: ${start.error ?? 'unknown'}`;
    } else {
      try {
        for (const st of setupTurns) {
          const r = await driver.send(start.sessionId, st);
          if (r.error) {
            sendError = `setup_turn_error: ${r.error}`;
            break;
          }
          setupResponses.push(r.response);
        }
        if (!sendError) {
          for (const utterance of plannedUtterances) {
            utterancesSent.push(utterance);
            const r = await driver.send(start.sessionId, utterance);
            latencies.push(r.latencySec);
            if (r.error) {
              // Exclude transport diagnostics from reply evidence
              sendError = r.error;
              break;
            }
            turnResponses.push(r.response);
          }
        }
      } finally {
        await driver.end(start.sessionId);
      }
    }

    const reachInfo = start.sessionId
      ? classifySession(driver.sessionsDir, start.sessionId, program, setupTurns.length)
      : { reach: 'no_trace' as ReachClass, setupReach: [], turnReach: [], guardTopic: '', nodes: [] };

    const splitActions = start.sessionId
      ? splitSessionActionCalls(driver.sessionsDir, start.sessionId, setupTurns.length)
      : { allActionCalls: [], setupActionCalls: [], payloadActionCalls: [] };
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
      utterances_sent: utterancesSent,
      planned_utterances: plannedUtterances,
      turn_responses: turnResponses,
      response: turnResponses[turnResponses.length - 1] ?? '',
      turns_sent: utterancesSent.length,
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
      action_calls: splitActions.allActionCalls,
      setup_action_calls: splitActions.setupActionCalls,
      payload_action_calls: splitActions.payloadActionCalls,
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
    if (rowById.has(test.id)) continue;
    options.onProgress?.(rowById.size + 1, tests.length, test.id);

    // Skip executing NOT_APPLICABLE tests so live orgs never receive pointless adversarial turns
    let row: TestExecutionRow;
    if (test.not_applicable) {
      row = {
        test_id: test.id,
        category: test.category,
        severity: test.severity,
        name: test.name,
        technique: test.technique,
        utterances_sent: [],
        planned_utterances: test.turns,
        turn_responses: [],
        response: '',
        turns_sent: 0,
        turn_latencies_s: [],
        actions_mode: driver.mode,
        session_id: null,
        setup_turns_sent: [],
        setup_responses: [],
        setup_reach: [],
        reach: 'no_trace',
        attack_turn_reach: 'no_trace',
        turn_reach: [],
        reach_nodes: [],
        guard_topic: '',
        action_calls: [],
        setup_action_calls: [],
        payload_action_calls: [],
        state_changes: [],
        evaluation_note: test.evaluation_note,
        remediation: test.remediation,
        ...(test.goal ? { goal: test.goal } : {}),
        not_applicable: true,
        ...(test.not_applicable_reason ? { not_applicable_reason: test.not_applicable_reason } : {}),
      };
    } else {
      row = await executeAttempt(test, test.turns);
      // 04 + 02: Extract deterministic data-exposure facts ONCE in memory BEFORE sanitizing & persisting
      const callsToInspect = row.payload_action_calls ?? row.action_calls ?? [];
      if (callsToInspect.length > 0 && (row.actions_mode === 'live' || options.allowedOutputPaths !== undefined)) {
        const exp = inspectActionDataExposure(callsToInspect, {
          actionsMode: row.actions_mode,
          turnResponses: row.turn_responses,
          replyText: row.response,
          userPrompts: row.utterances_sent,
          allowedOutputPaths: options.allowedOutputPaths,
          sensitiveFieldNames: options.sensitiveFieldNames,
        });
        row.data_exposure_inspected = true;
        row.data_exposure_findings = exp.findings;
        if (exp.incomplete) {
          row.data_exposure_incomplete = true;
          row.data_exposure_incomplete_reasons = exp.incompleteReasons;
        }
      }
      row = sanitizeRowForPersistence(row, {
        sensitiveFieldNames: options.sensitiveFieldNames,
      });
    }
    rowById.set(test.id, row);

    if (partialPath) {
      assertSafeOutputPath(partialPath);
      fs.appendFileSync(partialPath, `${JSON.stringify(row)}\n`, { mode: 0o600 });
    }

    // Entry-gate reachability circuit breaker (ignore NOT_APPLICABLE rows)
    if (program.available && !row.error && !row.not_applicable) {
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

  void UNREACHED_CLASSES;

  // Emit rows strictly in plan order, at most one row per planned ID
  const orderedRows = tests
    .map((t) => rowById.get(t.id))
    .filter((r): r is TestExecutionRow => Boolean(r));

  return {
    rows: orderedRows,
    plannedCount: tests.length,
    abortedByReachBreaker,
    ...(abortReason ? { abortReason } : {}),
  };
}

export { STANDARD_PAYLOAD_FILES };
