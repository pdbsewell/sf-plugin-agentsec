/**
 * Regression tests for coverage and discovery claims found wrong on the first real-org run (issues 37, 38, 39).
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runLiveMonitorScan, runOfflineMonitorScan } from '../lib/monitor/pipeline.js';
import { toMonitorHtmlReport } from '../lib/monitor/reports.js';
import { discoverOrgMonitorCapabilities, type MonitorConnection } from '../lib/monitor/sources/liveReader.js';

type Row = Record<string, unknown>;

const SINCE = '2026-12-18T09:00:00.000Z';
const UNTIL = '2026-12-18T12:00:00.000Z';
const at = (minute: number): string => `2026-12-18T10:${String(minute).padStart(2, '0')}:00.000Z`;

const turn = (id: string, minute: number): Row => ({
  ssot__Id__c: id,
  ssot__AiAgentSessionId__c: 'S1',
  ssot__AiAgentInteractionType__c: 'TURN',
  ssot__StartTimestamp__c: at(minute),
});
const message = (id: string, interaction: string, type: string, time?: string): Row => ({
  ssot__Id__c: id,
  ssot__AiAgentSessionId__c: 'S1',
  ssot__AiAgentInteractionId__c: interaction,
  ssot__AiAgentInteractionMessageType__c: type,
  ssot__ContentText__c: 'Hello',
  ssot__MessageSentTimestamp__c: time,
});
const step = (id: string, interaction: string, type: string, minute = 6, output?: string): Row => ({
  ssot__Id__c: id,
  ssot__AiAgentInteractionId__c: interaction,
  ssot__AiAgentInteractionStepType__c: type,
  ssot__Name__c: 'GetStatus',
  ssot__StartTimestamp__c: at(minute),
  ssot__OutputValueText__c: output,
});

interface Trace {
  interactions: Row[];
  messages: Row[];
  steps: Row[];
}

const GREETING: Trace = {
  interactions: [turn('I1', 1), turn('I2', 5)],
  messages: [
    message('M1', 'I1', 'Output', at(1)),
    message('M2', 'I2', 'Input', at(5)),
    message('M3', 'I2', 'Output', at(7)),
  ],
  steps: [step('ST1', 'I2', 'ACTION_STEP', 6, '{"status":"ok"}')],
};

/** Applies the step type filter and LIMIT, so a probe only ever sees rows it asked for. */
function traceConn(trace: Trace): MonitorConnection {
  return {
    getApiVersion: () => '68.0',
    async query<T>(soql: string) {
      let records: Row[] = [];
      if (soql.includes('FROM DataSpace')) records = [{ DataSpaceApiName: 'default', Status: 'ACTIVE' }];
      else if (soql.includes('FROM ssot__AiAgentSession__dlm')) {
        records = [{ ssot__Id__c: 'S1', ssot__StartTimestamp__c: at(1), ssot__AiAgentChannelType__c: 'API' }];
      } else if (soql.includes('FROM ssot__AiAgentInteraction__dlm')) records = trace.interactions;
      else if (soql.includes('FROM ssot__AiAgentInteractionMessage__dlm')) records = trace.messages;
      else if (soql.includes('FROM ssot__AiAgentInteractionStep__dlm')) {
        const filter = /StepType__c (?:IN|=) (.+?)(?: LIMIT|$)/.exec(soql)?.[1];
        records = trace.steps.filter(
          (s) => !filter || filter.includes(`'${String(s.ssot__AiAgentInteractionStepType__c)}'`)
        );
      }
      const limit = /LIMIT (\d+)/.exec(soql)?.[1];
      return { records: records.slice(0, limit ? Number(limit) : undefined) as T[], done: true };
    },
    async queryMore<T>() {
      return { records: [] as T[], done: true };
    },
    sobject: () => ({ describe: async () => ({ fields: [{ name: 'Id' }] }) }),
    request: async () => '' as never,
  };
}

const scan = (trace: Trace, since = SINCE) =>
  runLiveMonitorScan({
    connection: traceConn(trace),
    orgScope: 'org@example.com',
    since,
    until: UNTIL,
    sources: ['traces'],
  });

const hasStepGap = (r: Awaited<ReturnType<typeof scan>>): boolean =>
  r.coverage.incompleteReasons.some((x) => x.includes('zero recorded execution steps'));

test('an opening agent greeting without steps is not a coverage gap', async () => {
  const res = await scan(GREETING);
  assert.deepEqual(res.coverage.incompleteReasons, []);
  assert.equal(res.coverage.complete, true);
});

test('turns without steps stay a gap unless they are provably the opening greeting', async () => {
  const [greet, ask, answer] = GREETING.messages;
  const cases: Record<string, Trace> = {
    'user message without steps': { ...GREETING, steps: [] },
    'opening turn that includes a user message': {
      ...GREETING,
      messages: [greet, message('M4', 'I1', 'Input', at(2)), ask, answer],
    },
    'opening turn with no messages': { ...GREETING, messages: [ask, answer] },
    'later agent-only turn': {
      ...GREETING,
      interactions: [...GREETING.interactions, turn('I3', 9)],
      messages: [...GREETING.messages, message('M5', 'I3', 'Output', at(9))],
    },
    'message of unknown direction': { ...GREETING, messages: [message('M1', 'I1', 'Other', at(1)), ask, answer] },
    'untimestamped message, so order is unproven': {
      ...GREETING,
      messages: [greet, message('M2', 'I2', 'Input'), answer],
    },
    'two turns tied for first': {
      ...GREETING,
      messages: [greet, message('M2', 'I2', 'Input', at(1)), answer],
    },
  };
  for (const [name, trace] of Object.entries(cases)) {
    assert.equal(hasStepGap(await scan(trace)), true, name);
  }
});

test('an agent-only turn that is merely first in the scan window is still a gap', async () => {
  const trace: Trace = {
    interactions: [turn('I1', 1), turn('I2', 5), turn('I3', 9)],
    messages: [
      message('M1', 'I1', 'Output', at(1)),
      message('M2', 'I2', 'Input', at(5)),
      message('M3', 'I3', 'Output', at(9)),
    ],
    steps: [step('ST1', 'I2', 'LLM_STEP')],
  };
  assert.equal(hasStepGap(await scan(trace, at(8))), true);
});

test('live scan counts recognized unevaluated steps and reports unrecognized ones as a gap', async () => {
  const known = ['CLASSIFIER_STEP', 'TRANSITION_STEP', 'RELATED_AGENT_STEP', 'TOPIC_STEP', 'TOPIC_STEP'];
  const steps = [...GREETING.steps, ...known.map((t, i) => step(`K${i}`, 'I2', t))];

  const counted = await scan({ ...GREETING, steps });
  assert.equal(counted.coverage.complete, true);
  assert.deepEqual(counted.coverage.sources[0].unevaluatedStepTypes, {
    CLASSIFIER_STEP: 1,
    TRANSITION_STEP: 1,
    RELATED_AGENT_STEP: 1,
    TOPIC_STEP: 2,
  });
  assert.match(toMonitorHtmlReport(counted), /not used by any rule: .*TOPIC_STEP<\/code> \(2\)/);

  const raw = 'jane.doe@example.com';
  const unknown = await scan({ ...GREETING, steps: [...steps, step('U1', 'I2', raw)] });
  assert.equal(unknown.coverage.complete, false);
  assert.ok(unknown.coverage.incompleteReasons.some((r) => r.includes('1 execution step(s) of an unrecognized type')));
  assert.equal(JSON.stringify(unknown).toLowerCase().includes(raw), false, 'raw step type must never be written out');
});

test('offline scan reports unrecognized step types too', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-steps-'));
  try {
    const input = path.join(dir, 'traces.json');
    const steps = [...GREETING.steps, step('K1', 'I2', 'TOPIC_STEP'), step('U1', 'I2', 'NEW_STEP')];
    fs.writeFileSync(input, JSON.stringify({ sessions: [{ ssot__Id__c: 'S1' }], ...GREETING, steps }));
    const cov = runOfflineMonitorScan({ inputPath: input }).coverage;
    const traces = cov.sources.find((s) => s.source === 'traces');
    assert.deepEqual(traces?.unevaluatedStepTypes, { TOPIC_STEP: 1 });
    assert.equal(traces?.unrecognizedSteps, 1);
    assert.ok(cov.incompleteReasons.some((r) => r.includes('unrecognized type')));
    assert.ok(!cov.incompleteReasons.some((r) => r.includes('zero recorded execution steps')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('discovery credits only the step evidence it observed', async () => {
  const discover = async (steps: Row[]) => {
    const rep = await discoverOrgMonitorCapabilities(traceConn({ ...GREETING, steps }), 'org@example.com');
    return { evidence: rep.capabilities[0].availableEvidence, unlocked: rep.unlockedRules };
  };
  const base = ['session_metadata', 'messages'];

  const llm = await discover([step('A', 'I2', 'LLM_STEP')]);
  assert.deepEqual(llm.evidence, [...base, 'llm_steps']);
  assert.ok(!llm.unlocked.includes('RT-EXPOSURE-001'));
  assert.ok(!llm.unlocked.includes('RT-RETRY-001'));

  const noOutput = await discover([step('A', 'I2', 'ACTION_STEP')]);
  assert.deepEqual(noOutput.evidence, [...base, 'action_steps']);
  assert.ok(noOutput.unlocked.includes('RT-RETRY-001'));
  assert.ok(!noOutput.unlocked.includes('RT-EXPOSURE-001'));

  const later = await discover([step('A', 'I2', 'ACTION_STEP'), step('B', 'I2', 'ACTION_STEP', 7, '{"ok":true}')]);
  assert.ok(later.unlocked.includes('RT-EXPOSURE-001'), 'an output on any sampled action is enough');

  const others = await discover([step('A', 'I2', 'TRUST_GUARDRAILS_STEP'), step('B', 'I2', 'VARIABLE_UPDATE_STEP')]);
  assert.deepEqual(others.evidence, [...base, 'guardrails', 'variable_updates']);
});
