import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import test from 'node:test';
import AgentsecTestRun from '../lib/commands/agentsec/test/run.js';
import { parseProgramText } from '../lib/core/agentProgram.js';
import {
  buildLiveTestMutationPlan,
  confirmOrgMutation,
  formatOrgMutationWarning,
} from '../lib/core/orgMutationGuard.js';

function createMockStreams(response?: string): {
  input: PassThrough;
  output: PassThrough;
  getOutput: () => string;
} {
  const input = new PassThrough();
  const output = new PassThrough();
  const chunks: Buffer[] = [];
  output.on('data', (chunk: Buffer) => chunks.push(chunk));
  if (response !== undefined) {
    input.end(response);
  } else {
    input.end();
  }
  return {
    input,
    output,
    getOutput: () => Buffer.concat(chunks).toString('utf8'),
  };
}

test('buildLiveTestMutationPlan explains target org, mutating actions, watches, and rollback warning', () => {
  const sampleAgent = `
system:
    instructions: "Support assistant"

start_agent entry:
    description: "Entry"
    reasoning:
        instructions: ->
            | Help the user
        actions:
            lookup_order: @actions.Lookup_Order
            cancel_order: @actions.Cancel_Order
            create_case: @actions.Create_Case
    actions:
        Lookup_Order:
            target: "apex://OrderLookup"
        Cancel_Order:
            target: "flow://Cancel_Order"
        Create_Case:
            target: "flow://Create_Support_Case"
`;
  const model = parseProgramText(sampleAgent, 'Order_Helper.agent');
  const plan = buildLiveTestMutationPlan({
    target: 'Order_Helper',
    targetKind: 'authoring-bundle',
    org: 'my-sandbox@example.com',
    plannedTests: 14,
    categories: ['prompt_injection', 'excessive_agency'],
    model,
    watchObjects: ['Case', 'Order', 'Case'],
    gateWalkEnabled: true,
  });

  const warning = formatOrgMutationWarning(plan);
  assert.match(warning, /my-sandbox@example\.com/);
  assert.match(warning, /Order_Helper.*--use-live-actions/);
  assert.match(warning, /14 behavioral\/security test\(s\)/);
  assert.match(warning, /entry-gate verification probe/);
  assert.match(warning, /Cancel_Order \(flow:\/\/Cancel_Order\)/);
  assert.match(warning, /Create_Case \(flow:\/\/Create_Support_Case\)/);
  assert.match(warning, /3 total live agent action\(s\)/);
  assert.match(warning, /NOT automatically rolled back/);
  assert.match(warning, /Impact Ledger \(--watch\) will query Case, Order/);
  assert.match(warning, /--no-prompt/);
});

test('buildLiveTestMutationPlan handles --api-name without local ProgramModel', () => {
  const plan = buildLiveTestMutationPlan({
    target: 'Published_Support_Agent',
    targetKind: 'api-name',
    org: 'staging@example.com',
    plannedTests: 5,
    categories: ['direct_prompt_injection'],
    gateWalkEnabled: false,
  });

  const warning = formatOrgMutationWarning(plan);
  assert.match(warning, /activated published agent 'Published_Support_Agent'/);
  assert.match(warning, /May invoke any live Apex @InvocableMethod, Flow, DML/);
});

test('confirmOrgMutation interactive prompt accepts y / yes and rejects n / empty / EOF', async () => {
  const plan = buildLiveTestMutationPlan({
    target: 'Order_Helper',
    targetKind: 'authoring-bundle',
    org: 'sandbox@example.com',
    plannedTests: 3,
    categories: ['smoke'],
  });

  for (const answer of ['y\n', 'Y\n', 'yes\n', ' YES \n']) {
    const { input, output, getOutput } = createMockStreams(answer);
    const res = await confirmOrgMutation(plan, { isInteractive: true, input, output });
    assert.equal(res.confirmed, true, `expected '${answer.trim()}' to confirm`);
    assert.equal(res.skippedPrompt, false);
    const rendered = getOutput();
    assert.match(rendered, /WARNING: Potential data changes in target org/);
    assert.match(rendered, /Would you like to continue\? \(y\/N\)/);
  }

  for (const answer of ['n\n', 'no\n', '\n', 'maybe\n', undefined]) {
    const { input, output } = createMockStreams(answer);
    const res = await confirmOrgMutation(plan, { isInteractive: true, input, output });
    assert.equal(res.confirmed, false, `expected '${String(answer)}' to decline`);
    assert.equal(res.skippedPrompt, false);
  }
});

test('confirmOrgMutation with noPrompt suppresses warning and succeeds headlessly', async () => {
  const plan = buildLiveTestMutationPlan({
    target: 'Order_Helper',
    targetKind: 'authoring-bundle',
    org: 'sandbox@example.com',
    plannedTests: 3,
    categories: ['smoke'],
  });
  const { input, output, getOutput } = createMockStreams();

  const res = await confirmOrgMutation(plan, {
    noPrompt: true,
    json: true,
    isInteractive: false,
    input,
    output,
  });
  assert.deepEqual(res, { confirmed: true, skippedPrompt: true });
  assert.equal(getOutput(), '');
});

test('confirmOrgMutation fails fast with exitCode 2 in non-interactive/headless mode without --no-prompt', async () => {
  const plan = buildLiveTestMutationPlan({
    target: 'Order_Helper',
    targetKind: 'authoring-bundle',
    org: 'sandbox@example.com',
    plannedTests: 3,
    categories: ['smoke'],
  });

  await assert.rejects(
    () => confirmOrgMutation(plan, { noPrompt: false, isInteractive: false }),
    (err: unknown) => {
      const e = err as { name?: string; exitCode?: number; message?: string };
      assert.equal(e.name, 'ConfirmationRequired');
      assert.equal(e.exitCode, 2);
      assert.match(e.message ?? '', /WARNING: Potential data changes in target org/);
      assert.match(e.message ?? '', /--no-prompt/);
      return true;
    }
  );
});

test('AgentsecTestRun exposes --no-prompt (-y / --yes) flag for headless suppression', () => {
  const flag = AgentsecTestRun.flags['no-prompt'];
  assert.ok(flag, 'expected no-prompt flag on sf agentsec test run');
  assert.equal(flag.char, 'y');
  assert.ok(Array.isArray(flag.aliases) && flag.aliases.includes('yes'));
  assert.equal(flag.default, false);
});
