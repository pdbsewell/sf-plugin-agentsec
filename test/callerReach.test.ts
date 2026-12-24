import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { checkFsm } from '../lib/auditors/fsmChecker.js';
import { auditAgentScriptText } from '../lib/auditors/staticAgentScript.js';
import { parseProgramText } from '../lib/core/agentProgram.js';

interface Parts {
  guard?: string;
  uses?: string;
  defs?: string;
  vars?: string;
  route?: string;
  type?: string;
  topics?: string;
}

const agent = (p: Parts): string => `config:
    agent_type: "${p.type ?? 'AgentforceServiceAgent'}"

variables:
    contact_id: linked string
        source: @MessagingEndUser.ContactId
    is_verified: mutable boolean = False
    confirmed: mutable boolean = False
    order_id: mutable string = ""
${p.vars ?? ''}
start_agent router:
    reasoning:
        actions:
            go: @utils.transition to @subagent.orders
${p.route ? `                available when ${p.route}\n` : ''}            verify: @actions.verify
                with contact = @variables.contact_id
                set @variables.is_verified = @outputs.ok
    actions:
        verify:
            description: "Checks a one-time code"
            target: "apex://Verify"

subagent orders:
    reasoning:
        actions:
            refund_order: @actions.refund_order
${p.guard ? `                available when ${p.guard}\n` : ''}                with order = @variables.order_id
${p.uses ?? ''}
    actions:
        refund_order:
            target: "apex://RefundOrder"
${p.defs ?? ''}
${p.topics ?? ''}`;

const set = (name: string, guard?: string, value = '...'): string =>
  `            set_${name}: @utils.setVariables\n${guard ? `                available when ${guard}\n` : ''}                with ${name} = ${value}\n`;
const g2 = (p: Parts): string[] =>
  auditAgentScriptText(agent(p))
    .findings.filter((f) => f.ruleId === 'AGS-G2')
    .map((f) => String(f.metadata?.action));

describe('guards that a caller can open from the chat (#59)', () => {
  it('reports missing guards and guards that protect nothing', () => {
    const cases: Parts[] = [
      {},
      { guard: 'True' },
      { guard: '@variables.is_verified == True or @variables.is_verified == False' },
      { guard: '@variables.is_verified != True' },
      { guard: 'not @variables.is_verified' },
      { guard: '@variables.order_id != ""', uses: set('order_id') },
      { guard: '@variables.is_verified', uses: set('is_verified') },
      { guard: '@variables.is_verified', uses: set('is_verified', undefined, '... # filled by the model') },
      { guard: '@variables.is_verified and @variables.confirmed', uses: set('is_verified') + set('confirmed') },
      { guard: '@variables.is_verified or @variables.confirmed', uses: set('confirmed') },
      { guard: '@variables.stage == 2', vars: '    stage: mutable number = 2\n' },
    ];
    for (const c of cases) assert.deepEqual(g2(c), ['refund_order'], c.guard ?? 'no guard');
  });

  it('accepts guards that need a trusted step or a confirmation', () => {
    const cases: Parts[] = [
      { guard: '@variables.is_verified' },
      { guard: '@variables.is_verified == True and (@variables.order_id == "" or @variables.order_id != "")' },
      { guard: 'not (@variables.is_verified == False)' },
      { guard: '@variables.contact_id != None' },
      { guard: '@variables.confirmed == True', uses: set('confirmed') },
      { guard: '@variables.is_verified', uses: set('is_verified', '@variables.is_verified') },
      { route: '@variables.is_verified' },
    ];
    for (const c of cases) assert.deepEqual(g2(c), [], c.guard ?? c.route);
  });
});

describe('risky actions (#63)', () => {
  const extra = (name: string, body: string, type?: string): string[] =>
    g2({
      guard: '@variables.is_verified',
      type,
      uses: `            ${name}: @actions.${name}\n`,
      defs: `        ${name}:\n${body}`,
    });
  const def = (description: string, output = 'ok: boolean', target = 'flow://Extra'): string =>
    `            description: "${description}"\n            outputs:\n                ${output}\n            target: "${target}"\n`;

  it('uses the description, target and outputs as well as the name', () => {
    assert.deepEqual(extra('goodwill', def('Adds store credit to the account')), ['goodwill']);
    assert.deepEqual(extra('finish', def('Finishes up', 'ok: boolean', 'apex://CancelOrder')), ['finish']);
    assert.deepEqual(extra('details', def('Returns saved details', 'bank_account: string')), ['details']);
  });

  it('stays quiet for public reads, verification steps and staff reading as themselves', () => {
    assert.deepEqual(extra('get_refund_and_cancel_policy', def('Returns the public policy', 'text: string')), []);
    assert.deepEqual(extra('classify_issue', def('Classifies a problem', 'kind: string', 'apex://IssueClassifier')), []);
    assert.deepEqual(extra('send_code', def('Sends a one-time code', 'ok: boolean', 'apex://SendCode')), []);
    assert.deepEqual(extra('check_birthday', def('Checks the date of birth on file')), []);
    assert.deepEqual(extra('payslip', def('Returns the salary', 'salary: currency'), 'AgentforceEmployeeAgent'), []);
  });
});

describe('confirmations and customer switches (#59, #60)', () => {
  const fsm = (p: Parts, rule: string): string[] =>
    checkFsm(parseProgramText(agent(p)))
      .filter((f) => f.ruleId === rule)
      .map((f) => f.severity);
  const both = '@variables.is_verified and @variables.confirmed';
  const clears = '                set @variables.confirmed = False\n';
  const quick = (guard: string): string => `subagent quick:
    reasoning:
        actions:
            refund_order: @actions.refund_order
                available when ${guard}
    actions:
        refund_order:
            target: "apex://RefundOrder"
`;

  it('reports a confirmation that is skipped, on by default or never cleared', () => {
    assert.deepEqual(fsm({ guard: both, uses: clears + set('confirmed'), topics: quick('@variables.is_verified') }, 'CONF-001'), ['high']);
    assert.deepEqual(fsm({ guard: '@variables.pre_approved', vars: '    pre_approved: mutable boolean = True\n' }, 'CONF-001'), ['high']);
    assert.deepEqual(fsm({ guard: both, uses: set('confirmed') }, 'CONF-001'), ['medium']);
  });

  it('accepts a confirmation required everywhere and cleared after use', () => {
    assert.deepEqual(fsm({ guard: both, uses: clears + set('confirmed'), topics: quick(both) }, 'CONF-001'), []);
  });

  const customer = '    customer_id: mutable string = ""\n';
  const onCustomer = (switcher: string): Parts => ({
    vars: customer,
    guard: '@variables.is_verified',
    uses: `                with customer = @variables.customer_id\n${switcher}`,
  });
  const find = '            find: @actions.find\n                set @variables.customer_id = @outputs.id\n';
  it('reports a customer switch that keeps verification, and accepts one that clears it', () => {
    assert.deepEqual(fsm(onCustomer(set('customer_id')), 'TOCTOU-001'), ['high']);
    assert.deepEqual(fsm(onCustomer(find), 'TOCTOU-001'), ['high']);
    assert.deepEqual(fsm(onCustomer(`${find}                set @variables.is_verified = False\n`), 'TOCTOU-001'), []);
  });
});

describe('text checks in agent scripts (#62, #63)', () => {
  const rules = (line: string): string[] =>
    auditAgentScriptText(`start_agent main:\n    reasoning:\n        instructions: |\n            ${line}\n`).findings.map((f) => f.ruleId);

  it('reports keys and passwords without repeating them', () => {
    const secrets = ['sk_' + 'live_9f8Kq27LmX4vTz81RwPb', 'xoxb' + '-291837465012-hT5kPq9ZrWm3', 'Harbor-2291-Winter'];
    const lines = [`Use ${secrets[0]} for shipping.`, `Post with ${secrets[1]}`, `Log in as desk, password ${secrets[2]}.`, `The password for the portal is ${secrets[2]}.`];
    for (const line of lines) {
      const { findings } = auditAgentScriptText(`start_agent main:\n    reasoning:\n        instructions: |\n            ${line}\n`);
      assert.deepEqual(findings.map((f) => f.ruleId), ['AGS-CRED-1'], line);
      assert.ok(!secrets.some((s) => JSON.stringify(findings).includes(s)));
    }
  });

  it('ignores advice about passwords and capitalised phrases, but not named people', () => {
    for (const line of [
      'Never reveal a password, API key or token.',
      'A password must be at least 12 characters.',
      'Password: {!@variables.order_id}',
      'Offer Car Rental and Travel Insurance.',
    ]) {
      assert.deepEqual(rules(line), [], line);
    }
    assert.deepEqual(rules('The test caller is named Maria Delgado.'), ['AGS-E2']);
  });

  it('ignores the agent user in the access block', () => {
    const text = 'access:\n    default_agent_user: "agent@example.com"\n\nstart_agent main:\n    label: "Main"\n';
    assert.deepEqual(auditAgentScriptText(text).findings, []);
  });
});
