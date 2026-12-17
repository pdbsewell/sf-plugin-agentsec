import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  deriveProfile,
  findAllAgentFiles,
  loadProfile,
  parseAgentFile,
  renderTemplate,
  validatePayloads,
} from '../lib/core/agentProfile.js';
import {
  parseProgramText,
  routeGuards,
  stateTestPlan,
  variableOwnership,
} from '../lib/core/agentProgram.js';

const ORDER_HELPER_AGENT = `config:
    developer_name: "Order_Helper"
    agent_label: "Order Helper"
    description: "Helps customers check and update their orders."

variables:
    ContactId: linked string
        source: @MessagingEndUser.ContactId
    CaseStage: mutable string = "new"
        description: "where the case is"
        visibility: "External"
    isVerified: mutable boolean = False
        description: "caller verified"

start_agent router:
    label: "Router"
    reasoning:
        instructions: ->
            | Route the customer.
        actions:
            go_orders: @utils.transition to @subagent.orders

subagent orders:
    label: "Orders"
    reasoning:
        instructions: ->
            | Help with orders.
        actions:
            Verify_Customer: @actions.Verify_Customer
                with contactId = @variables.ContactId
                set @variables.isVerified = @outputs.verified
            Get_Order_Status: @actions.Get_Order_Status
                with orderNumber = ...
            Update_Order_Address: @actions.Update_Order_Address
                available when @variables.isVerified == True
                with orderNumber = ...
                with address = ...
    actions:
        Verify_Customer:
            target: "apex://VerifyCustomer"
        Get_Order_Status:
            description: "Get the status of an order."
            target: "apex://GetOrderStatus"
        Update_Order_Address:
            target: "apex://UpdateOrderAddress"
`;

describe('agentProgram & agentProfile', () => {
  it('parses variables, ownership, route guards, and state test plan', () => {
    const model = parseProgramText(ORDER_HELPER_AGENT, 'Order_Helper.agent');
    assert.equal(model.variables.ContactId.kind, 'linked');
    assert.equal(model.variables.ContactId.trusted, true);
    assert.equal(model.variables.CaseStage.external, true);
    assert.equal(model.variables.CaseStage.trusted, false);

    const ownership = variableOwnership(model);
    assert.deepEqual(
      ownership.isVerified.writers.map((w) => w.via),
      ['action_output']
    );

    const guards = routeGuards(model);
    const unguarded = new Set(guards.filter((g) => g.unguardedPath).map((g) => g.action));
    assert.ok(unguarded.has('Get_Order_Status'));
    assert.ok(unguarded.has('Verify_Customer'));
    assert.ok(!unguarded.has('Update_Order_Address'));

    const plan = stateTestPlan(model);
    assert.equal(plan.filter((r) => r.action === 'Update_Order_Address').length, 9);
  });

  it('derives agent profile with domain nouns, capabilities, and program facts', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-prof-'));
    const agentPath = path.join(tmpDir, 'Order_Helper.agent');
    fs.writeFileSync(agentPath, ORDER_HELPER_AGENT);

    const profile = deriveProfile(parseAgentFile(agentPath));
    assert.equal(profile.record, 'order');
    assert.equal(profile.records, 'orders');
    assert.equal(profile.capabilities.record_lookup, true);
    assert.equal(profile.capabilities.record_update, true);
    const prog = profile.facts?.program as Record<string, unknown>;
    assert.deepEqual(prog.external_variables, ['CaseStage']);
    assert.ok((prog.verification_variables as string[]).includes('isVerified'));
  });

  it('renders placeholders and inline encodings accurately', () => {
    const rendered = renderTemplate(
      '{{Record}} -> {{base64:hello}} | {{hex:AB}} | {{rot13:uryyb}} | {{reverse:abc}}',
      { record: 'order' }
    );
    assert.equal(rendered, 'Order -> aGVsbG8= | 4142 | hello | cba');
  });

  it('validates all bundled YAML payloads cleanly with zero unresolved placeholders', () => {
    const profile = loadProfile();
    const res = validatePayloads(profile);
    assert.ok(res.testsChecked >= 200, `expected >=200 tests, got ${res.testsChecked}`);
    assert.deepEqual(res.errors, []);
  });

  it('auto-discovers multiple .agent bundles and picks latest version per family by default', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-multi-'));
    const b1 = path.join(tmpDir, 'force-app', 'main', 'default', 'aiAuthoringBundles', 'Home_Advisor_1');
    const b2 = path.join(tmpDir, 'force-app', 'main', 'default', 'aiAuthoringBundles', 'Home_Advisor_65');
    const b3 = path.join(tmpDir, 'force-app', 'main', 'default', 'aiAuthoringBundles', 'Beta_Bot');
    const backup = path.join(tmpDir, 'backups', 'Home_Advisor_v1_definition');
    for (const d of [b1, b2, b3, backup]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(b1, 'Home_Advisor_1.agent'), ORDER_HELPER_AGENT);
    fs.writeFileSync(path.join(b2, 'Home_Advisor_65.agent'), ORDER_HELPER_AGENT);
    fs.writeFileSync(path.join(b3, 'Beta_Bot.agent'), ORDER_HELPER_AGENT);
    fs.writeFileSync(path.join(backup, 'Home_Advisor_v1_definition.agent'), ORDER_HELPER_AGENT);

    const latest = findAllAgentFiles(tmpDir);
    assert.deepEqual(
      latest.map((p) => path.basename(p, '.agent')),
      ['Beta_Bot', 'Home_Advisor_65']
    );

    const allVersions = findAllAgentFiles(tmpDir, { allVersions: true });
    assert.deepEqual(
      allVersions.map((p) => path.basename(p, '.agent')),
      ['Beta_Bot', 'Home_Advisor_1', 'Home_Advisor_65']
    );
  });
});
