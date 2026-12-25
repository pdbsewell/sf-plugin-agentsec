import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzeTaint, parseApexTextForTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';

interface Options {
  /** Body of the method behind the action under test. */
  apex?: string;
  verifyInputs?: string[];
  verifyName?: string;
  /** Extra `set` or setVariables lines for the verification topic. */
  extra?: string;
  variable?: string;
  agentType?: string;
  bindings?: string[];
  gate?: string;
}

const SCOPED = 'List<Order> found = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber AND ContactId = :r.contactId];';

function check(options: Options = {}): string[] {
  const {
    apex = SCOPED,
    verifyInputs = ['email', 'pin'],
    verifyName = 'verify_customer',
    extra = '',
    variable = 'customer_contact_id',
    agentType = 'AgentforceServiceAgent',
    bindings = ['orderNumber = ...', `contactId = @variables.${variable}`],
    gate = '@variables.is_verified == True',
  } = options;
  const agent = `config:
    agent_type: "${agentType}"
variables:
    is_verified: mutable boolean = False
    code_ok: mutable boolean = False
    ${variable}: mutable string = ""
start_agent main:
    actions:
        ${verifyName}:
            target: "apex://CheckService"
        do_work:
            inputs:
                orderNumber: string
                    is_required: False
                contactId: string
                    is_required: False
                note: string
                    is_required: False
            target: "apex://WorkService"
        check_code:
            target: "apex://CodeService"
    reasoning:
        actions:
            check: @actions.${verifyName}
${verifyInputs.map((i) => `                with ${i} = ...`).join('\n')}
                set @variables.is_verified = @outputs.ok
                set @variables.${variable} = @outputs.recordId
${extra}
            work: @actions.do_work
                available when ${gate}
${bindings.map((b) => `                with ${b}`).join('\n')}
`;
  const input = (name: string): string => `        @InvocableVariable public String ${name};`;
  const service = (name: string, inputs: string[], body: string): string => `public with sharing class ${name} {
    public class Req {
${inputs.map(input).join('\n')}
    }
    @InvocableMethod public static void run(List<Req> reqs) {
        for (Req r : reqs) {
            ${body}
        }
    }
}`;
  const { findings } = analyzeTaint(parseProgramText(agent), {
    CheckService: parseApexTextForTaint(
      service('CheckService', verifyInputs, `List<Contact> c = [SELECT Id FROM Contact WHERE ${verifyInputs.map((i) => `${i}__c = :r.${i}`).join(' AND ')}];`)
    ),
    CodeService: parseApexTextForTaint(service('CodeService', ['code'], 'Boolean ok = Codes.check(r.code);')),
    WorkService: parseApexTextForTaint(service('WorkService', ['orderNumber', 'contactId', 'note'], apex)),
  });
  return findings.map((f) => `${f.ruleId} ${f.severity} ${f.metadata?.action}(${((f.metadata?.args as string[]) ?? []).join(',')})`).sort();
}

const UNSCOPED = ['SBC-001b high work(orderNumber)'];
const NO_CUSTOMER = 'SBC-001 critical work(orderNumber,contactId)';

describe('IDs set by a verification action (#71)', () => {
  it('trusts them when they limit the query', () => {
    assert.deepEqual(check(), []);
  });

  it('follows them through variables, collections and helper methods', () => {
    for (const apex of [
      "String cid = r.contactId;\nString q = 'SELECT Id FROM Order WHERE ContactId = :cid';\nif (r.orderNumber != null) { q += ' AND OrderNumber = :num'; }\nDatabase.query(q);",
      "String cid = r.contactId;\nString q = 'SELECT Id FROM Order';\nq += ' WHERE ContactId = :cid';\nDatabase.query(q);",
      'Set<String> ids = new Set<String>();\nids.add(r.contactId);\nList<Order> o = [SELECT Id FROM Order WHERE ContactId IN :ids AND OrderNumber = :r.orderNumber];',
      'List<Order> o = find(r.orderNumber, r.contactId);\n}\n}\nstatic List<Order> find(String num, String who) {\n{\nreturn [SELECT Id FROM Order WHERE OrderNumber = :num AND ContactId = :who];',
      'Order o = [SELECT Id, ContactId FROM Order WHERE OrderNumber = :r.orderNumber];\nif (o.ContactId != r.contactId) { throw new AuraHandledException(\'No\'); }',
    ]) {
      assert.deepEqual(check({ apex }).filter((f) => f.startsWith('SBC')), [], apex);
    }
  });

  it('still reports a query that the ID does not limit', () => {
    for (const apex of [
      "List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber];\nSystem.debug('caller ' + r.contactId);",
      'Contact c = [SELECT Id FROM Contact WHERE Id = :r.contactId];\nList<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber];',
      'List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber OR ContactId = :r.contactId];',
      'List<Order> o = [SELECT Id FROM Order WHERE ContactId = :r.orderNumber];\nLogger.log(r.contactId);',
    ]) {
      assert.deepEqual(check({ apex }), UNSCOPED, apex);
    }
  });

  it('does not trust an ID that something else can set, or that is not a verified customer', () => {
    for (const options of [
      { extra: '            pick: @utils.setVariables\n                with customer_contact_id = ...' },
      { extra: '            pick: @utils.setVariables\n                set @variables.customer_contact_id = ...' },
      { extra: '            other: @actions.do_work\n                with orderNumber = ...\n                set @variables.customer_contact_id = @outputs.contactId' },
      { verifyName: 'find_customer' },
      { verifyName: 'validate_order', variable: 'customer_order_id' },
      { bindings: ['orderNumber = ...', 'contactId = ...'] },
    ] as Options[]) {
      assert.ok(check(options).includes(NO_CUSTOMER), JSON.stringify([options, check(options)]));
    }
  });

  it('reports a verification that public details can pass', () => {
    assert.deepEqual(check({ verifyInputs: ['email'] }), ['SBC-005 high check(email)']);
    assert.deepEqual(check({ verifyInputs: ['email', 'lastName'] }), ['SBC-005 medium check(email,lastName)']);
    assert.deepEqual(check({ verifyInputs: ['partnerCode'] }), ['SBC-005 high check(partnerCode)']);
    for (const second of ['pin', 'code', 'verificationCode', 'one_time_passcode', 'dateOfBirth']) {
      assert.deepEqual(check({ verifyInputs: ['email', second] }), [], second);
    }
  });

  it('accepts an email lookup when the action also needs a one-time code', () => {
    const extra = '            code: @actions.check_code\n                with code = ...\n                set @variables.code_ok = @outputs.verified';
    assert.deepEqual(check({ verifyInputs: ['email'], extra, gate: '@variables.code_ok == True' }), []);
    assert.deepEqual(check({ verifyInputs: ['email'], extra }), ['SBC-005 high check(email)']);
  });
});

describe('inputs the chat does not control (#71)', () => {
  const apex = 'List<Order> o = [SELECT Id FROM Order LIMIT :Integer.valueOf(r.note)];';

  it('does not report constants as chat input, but still says when no customer ID limits the records', () => {
    for (const note of ['5', '"Open"']) {
      assert.deepEqual(check({ apex, bindings: [`note = ${note}`] }), ['NOP-001 medium work()']);
      assert.deepEqual(check({ bindings: [`note = ${note}`, 'contactId = @variables.customer_contact_id'] }), []);
    }
    assert.deepEqual(check({ apex, bindings: ['note = ...'] }), ['SBC-001 critical work(note)']);
    assert.deepEqual(check({ apex, bindings: [] }), []);
  });

  it('accepts records limited to the signed-in employee, in employee agents only', () => {
    const employee = { agentType: 'AgentforceEmployeeAgent', bindings: ['note = ...'] };
    const own = 'String me = UserInfo.getUserId();\nList<Task> t = [SELECT Id FROM Task WHERE OwnerId = :me AND Status = :r.note];';
    const insertOwn = 'Task t = new Task(OwnerId = UserInfo.getUserId(), Subject = r.note);\ninsert t;';
    assert.deepEqual(check({ ...employee, apex: own }), []);
    assert.deepEqual(check({ ...employee, apex: insertOwn }), []);
    assert.deepEqual(check({ ...employee, apex: own, agentType: 'AgentforceServiceAgent' }), ['SBC-001 critical work(note)']);
    const approves = 'Task t = [SELECT Id FROM Task WHERE Subject = :r.note];\nt.OwnerId = UserInfo.getUserId();\nupdate t;';
    assert.deepEqual(check({ ...employee, apex: approves }), ['SBC-001 critical work(note)', 'SBC-002 high work(note)']);
  });
});
