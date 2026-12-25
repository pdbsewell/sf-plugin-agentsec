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
  /** Body of the verification method, instead of a lookup by every input. */
  verifyApex?: string;
  /** `with` lines for the verification call, instead of chat input for every one. */
  verifyBindings?: string[];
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
    verifyApex = `List<Contact> c = [SELECT Id FROM Contact WHERE ${verifyInputs.map((i) => `${i}__c = :r.${i}`).join(' AND ')}];`,
    verifyBindings = verifyInputs.map((i) => `${i} = ...`),
  } = options;
  const agent = `config:
    agent_type: "${agentType}"
variables:
    is_verified: mutable boolean = False
    code_ok: mutable boolean = False
    session_id: linked string
        source: @MessagingSession.Id
    user_contact_id: linked string
        source: @MessagingEndUser.ContactId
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
${verifyBindings.map((b) => `                with ${b}`).join('\n')}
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
      service('CheckService', verifyInputs, verifyApex)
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
      'Contact me = [SELECT Id FROM Contact WHERE Id = :r.contactId];\nList<Case> k = [SELECT Id FROM Case WHERE ContactId = :me.Id AND CaseNumber = :r.orderNumber];',
      'List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber AND (ContactId = :r.contactId) WITH USER_MODE ORDER BY CreatedDate LIMIT 1];\nRecordType t = [SELECT Id FROM RecordType WHERE Name = :r.note];',
      'List<Order> o = [SELECT Id, ContactId FROM Order WHERE OrderNumber = :r.orderNumber];\nif (o.isEmpty() || o[0].ContactId != r.contactId) { Result x = new Result(); continue; }',
      'List<Item__c> i = [SELECT Id FROM Item__c WHERE Order__c IN (SELECT Id FROM Order WHERE ContactId = :r.contactId)];',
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

  it('still reports a check that does not protect the record', () => {
    const open = 'Order o = [SELECT Id, ContactId, Status FROM Order WHERE OrderNumber = :r.orderNumber];\n';
    for (const after of [
      'Boolean vip = r.contactId == Label.VIP;',
      'if (o.ContactId == o.Account.PrimaryContact__c) { use(r.contactId); }',
      'Case k = [SELECT Id, ContactId FROM Case WHERE Id = :r.note];\nif (k.ContactId != r.contactId) { throw new X(); }',
      "if (o.ContactId != r.contactId) { Logger.log('mismatch'); }",
      "if (r.note != null) { if (o.ContactId != r.contactId) { throw new X(); } }",
      "if (o.ContactId != r.contactId && r.note == null) { throw new X(); }",
    ]) {
      assert.deepEqual(check({ apex: open + after }), UNSCOPED, after);
    }
    const late = `${open}o.Status = 'Cancelled';\nupdate o;\nif (o.ContactId != r.contactId) { throw new X(); }`;
    assert.deepEqual(check({ apex: late }), [...UNSCOPED, 'SBC-002 high work(orderNumber)']);
  });

  it('still reports filters that do not limit the records to the customer', () => {
    const limited = 'List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber AND ContactId = :r.contactId];\n';
    for (const apex of [
      'List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber AND ContactId != :r.contactId];',
      'List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :r.orderNumber ORDER BY ContactId];\nuse(r.contactId);',
      `${limited}List<Order> all1 = [SELECT Id, Total FROM Order LIMIT 50];`,
      `${limited}List<Order> all1 = [SELECT Id FROM Order WHERE Status = 'Open'];`,
    ]) {
      assert.deepEqual(check({ apex }), UNSCOPED, apex);
    }
    const sometimes = "String cid = r.contactId;\nString q = 'SELECT Id FROM Order WHERE OrderNumber = :num';\nif (cid != null) { q += ' AND ContactId = :cid'; }\nDatabase.query(q);";
    assert.ok(check({ apex: sometimes }).includes(UNSCOPED[0]));
  });

  it('reports a class that reaches other records when the call passes only the verified ID', () => {
    const bindings = ['contactId = @variables.customer_contact_id'];
    const profile = 'Contact c = [SELECT Id FROM Contact WHERE Id = :r.contactId];';
    assert.deepEqual(check({ bindings, apex: profile }), []);
    assert.deepEqual(check({ bindings, apex: `${profile}\nRecordType t = [SELECT Id FROM RecordType LIMIT 1];` }), []);
    assert.deepEqual(check({ bindings, apex: `${profile}\nList<Order> o = [SELECT Id, Total FROM Order];` }), ['SBC-001b high work()']);
    assert.deepEqual(check({ bindings, apex: `${profile}\nupdate new Order(Id = Label.Default_Order);` }), ['SBC-001b high work()']);
  });

  it('follows one-line loops and conditions like blocks', () => {
    const ids = 'List<String> ids = r.orderNumber.split(\',\');\nContact c = [SELECT Id FROM Contact WHERE Id = :r.contactId];\n';
    const expected = [...UNSCOPED, 'SBC-002 high work(orderNumber)'];
    for (const change of [
      'for (String i : ids) update new Order(Id = i);',
      'for (String i : ids) { update new Order(Id = i); }',
      'for (String i : ids) if (i != null) delete new Order(Id = i);',
      'if (ids.isEmpty()) return; else update new Order(Id = ids[0]);',
    ]) {
      assert.deepEqual(check({ apex: ids + change }), expected, change);
    }
    const own = `${SCOPED}\nfor (Order o : found) o.Status = 'Cancelled';\nfor (Order o : found) update o;`;
    assert.deepEqual(check({ apex: own }), ['SBC-002 medium work(orderNumber)']);
  });

  it('still reports a change to a record that the chat chose', () => {
    const profile = 'Contact c = [SELECT Id FROM Contact WHERE Id = :r.contactId];\n';
    const expected = [...UNSCOPED, 'SBC-002 high work(orderNumber)'];
    for (const apex of [
      `${profile}Order o = new Order(Id = r.orderNumber, Status = 'Cancelled');\nupdate o;`,
      `${profile}Order o = new Order();\no.Id = r.orderNumber;\nupdate o;`,
      `${profile}delete new Order(Id = r.orderNumber);`,
      'Order o = new Order(Id = r.orderNumber, LastContact__c = r.contactId);\nDatabase.update(o, false);',
    ]) {
      assert.deepEqual(check({ apex }), expected, apex);
    }
    for (const apex of [
      'Contact c = new Contact(Id = r.contactId, Description = r.orderNumber);\nupdate c;',
      `${SCOPED}\nfor (Order o : found) { o.Status = 'Cancelled'; }\nupdate as user found;`,
      'Case c = new Case(ContactId = r.contactId, Subject = r.orderNumber);\ninsert c;\nc = [SELECT Id FROM Case WHERE Id = :c.Id];',
    ]) {
      assert.deepEqual(check({ apex }).filter((f) => !f.includes('SBC-002 medium')), [], apex);
    }
  });

  it('does not trust an ID that something else can set, or that is not a verified customer', () => {
    for (const options of [
      { extra: '            pick: @utils.setVariables\n                with customer_contact_id = ...' },
      { extra: '            pick: @utils.setVariables\n                set @variables.customer_contact_id = ...' },
      { extra: '            other: @actions.do_work\n                with orderNumber = ...\n                set @variables.customer_contact_id = @outputs.contactId' },
      { verifyName: 'find_customer' },
      { verifyName: 'validate_order', variable: 'customer_order_id' },
      { verifyName: 'validate_address' },
      { verifyName: 'find_customer', variable: 'unverified_contact_id', bindings: ['orderNumber = ...', 'contactId = @variables.unverified_contact_id'] },
      { bindings: ['orderNumber = ...', 'contactId = ...'] },
    ] as Options[]) {
      assert.ok(check(options).includes(NO_CUSTOMER), JSON.stringify([options, check(options)]));
    }
  });

  it('reports a verification that public details can pass', () => {
    assert.deepEqual(check({ verifyInputs: ['email'] }), ['SBC-005 high check(email)']);
    assert.deepEqual(check({ verifyInputs: ['email', 'lastName'] }), ['SBC-005 high check(email,lastName)']);
    assert.deepEqual(check({ verifyInputs: ['partnerCode'] }), ['SBC-005 high check(partnerCode)']);
    for (const second of ['pin', 'code', 'verificationCode', 'one_time_passcode', 'dateOfBirth']) {
      assert.deepEqual(check({ verifyInputs: ['email', second] }), [], second);
    }
  });

  it('does not count a session ID, a birth date alone or an unchecked PIN as proof', () => {
    assert.deepEqual(check({ verifyInputs: ['dateOfBirth'] }), ['SBC-005 high check(dateOfBirth)']);
    const withLinked = (name: string): Options => ({ verifyInputs: ['email', 'linkedId'], verifyBindings: ['email = ...', `linkedId = @variables.${name}`] });
    assert.deepEqual(check(withLinked('session_id')), ['SBC-005 high check(email)']);
    assert.deepEqual(check(withLinked('user_contact_id')), []);
    const lookup = 'Contact c = [SELECT Id, Pin__c FROM Contact WHERE Email = :r.email];\n';
    for (const unchecked of ['if (r.pin.length() < 4) { return; }', 'if (String.isBlank(r.pin)) { return; }', "Logger.log('pin ' + r.pin);"]) {
      assert.deepEqual(check({ verifyApex: lookup + unchecked }), ['SBC-005 high check(email,pin)'], unchecked);
    }
    for (const checked of ['if (c.Pin__c != r.pin) { return; }', 'Boolean ok = c.Pin__c.equals(r.pin);', 'Boolean ok = Codes.check(c.Id, r.pin);']) {
      assert.deepEqual(check({ verifyApex: lookup + checked }), [], checked);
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
      assert.deepEqual(check({ apex, bindings: [`note = ${note}`] }), ['NOP-001 high work()']);
      assert.deepEqual(check({ bindings: [`note = ${note}`, 'contactId = @variables.customer_contact_id'] }), []);
    }
    assert.deepEqual(check({ apex, bindings: ['note = ...'] }), ['SBC-001 critical work(note)']);
    assert.deepEqual(check({ apex, bindings: [] }), ['NOP-001 high work()']);
    const stores = 'List<Store__c> s = [SELECT Name, Hours__c FROM Store__c LIMIT 50];';
    assert.deepEqual(check({ apex: stores, bindings: [] }), ['NOP-001 medium work()']);
  });

  it('accepts records limited to the signed-in employee, in employee agents only', () => {
    const employee = { agentType: 'AgentforceEmployeeAgent', bindings: ['note = ...'] };
    const own = 'String me = UserInfo.getUserId();\nList<Task> t = [SELECT Id FROM Task WHERE OwnerId = :me AND Status = :r.note];';
    const insertOwn = 'Task t = new Task(OwnerId = UserInfo.getUserId(), Subject = r.note);\ninsert t;';
    assert.deepEqual(check({ ...employee, apex: own }), []);
    assert.deepEqual(check({ ...employee, apex: insertOwn }), ['SBC-002 medium work(note)']);
    const forOthers = 'Timesheet__c t = new Timesheet__c(Employee__c = r.note, SubmittedBy__c = UserInfo.getUserId());\ninsert t;';
    assert.deepEqual(check({ ...employee, apex: forOthers }), ['SBC-002 medium work(note)']);
    assert.deepEqual(check({ ...employee, apex: own, agentType: 'AgentforceServiceAgent' }), ['SBC-001 critical work(note)']);
    const approves = 'Task t = [SELECT Id FROM Task WHERE Subject = :r.note];\nt.OwnerId = UserInfo.getUserId();\nupdate t;';
    assert.deepEqual(check({ ...employee, apex: approves }), ['SBC-001 critical work(note)', 'SBC-002 high work(note)']);
    const me = 'User me = [SELECT Id, CompanyName FROM User WHERE Id = :UserInfo.getUserId()];\n';
    const typedId = `${me}Expense__c e = new Expense__c(Id = r.note, ApprovedBy__c = me.Id);\nupdate e;`;
    assert.deepEqual(check({ ...employee, apex: typedId }), ['SBC-001 critical work(note)', 'SBC-002 high work(note)']);
    for (const others of [
      `${me}List<User> u = [SELECT Id, Salary__c FROM User WHERE CompanyName = :me.CompanyName AND Name = :r.note];`,
      'List<Task> t = [SELECT Id FROM Task WHERE Subject = :r.note AND OwnerId != :UserInfo.getUserId()];',
    ]) {
      assert.deepEqual(check({ ...employee, apex: others }), ['SBC-001 critical work(note)'], others);
    }
  });
});
