/** Suggested fixes for changes where an ownership check is not enough, or is the wrong check. */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseFlowXmlGraph, auditFlowGraphs } from '../lib/auditors/flowAccess.js';
import { apexFix, flowFix } from '../lib/core/fixAdvice.js';
import { RULE_EXPLANATIONS } from '../lib/formatters/riskExplanation.js';

const USUAL = 'Check ownership.';
const FIELDS = /fixed list of objects and fields/;
const CANCEL = /status still allows cancelling.*confirmation/;
const APPROVE = /allowed to approve this.*did not submit it/;
const CONTACT = /one-time code to the contact details already on file/;
const ALL = [FIELDS, CANCEL, APPROVE, CONTACT];

const apex: Array<[string, string, RegExp | undefined]> = [
  ['any field on any record', `SObject rec = t.newSObject(r.recordId); rec.put(r.field, r.value); update rec;`, FIELDS],
  ['any field on one object', `Account a = [SELECT Id FROM Account WHERE Id = :r.id]; a.put(r.field, r.value); update a;`, FIELDS],
  ['one fixed field through put', `SObject rec = t.newSObject(r.recordId); rec.put('Nickname__c', r.value); update rec;`, undefined],
  ['a map of records', `Map<Id, Account> byId = new Map<Id, Account>(); byId.put(a.Id, a); update byId.values();`, undefined],
  ['cancel through a field', `Booking__c b = find(r.id); b.Status__c = 'Cancelled'; update b;`, CANCEL],
  ['cancel in a list', `List<Order> found = find(r.id); found[0].Status = 'Canceled'; update found;`, CANCEL],
  ['cancel with an Id', `update new Order(Id = r.orderId, Status = 'Cancelled');`, CANCEL],
  ['a result that says cancelled', `Result out = new Result(); out.status = 'Cancelled'; Order o = find(r.id); o.Note__c = r.note; update o;`, undefined],
  ['approve or reject', `if (r.decision != 'Approved' && r.decision != 'Rejected') return; Expense__c e = find(r.id); e.Status__c = r.decision; update e;`, APPROVE],
  ['approve', `for (Expense__c e : found) { e.Status__c = 'Approved'; } update found;`, APPROVE],
  ['a customer accepting a quote', `Quote q = find(r.id); q.Status = 'Approved'; update q;`, undefined],
  ['a status that is not an approval', `Case c = find(r.id); c.Status = r.status; update c;`, undefined],
  ['change an email address', `Contact c = find(r.id); c.Email = r.newEmail; update c;`, CONTACT],
  ['change a phone with an Id', `update new Contact(Id = r.id, MobilePhone = r.phone);`, CONTACT],
  ['a new contact', `insert new Contact(LastName = r.name, Email = r.email); update other;`, undefined],
  ['an email in the result', `Result out = new Result(); out.email = c.Email; update c;`, undefined],
  ['a lead email', `Lead l = find(r.id); l.Email = r.email; update l;`, undefined],
];

for (const [name, code, expected] of apex) {
  test(`Apex fix: ${name}`, () => {
    const fix = apexFix(code, USUAL, 'approve or change');
    assert.deepEqual(ALL.filter((a) => a.test(fix)), expected ? [expected] : []);
    // Ownership is the wrong check for an approval only
    assert.equal(fix.startsWith(USUAL), expected !== APPROVE);
  });
}

test('a status set by a rule keeps the ownership advice', () => {
  for (const [name, code] of [['start_return ReturnService', `Return__c x = find(r.id); x.Status__c = 'Approved'; update x;`], ['order_info OrderInfo', `for (Claim__c c : found) { c.Status__c = 'Approved'; } update found;`]]) {
    const fix = apexFix(code, USUAL, name);
    assert.ok(fix.startsWith(USUAL));
    assert.doesNotMatch(fix, /wrong test/);
  }
  const typed = `Order o = find(r.id); if (o.Status == 'Approved') { return; } o.Status = r.status; update o;`;
  assert.equal(apexFix(typed, USUAL, 'cancel_order OrderService'), USUAL);
});

const value = (v: string): string => `<value>${v.startsWith('{') ? `<elementReference>${v.slice(1, -1)}</elementReference>` : `<stringValue>${v}</stringValue>`}</value>`;
const direct = (object: string, field: string, v: string): string =>
  `<Flow><runInMode>SystemModeWithoutSharing</runInMode><recordUpdates><name>Change</name><inputAssignments><field>${field}</field>${value(v)}</inputAssignments><object>${object}</object></recordUpdates></Flow>`;
const viaRecord = (field: string, v: string): string =>
  `<Flow><assignments><name>Set</name><assignmentItems><assignToReference>rec.${field}</assignToReference>${value(v)}</assignmentItems></assignments><recordUpdates><name>Change</name><inputReference>rec</inputReference></recordUpdates></Flow>`;
const flows: Array<[string, string, RegExp | undefined]> = [
  ['cancel', direct('Order__c', 'Status__c', 'Cancelled'), CANCEL],
  ['cancel through a record variable', viaRecord('Status__c', 'Cancelled'), CANCEL],
  ['approve', direct('Expense__c', 'Status__c', 'Approved'), APPROVE],
  ['change an email address', direct('Contact', 'Email', '{newEmail}'), CONTACT],
  ['change a phone through a record variable', viaRecord('Phone', '{newPhone}'), CONTACT],
  ['another status', direct('Order__c', 'Status__c', 'On Hold'), undefined],
  ['a message about cancelling', direct('Order__c', 'Last_Message__c', 'Cancelled'), undefined],
];

for (const [name, xml, expected] of flows) {
  test(`Flow fix: ${name}`, () => {
    assert.deepEqual(ALL.filter((a) => a.test(flowFix(xml, USUAL, 'Approve_Or_Change'))), expected ? [expected] : []);
  });
}

test('an elevated Flow that cancels gets the completed fix, and only for its own change', () => {
  const xml = direct('Order__c', 'Status__c', 'Cancelled').replace(
    '</Flow>',
    `<recordUpdates><name>Note</name><inputAssignments><field>Note__c</field>${value('x')}</inputAssignments><object>Audit__c</object></recordUpdates></Flow>`
  );
  const { findings } = auditFlowGraphs([parseFlowXmlGraph(xml, 'Cancel.flow-meta.xml')]);
  const fixes = new Map(findings.map((f) => [f.metadata?.object, f.remediation]));
  assert.match(String(fixes.get('Order__c')), CANCEL);
  assert.match(String(fixes.get('Order__c')), /ownership equality filter/);
  assert.doesNotMatch(String(fixes.get('Audit__c')), CANCEL);
});

test('the new rules are explained, and general fixes go beyond ownership', () => {
  for (const rule of ['APR-001', 'APR-002', 'IDV-001', 'IDV-002']) assert.ok(RULE_EXPLANATIONS[rule]?.fixGuidance, rule);
  for (const rule of ['SBC-001', 'SBC-001b', 'SBC-002', 'AXJ-STATE-1', 'AXJ-F2', 'AXJ-F3']) assert.match(RULE_EXPLANATIONS[rule].fixGuidance, /fixed list of fields/);
});
