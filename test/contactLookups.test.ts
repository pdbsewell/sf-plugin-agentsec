import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { auditCustomerText } from '../lib/auditors/customerText.js';
import { analyzeTaint, loadApexForTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';
import { loadTextSources, TextSources } from '../lib/core/textSources.js';
import { agentOf, apex, field, flow, template, topic } from './fixtures/customer-text-cases.ts';

type Action = Parameters<typeof topic>[1][number];
type Files = Record<string, string>;

const READ_CASE: Action = { name: 'get_case', target: 'apex://CaseReader', outputs: ['summary: string'] };
const CASE_FILES = apex('CaseReader', ['String summary'], 'o.summary = [SELECT Description FROM Case WHERE Id = :r.recordId].Description;');
const LINKED = ['recordId = @variables.contact_id'];

function audit(actions: Action[], files: Files, employee = false, edit = (agent: string): string => agent): ReturnType<typeof auditCustomerText> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-contact-'));
  try {
    for (const [name, content] of Object.entries({ ...CASE_FILES, ...files })) {
      fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
      fs.writeFileSync(path.join(dir, name), content);
    }
    const program = parseProgramText(edit(agentOf(topic('desk', actions, 'start_agent'), employee)));
    return auditCustomerText(program, new TextSources(loadTextSources(dir)), analyzeTaint(program, loadApexForTaint(dir)).edges);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const severities = (r: ReturnType<typeof auditCustomerText>): string[] => r.findings.map((f) => f.severity);

/** A second action next to one that reads case text. */
function expectLookup(name: string, expected: 'medium' | 'none', action: Partial<Action>, files: Files, edit?: (agent: string) => string): void {
  it(`${expected}: ${name}`, () => {
    const result = audit([READ_CASE, { name: 'get_details', target: 'apex://Details', outputs: ['result: string'], ...action }], files, false, edit);
    assert.deepEqual(severities(result), expected === 'none' ? [] : [expected], JSON.stringify(result, null, 1));
  });
}

const details = (body: string, extra = ''): Files => apex('Details', ['String result'], body, extra);
const byId = (fields: string, returned: string, object = 'Contact'): Files =>
  details(`${object} c = [SELECT ${fields} FROM ${object} WHERE Id = :r.recordId]; o.result = ${returned};`);
const lookup = (filters: string, fields: string[], object = 'Contact', name = 'Get_It', more = ''): string =>
  `<recordLookups><name>${name}</name><object>${object}</object>${filters}${fields.map((f) => `<queriedFields>${f}</queriedFields>`).join('')}${more}</recordLookups>`;
const equals = (name: string, reference: string): string =>
  `<filters><field>${name}</field><operator>EqualTo</operator><value><elementReference>${reference}</elementReference></value></filters>`;
const output = (reference: string): string =>
  `<variables><name>result</name><dataType>String</dataType><isInput>false</isInput><isOutput>true</isOutput></variables>
<assignments><name>Set</name><assignmentItems><assignToReference>result</assignToReference><operator>Assign</operator><value><elementReference>${reference}</elementReference></value></assignmentItems></assignments>`;
const OTHER_INPUT = '<variables><name>orderNumber</name><dataType>String</dataType><isInput>true</isInput><isOutput>false</isOutput></variables>';
const FLOW = { target: 'flow://Details' };
/** Also gives the action an order number from the chat. */
const withOrder = (agent: string): string => {
  const at = agent.indexOf('get_details:');
  return agent.slice(0, at) + agent.slice(at).replace('        recordId: string\n', '        recordId: string\n                orderNumber: string\n').replace('    with recordId = @variables.contact_id', '    with recordId = @variables.contact_id\n                with orderNumber = ...');
};
const ORDER_CLASS = (body: string): Files => {
  const [[name, code]] = Object.entries(details(body));
  return { [name]: code.replace('public String recordId; }', 'public String recordId; @InvocableVariable public String orderNumber; }') };
};

describe('Contact details of anyone, next to customer text (#97)', () => {
  expectLookup('email by an ID from the chat', 'medium', {}, byId('Email', 'c.Email'));
  expectLookup('mobile of a lead', 'medium', {}, byId('MobilePhone', 'c.MobilePhone', 'Lead'));
  expectLookup('street of a person account', 'medium', {}, byId('BillingStreet', 'c.BillingStreet', 'Account'));
  expectLookup('contact of a case', 'medium', {}, byId('Contact.Email', 'c.Contact.Email', 'Case'));
  expectLookup('contact on an order', 'medium', {}, byId('BillToContact.Phone', 'c.BillToContact.Phone', 'Order'));
  expectLookup('phone typed into a web case', 'medium', {}, byId('SuppliedPhone', 'c.SuppliedPhone', 'Case'));
  expectLookup('custom guest object', 'medium', {}, byId('Email__c', 'c.Email__c', 'Guest__c'));
  expectLookup('person named in the field', 'medium', {}, byId('Guest_Phone__c', 'c.Guest_Phone__c', 'Booking__c'));
  expectLookup('phone found by email', 'medium', {}, details('Contact c = [SELECT Email, Phone FROM Contact WHERE Email = :r.recordId]; o.result = c.Email + c.Phone;'));
  expectLookup('search', 'medium', {}, details('List<List<SObject>> f = [FIND :r.recordId IN ALL FIELDS RETURNING Contact(Id, Email)]; o.result = ((Contact) f[0][0]).Email;'));
  expectLookup('through another class', 'medium', {}, {
    ...details('o.result = People.emailOf(r.recordId);'),
    'classes/People.cls': 'public with sharing class People { public static String emailOf(String i) { return [SELECT Email FROM Contact WHERE Id = :i].Email; } }',
  });
  expectLookup('linked ID passed but not used for the contact', 'medium', { bind: LINKED }, ORDER_CLASS('Contact me = [SELECT Id FROM Contact WHERE Id = :r.recordId]; Order x = [SELECT BillToContact.Email FROM Order WHERE OrderNumber = :r.orderNumber]; o.result = x.BillToContact.Email;'), withOrder);
  expectLookup('Flow by an ID from the chat', 'medium', FLOW, flow('Details', lookup(equals('Id', 'recordId'), ['Email']) + output('Get_It.Email')));
  expectLookup('Flow with the linked ID in an either-or filter', 'medium', { ...FLOW, bind: LINKED }, flow('Details', OTHER_INPUT + lookup(`<filterLogic>or</filterLogic>${equals('Id', 'recordId')}${equals('Order_Number__c', 'orderNumber')}`, ['Email']) + output('Get_It.Email')), withOrder);
  expectLookup('Flow without filters', 'medium', { ...FLOW, bind: LINKED }, flow('Details', lookup('', ['Email']) + output('Get_It.Email')));
  expectLookup('prompt template', 'medium', { target: 'generatePromptResponse://Details', outputs: ['promptResponse: string'] }, template('Details', 'Write to {!$Input:Person.Email}', '<inputs><apiName>Person</apiName><definition>SOBJECT://Contact</definition><referenceName>Input:Person</referenceName></inputs>'));
  expectLookup('missing class whose names say so', 'medium', { name: 'get_contact', outputs: ['email: string'] }, {});
  expectLookup('hidden output shown through a variable', 'medium', { outputs: ['result: string|filter_from_agent: True'], set: ['@variables.kept = @outputs.result'] }, byId('Email', 'c.Email'), (a) => a.replace('instructions: |\n            Help the person with their request.', 'instructions: ->\n            | Reply to {!@variables.kept}.'));

  // From the review of the first version
  const ORDER = 'Order x = [SELECT Buyer_Login__c FROM Order WHERE OrderNumber = :r.recordId];';
  expectLookup('found by an email that an order gave', 'medium', {}, details(`${ORDER} String e = x.Buyer_Login__c; Contact c = [SELECT Email FROM Contact WHERE Email = :e]; o.result = c.Email;`));
  expectLookup('found by an email that a Flow read from an order', 'medium', FLOW, flow('Details', lookup(equals('OrderNumber', 'recordId'), ['Buyer_Login__c'], 'Order', 'Get_Order') + lookup(equals('Email', 'Get_Order.Buyer_Login__c'), ['Email']) + output('Get_It.Email')));
  expectLookup('colleagues of someone found by email', 'medium', {}, details('List<String> all = new List<String>(); for (Contact c : [SELECT Email FROM Contact WHERE AccountId IN (SELECT AccountId FROM Contact WHERE Email = :r.recordId)]) all.add(c.Email); o.result = String.join(all, \',\');'));
  expectLookup('found by an email that an earlier action kept from the model', 'medium', { bind: ['recordId = @variables.kept'] }, details('Contact c = [SELECT Email FROM Contact WHERE Email = :r.recordId]; o.result = c.Email;'), (a) => a.replace(/^( +)(get_case: @actions\.get_case\n +with [^\n]+\n)/m, '$1$2$1    set @variables.kept = @outputs.summary\n'));
  for (const [object, name] of [['Contact', 'npe01__HomeEmail__c'], ['hosp__Guest__c', 'hosp__Mobile_Phone__c'], ['Account', 'Home_Email__pc'], ['Patient__c', 'Email_1__c'], ['Contact', 'Email2__c'], ['Contact', 'Phone_2__c'], ['Contact', 'Email_Secondary__c']]) {
    expectLookup(`${object}.${name}`, 'medium', {}, byId(name, `c.${name}`, object));
  }
  // The later of a person word and a place word decides
  for (const [object, name, expected] of [
    ['Hotel_Guest__c', 'Email__c', 'medium'], ['Clinic_Patient__c', 'Phone__c', 'medium'], ['Site_Visitor__c', 'Email__c', 'medium'], ['Program_Member__c', 'Email__c', 'medium'],
    ['Care_Plan_Member__c', 'Email__c', 'medium'], ['Full_Time_Student__c', 'Phone__c', 'medium'], ['Case', 'Service_Contact_Email__c', 'medium'], ['Visit__c', 'Site_Contact_Phone__c', 'medium'],
    ['Patient_Clinic__c', 'Phone__c', 'none'], ['Member_Program__c', 'Email__c', 'none'], ['Visit__c', 'Contact_Center_Phone__c', 'none'], ['Contact', 'Branch_Phone__c', 'none'],
  ] as const) {
    expectLookup(`${object}.${name}`, expected, {}, byId(name, `c.${name}`, object));
  }
  expectLookup('email in a set made from the chat', 'none', {}, details('Set<String> e = new Set<String>{ r.recordId.trim() }; Contact c = [SELECT Name, Email FROM Contact WHERE Email IN :e]; o.result = c.Email;'));
  expectLookup('phone typed into a Flow', 'none', FLOW, flow('Details', lookup(equals('Phone', 'recordId'), ['Phone']) + output('Get_It.Phone')));
  expectLookup('carrier phone on a lead time', 'none', {}, byId('Carrier_Phone__c', 'c.Carrier_Phone__c', 'Lead_Time__c'));

  it('keeps the coverage gap of a lookup that also runs something unreadable', () => {
    const missing = '<actionCalls><name>E</name><actionName>Gone</actionName><actionType>apex</actionType></actionCalls>';
    const inFlow = audit([READ_CASE, { name: 'get_details', target: 'flow://Details', outputs: ['result: string'] }], flow('Details', lookup(equals('Id', 'recordId'), ['Email']) + output('Get_It.Email') + missing));
    const outside = audit([READ_CASE, { name: 'customer_tool', target: 'mcpTool://crm.op17', outputs: ['phone: string'] }], {});
    for (const r of [inFlow, outside]) {
      assert.deepEqual(severities(r), ['medium']);
      assert.ok(r.gaps.some((g) => /could not be read/.test(g.reason)), JSON.stringify(r.gaps));
    }
  });

  expectLookup('own record by the linked ID', 'none', { bind: LINKED }, byId('Email, Phone', 'c.Email + c.Phone'));
  expectLookup('own record in a Flow', 'none', { ...FLOW, bind: LINKED }, flow('Details', lookup(equals('Id', 'recordId'), ['Email']) + output('Get_It.Email')));
  expectLookup('own record in a Flow that also takes an order number', 'none', { ...FLOW, bind: LINKED }, flow('Details', OTHER_INPUT + lookup(equals('Id', 'recordId'), ['Email']) + lookup(equals('OrderNumber', 'orderNumber'), ['Status'], 'Order', 'Get_Order') + output('Get_It.Email')), withOrder);
  expectLookup('contact of a record that is limited to the customer', 'none', { ...FLOW, bind: LINKED }, flow('Details', OTHER_INPUT + lookup(equals('ContactId', 'recordId') + equals('CaseNumber', 'orderNumber'), ['ContactId'], 'Case', 'Get_Case') + lookup(equals('Id', 'Get_Case.ContactId'), ['Email']) + output('Get_It.Email')), withOrder);
  expectLookup('own email next to an order found by number', 'none', { bind: LINKED }, ORDER_CLASS('Contact c = [SELECT Email FROM Contact WHERE Id = :r.recordId]; Order x = [SELECT Status FROM Order WHERE OrderNumber = :r.orderNumber]; o.result = c.Email + x.Status;'), withOrder);
  expectLookup('name only', 'none', {}, byId('Name, Email', 'c.Name'));
  expectLookup('whether there is an email', 'none', {}, byId('Email', `c.Email == null ? 'no' : 'yes'`));
  expectLookup('the email that was asked for', 'none', {}, details('Contact c = [SELECT Name, Email FROM Contact WHERE Email = :r.recordId]; o.result = c.Name + c.Email;'));
  expectLookup('store address', 'none', {}, byId('Address__c, Phone__c', 'c.Address__c + c.Phone__c', 'Store__c'));
  expectLookup('contact center phone', 'none', {}, byId('Phone__c', 'c.Phone__c', 'Contact_Center__c'));
  expectLookup('employee who owns the case', 'none', {}, byId('Owner.Email', 'c.Owner.Email', 'Case'));
  expectLookup('email preference', 'none', {}, { ...byId('Prefers_Email__c', 'String.valueOf(c.Prefers_Email__c)'), ...field('Contact', 'Prefers_Email__c', 'Checkbox') });
  expectLookup('output kept from the model', 'none', { outputs: ['result: string|filter_from_agent: True'] }, byId('Email', 'c.Email'));
  expectLookup('confirmed by Salesforce', 'none', { confirm: true }, byId('Email', 'c.Email'));
  expectLookup('identity check', 'none', { name: 'verify_customer' }, byId('Email', 'c.Email'));
  expectLookup('missing class for stores', 'none', { name: 'find_store', outputs: ['phone: string'] }, {});

  const LOOKUP: Action = { name: 'get_details', target: 'apex://Details', outputs: ['result: string'] };
  const EMAIL = byId('Email', 'c.Email');

  it('stays quiet in an employee agent and without customer text', () => {
    assert.deepEqual(severities(audit([READ_CASE, LOOKUP], EMAIL, true)), []);
    assert.deepEqual(severities(audit([LOOKUP, { ...LOOKUP, name: 'again' }], EMAIL)), []);
  });

  it('keeps high for other reasons, and adds the lookup to it', () => {
    const wipe: Action = { name: 'delete_asset', target: 'apex://Wipe' };
    const [found, ...more] = audit([READ_CASE, LOOKUP, wipe], { ...EMAIL, ...apex('Wipe', [], 'delete [SELECT Id FROM Asset WHERE Id = :r.recordId];') }).findings;
    assert.equal(more.length, 0);
    assert.equal(found.severity, 'high');
    assert.deepEqual(found.metadata?.actions, ['get_details', 'delete_asset']);
    assert.match(found.remediation, /^Limit get_details to the verified customer’s own record/);
  });

  it('does not raise a medium finding to high', () => {
    // The action that returns case text also changes records, and only the lookup makes a pair of the two
    const both: Action = { name: 'close_case', target: 'apex://Close', outputs: ['summary: string'] };
    const files = {
      ...EMAIL,
      ...apex('Close', ['String summary'], 'Case c = [SELECT Description FROM Case WHERE Id = :r.recordId]; update c; o.summary = c.Description;'),
      ...apex('Notes', ['String summary'], 'o.summary = [SELECT Description FROM Task WHERE Id = :r.recordId].Description;'),
    };
    const notes: Action = { name: 'get_notes', target: 'apex://Notes', outputs: ['summary: string'] };
    assert.deepEqual(severities(audit([both, notes], files)), ['medium']);
    assert.deepEqual(severities(audit([both, notes, LOOKUP], files)), ['medium']);
  });
});
