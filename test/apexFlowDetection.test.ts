import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';

import { auditApexAndFlowsInDir, scanApexClass, scanFlowXml } from '../lib/auditors/staticApex.js';
import { analyzeTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';

const rules = (body: string, options = {}): string[] =>
  scanApexClass('Desk', body, 'Desk.cls', options).findings.map((f) => `${f.ruleId} ${f.severity}`);

describe('Apex security defaults by API version (#56)', () => {
  const plain = `public class Desk { public static void run(Contact c) { Contact x = [SELECT Id FROM Contact LIMIT 1]; insert c; } }`;
  const D = ['AXJ-D1 high', 'AXJ-D2 high', 'AXJ-DML high'];

  it('reports missing keywords only where they are not the default', () => {
    assert.deepEqual(rules(plain, { apiVersion: 66 }), D);
    assert.deepEqual(rules(plain), D);
    assert.deepEqual(rules(plain, { apiVersion: 67 }), []);
  });

  it('still reports explicit system access at any version', () => {
    const variants: Array<[string, string, string]> = [
      ['public class', 'public without sharing class', 'AXJ-D1 critical'],
      ['LIMIT 1', 'WITH SYSTEM_MODE LIMIT 1', 'AXJ-D2 high'],
      ['insert c', 'insert as system c', 'AXJ-DML high'],
      ['insert c', 'Database.insert(c, AccessLevel.SYSTEM_MODE)', 'AXJ-DML high'],
    ];
    for (const [from, to, rule] of variants) assert.deepEqual(rules(plain.replace(from, to), { apiVersion: 68 }), [rule], to);
  });

  it('reads the version next to the class', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-api-'));
    try {
      fs.writeFileSync(path.join(dir, 'Desk.cls'), plain);
      assert.equal(auditApexAndFlowsInDir(dir).findings.length, 3);
      fs.writeFileSync(path.join(dir, 'Desk.cls-meta.xml'), '<ApexClass><apiVersion>67.0</apiVersion></ApexClass>');
      assert.deepEqual(auditApexAndFlowsInDir(dir).findings, []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('callout addresses and headers (#58, #62)', () => {
  const desk = (body: string, extra = ''): string => `public with sharing class Desk {
    public class In { @InvocableVariable public String site; }
    ${extra}
    @InvocableMethod public static void run(List<In> items) { In item = items[0]; HttpRequest req = new HttpRequest(); ${body} }
}`;
  const helper = (modifier: string): string =>
    `${modifier} static void send(String address) { HttpRequest req = new HttpRequest(); req.setEndpoint(address); }`;

  it('follows the address back to the action input', () => {
    assert.deepEqual(rules(desk('req.setEndpoint(item.site);')), ['AXJ-E1 high']);
    assert.deepEqual(rules(desk('String url = item.site; req.setEndpoint(url);')), ['AXJ-E1 high']);
    assert.deepEqual(rules(desk('send(item.site);', helper('private'))), ['AXJ-E1 high']);
  });

  it('accepts fixed and configured addresses, and reports untraceable ones as low', () => {
    const constant = "private static final String HOST = 'https://api.example.com';";
    assert.deepEqual(rules(desk('req.setEndpoint(HOST);', constant)), []);
    assert.deepEqual(rules(desk('send(HOST);', constant + helper('private'))), []);
    assert.deepEqual(rules(desk("Desk__mdt cfg = Desk__mdt.getInstance('Main'); req.setEndpoint(cfg.Url__c);")), []);
    assert.deepEqual(rules(desk('send(HOST);', constant + helper('public'))), ['AXJ-E1 low']);
    assert.deepEqual(rules(desk('req.setEndpoint(Router.pick());')), ['AXJ-E1 low']);
  });

  it('finds a key used in a header through a constant or local variable', () => {
    const key = '7c1f0a9e5d3b4826af10c94be27d6358';
    const viaConstant = desk("req.setHeader('x-api-key', SHIP);", `private static final String SHIP = '${key}';`);
    assert.deepEqual(rules(viaConstant), ['AXJ-CRED-1 critical']);
    assert.ok(!JSON.stringify(scanApexClass('Desk', viaConstant, 'Desk.cls')).includes(key));
    assert.deepEqual(rules(desk(`String t = '${key}'; req.setHeader('Authorization', 'Bearer ' + t);`)), ['AXJ-CRED-1 critical']);
    assert.deepEqual(rules(desk("String t = Desk__mdt.getInstance('Main').Key__c; req.setHeader('Authorization', 'Bearer ' + t);")), []);
  });
});

describe('Flow lookups (#61)', () => {
  const lookup = (object: string, filters: Array<[string, string, string]>, extra = ''): string =>
    `<recordLookups><name>Find_It</name><filterLogic>and</filterLogic>${filters
      .map(([f, o, v]) => `<filters><field>${f}</field><operator>${o}</operator><value><elementReference>${v}</elementReference></value></filters>`)
      .join('')}<object>${object}</object>${extra}</recordLookups>`;
  const flow = (body: string): string[] =>
    scanFlowXml(
      `<Flow>${body}${['typed', 'contactId'].map((n) => `<variables><name>${n}</name><isInput>true</isInput></variables>`).join('')}</Flow>`,
      'Desk.flow-meta.xml'
    ).map((f) => f.ruleId);

  it('reports searches with an input value and no owner', () => {
    assert.deepEqual(flow(lookup('Contact', [['Name', 'Contains', 'typed']])), ['AXJ-F1']);
    assert.deepEqual(flow(lookup('Contact', [['Email', 'EqualTo', 'typed']])), ['AXJ-F1']);
  });

  it('accepts lookups tied to a record or owner, exact record numbers and public content', () => {
    assert.deepEqual(flow(lookup('Contact', [['Id', 'EqualTo', 'contactId']])), []);
    assert.deepEqual(flow(lookup('Case', [['Subject', 'Contains', 'typed'], ['ContactId', 'EqualTo', 'contactId']])), []);
    assert.deepEqual(flow(lookup('Order', [['OrderNumber', 'EqualTo', 'typed']])), []);
    assert.deepEqual(flow(lookup('Knowledge__kav', [['Title', 'Contains', 'typed']])), []);
  });

  it('needs the lookup result to be used before a record is created', () => {
    const found = lookup('Case', [['ContactId', 'EqualTo', 'contactId']], '<outputAssignments><assignToReference>existing</assignToReference></outputAssignments>');
    const create = '<recordCreates><name>Make_It</name><object>Case</object></recordCreates>';
    const decide = (ref: string): string => `<decisions><name>Seen</name><leftValueReference>${ref}</leftValueReference></decisions>`;
    assert.deepEqual(flow(found + '<screens><targetReference>Find_It</targetReference></screens>' + create), ['AXJ-F2']);
    assert.deepEqual(flow(found + decide('Find_It.Id') + create), []);
    assert.deepEqual(flow(found + decide('existing') + create), []);
  });

  it('reports a Flow action that takes the customer from the chat', () => {
    const agent = (source: string): string => `variables:
    contact_id: linked string
start_agent main:
    reasoning:
        actions:
            close_membership: @actions.close_membership
                with member_ref = ${source}
    actions:
        close_membership:
            target: "flow://Close_Membership"
`;
    const found = (source: string): string[] => analyzeTaint(parseProgramText(agent(source)), {}).findings.map((f) => `${f.ruleId} ${f.severity}`);
    assert.deepEqual(found('...'), ['SBC-002 high']);
    assert.deepEqual(found('@variables.contact_id'), []);
  });
});
