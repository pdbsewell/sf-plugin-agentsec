import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import { scanApexClass } from '../lib/auditors/staticApex.js';
import { analyzeTaint, parseApexTextForTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';

const CANCEL_SCOPED = `public with sharing class CancelOrder {
    public class Request {
        @InvocableVariable(required=true) public Id contact_id;
        @InvocableVariable(required=true) public Id order_id;
    }
    @InvocableMethod public static void run(List<Request> requests) {
        Request r = requests[0];
        if (r.contact_id == null) throw new IllegalArgumentException('Missing');
        List<Order> found = [SELECT Id FROM Order
                             WHERE Id = :r.order_id AND BillToContactId = :r.contact_id
                             WITH USER_MODE LIMIT 1 FOR UPDATE];
        update as user found;
    }
}`;
const CANCEL_UNSCOPED = CANCEL_SCOPED.replace(' AND BillToContactId = :r.contact_id', '');

const topic = (name: string, uses: string, kind = 'subagent', target = 'apex://CancelOrder'): string => `${kind} ${name}:
    actions:
        cancel_order:
            inputs:
                contact_id: string
                    is_required: True
                order_id: string
                    is_required: True
            target: "${target}"
    reasoning:
        actions:
${uses}
`;
const use = (contact: string | null, name = 'cancel_order'): string =>
  `            ${name}: @actions.cancel_order\n` +
  (contact ? `                with contact_id = ${contact}\n` : '') +
  '                with order_id = @variables.order_id\n';
const VARIABLES = `variables:
    contact_id: linked string
        source: @MessagingEndUser.ContactId
    order_id: mutable string = ""
`;
const LINKED = '@variables.contact_id';

function taint(topics: string, apex = CANCEL_SCOPED): { found: string[]; gaps: string[] } {
  const { findings, gaps } = analyzeTaint(parseProgramText(VARIABLES + topics), {
    CancelOrder: parseApexTextForTaint(apex),
  });
  return {
    found: findings.map((f) => `${f.ruleId} ${f.severity} ${f.metadata?.action}.${f.metadata?.arg}`).sort(),
    gaps: gaps.map((g) => g.reason),
  };
}

describe('taint check with declared action inputs (#55)', () => {
  it('trusts a linked binding when the action also declares its inputs', () => {
    assert.deepEqual(taint(topic('orders', use(LINKED), 'start_agent')).found, [
      'SBC-002 medium cancel_order.order_id',
    ]);
  });

  it('still reports a contact taken from the chat, or not passed at all', () => {
    for (const contact of ['...', null]) {
      const { found } = taint(topic('orders', use(contact), 'start_agent'));
      assert.ok(found.includes('SBC-001 critical cancel_order.contact_id'), String(contact));
      assert.ok(found.includes('SBC-002 high cancel_order.contact_id'), String(contact));
    }
  });

  it('does not let one topic or call vouch for another', () => {
    const twoTopics = taint(topic('orders', use(LINKED), 'start_agent') + topic('quick', use('...')));
    assert.ok(twoTopics.found.includes('SBC-001 critical cancel_order.contact_id'));
    const twoCalls = taint(topic('orders', use(LINKED) + use('...', 'tidy_up'), 'start_agent'));
    assert.ok(twoCalls.found.includes('SBC-001 critical tidy_up.contact_id'));
  });

  it('reports a linked contact that the Apex class only checks for null', () => {
    const { found } = taint(topic('orders', use(LINKED), 'start_agent'), CANCEL_UNSCOPED);
    assert.ok(found.includes('SBC-004 high cancel_order.contact_id'));
    assert.ok(found.includes('SBC-001b high cancel_order.order_id'));
    assert.ok(found.includes('SBC-002 high cancel_order.order_id'));
  });

  it('keeps the coverage gap for a Flow called under another name', () => {
    const { gaps } = taint(topic('orders', use(LINKED, 'tidy_up'), 'start_agent', 'flow://Cancel_Order'));
    assert.equal(gaps.filter((g) => g.includes('flow://Cancel_Order')).length, 1);
  });
});

describe('Apex false alarms (#57)', () => {
  const rules = (body: string, fields = ''): string[] =>
    scanApexClass(
      'Lookup',
      `public with sharing class Lookup {\n${fields}\n    public static List<Contact> run(Id owner, String name) {\n${body}\n    }\n}`,
      'Lookup.cls'
    ).findings.map((f) => `${f.ruleId} ${f.severity}`);
  const query = 'return [SELECT Id FROM Contact WHERE Name = :name WITH USER_MODE LIMIT 5];';
  const dynamic = (expr: string): string => `return Database.query(${expr}, AccessLevel.USER_MODE);`;

  it('accepts a blank check joined with || that always leaves the method', () => {
    for (const condition of [
      'String.isBlank(name)',
      'owner == null || String.isBlank(name)',
      '(owner == null) || (String.isBlank(name) || name.length() < 3)',
    ]) {
      assert.deepEqual(rules(`if (${condition}) { throw new QueryException('x'); }\n${query}`), [], condition);
    }
  });

  it('still reports a blank value that can reach the query', () => {
    for (const body of [
      `if (owner == null && String.isBlank(name)) throw new QueryException('x');\n${query}`,
      `if (!String.isBlank(name)) return null;\n${query}`,
      `if (owner == null || String.isBlank(name)) return [SELECT Id FROM Contact WITH USER_MODE LIMIT 50];\n${query}`,
      `if (owner == null || String.isBlank(name)) name = '%';\n${query}`,
    ]) {
      assert.ok(rules(body).includes('AXJ-C2 high'), body);
    }
  });

  const FIELDS = "    private static final String FIELDS = 'Id, Name';";
  it('accepts dynamic SOQL built only from literals and constants', () => {
    assert.deepEqual(rules(dynamic("'SELECT ' + FIELDS + ' FROM Contact LIMIT 5'"), FIELDS), []);
    assert.deepEqual(rules(`String soql = 'SELECT ' + FIELDS + ' FROM Contact LIMIT 5';\n${dynamic('soql')}`, FIELDS), []);
  });

  it('still reports names that are not constants', () => {
    const q = dynamic("'SELECT ' + FIELDS + ' FROM Contact LIMIT 5'");
    for (const fields of ['    private static String FIELDS = \'Id\';', '    private static final String FIELDS = Config.load();']) {
      assert.ok(rules(q, fields).includes('AXJ-D3 critical'), fields);
    }
    assert.ok(rules(`String fields = name;\n${q}`, FIELDS).includes('AXJ-D3 critical'));
    const added = `String soql = 'SELECT ' + FIELDS + ' FROM Contact';\nsoql += name;\n${dynamic('soql')}`;
    assert.ok(rules(added, FIELDS).includes('AXJ-D3 critical'));
  });

  it('lowers quoted, escaped input to medium but keeps unquoted or unescaped input critical', () => {
    const head = "'SELECT Id FROM Contact WHERE Name = ";
    assert.deepEqual(rules(dynamic(`${head}\\'' + String.escapeSingleQuotes(name) + '\\' LIMIT 5'`)), ['AXJ-D3 medium']);
    for (const expr of [
      `${head}' + String.escapeSingleQuotes(name)`,
      `${head}\\'' + name + '\\''`,
      `${head}\\'' + String.escapeSingleQuotes(name) + '\\' AND ' + name`,
    ]) {
      assert.ok(rules(dynamic(expr)).includes('AXJ-D3 critical'), expr);
    }
  });
});
