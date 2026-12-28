import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { analyzeTaint, parseApexTextForTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';

interface Options {
  /** What the action does with each request `r`. */
  apex: string;
  /** Other classes in the project. */
  classes?: string[];
  /** Members added to the action's class. */
  members?: string;
  header?: string;
  bindings?: string[];
  agentType?: string;
  action?: string;
}

const VERIFIED = ['orderNumber = ...', 'contactId = @variables.customer_contact_id'];

function analyze(options: Options): ReturnType<typeof analyzeTaint> {
  const { apex, classes = [], members = '', header = 'WorkService', bindings = VERIFIED, agentType = 'AgentforceServiceAgent', action = 'do_work' } = options;
  const agent = `config:
    agent_type: "${agentType}"
variables:
    customer_contact_id: linked string
        source: @MessagingEndUser.ContactId
start_agent main:
    actions:
        ${action}:
            inputs:
                orderNumber: string
                    is_required: False
                contactId: string
                    is_required: False
            target: "apex://WorkService"
    reasoning:
        actions:
            work: @actions.${action}
${bindings.map((b) => `                with ${b}`).join('\n')}
`;
  const work = `public with sharing class ${header} {
    public class Req {
        @InvocableVariable public String orderNumber;
        @InvocableVariable public String contactId;
    }
    @InvocableMethod public static void run(List<Req> reqs) {
        for (Req r : reqs) {
            ${apex}
        }
    }
    ${members}
}`;
  const parsed = [work, ...classes].map((c) => parseApexTextForTaint(c));
  return analyzeTaint(parseProgramText(agent), Object.fromEntries(parsed.map((c) => [c.className, c])));
}

const check = (options: Options): string[] => analyze(options).findings.map((f) => `${f.ruleId} ${f.severity}`).sort();

const READ = ['SBC-001b high'];
const CHANGE = ['SBC-001b high', 'SBC-002 high'];
const OWN_CHANGE = ['SBC-002 medium'];
const PROFILE = 'Contact c = [SELECT Id FROM Contact WHERE Id = :r.contactId];\n';
const CANCEL = `public class OrderCancelService {
    public static void cancel(String orderId) { update new Order(Id = orderId, Status = 'Cancelled'); }
    public static void unused() { List<Contact> c = [SELECT Id, Email FROM Contact]; }
}`;
const cls = (name: string, body: string): string => `public class ${name} {\n${body}\n}`;

describe('queries and changes in other Apex classes (#83)', () => {
  it('reports a change that a service class makes to a typed record', () => {
    const [first, second] = analyze({ apex: `${PROFILE}OrderCancelService.cancel(r.orderNumber);`, classes: [CANCEL] }).findings;
    assert.deepEqual([first.ruleId, second.ruleId], ['SBC-001b', 'SBC-002']);
    assert.match(first.evidence, /DML update new Order\(Id = orderId/);
    assert.deepEqual(check({ apex: 'OrderCancelService.cancel(r.orderNumber);', classes: [CANCEL], bindings: ['orderNumber = ...'] }), ['SBC-001 critical', 'SBC-002 high']);
    // Only the methods that are called count
    assert.deepEqual(check({ apex: PROFILE, classes: [CANCEL] }), []);
  });

  const service = (body: string): string => cls('OrderService', `public static void cancel(String num, String who) {\n${body}\n}`);
  const call = `${PROFILE}OrderService.cancel(r.orderNumber, r.contactId);`;

  it('clears a service that limits its records to the ID it is given', () => {
    const own = 'List<Order> o = [SELECT Id FROM Order WHERE OrderNumber = :num AND ContactId = :who];\n';
    assert.deepEqual(check({ apex: call, classes: [service(own)] }), []);
    assert.deepEqual(check({ apex: call, classes: [service(`${own}update o;`)] }), OWN_CHANGE);
    const guard = "Order o = [SELECT Id, ContactId FROM Order WHERE OrderNumber = :num];\nif (o.ContactId != who) { throw new OrderException('No'); }\nupdate o;";
    assert.deepEqual(check({ apex: call, classes: [service(guard)] }), OWN_CHANGE);
    const dynamic = "String q = 'SELECT Id FROM Order WHERE ContactId = :who';\nList<Order> o = Database.query(q);";
    assert.deepEqual(check({ apex: call, classes: [service(dynamic)] }), []);
  });

  it('uses the arguments of each call, not the names in the service', () => {
    const own = service('List<Order> o = [SELECT Id FROM Order WHERE ContactId = :who];');
    assert.deepEqual(check({ apex: `${PROFILE}OrderService.cancel(r.contactId, r.orderNumber);`, classes: [own] }), READ);
    assert.deepEqual(check({ apex: `${call}\nOrderService.cancel(r.contactId, r.orderNumber);`, classes: [own] }), READ);
    // A parameter called contactId proves nothing
    const named = cls('OrderService', 'public static void show(String contactId) { List<Order> o = [SELECT Id FROM Order WHERE ContactId = :contactId]; }');
    assert.deepEqual(check({ apex: `${PROFILE}OrderService.show(r.orderNumber);`, classes: [named] }), READ);
    assert.deepEqual(check({ apex: `${PROFILE}OrderService.show(r.contactId);`, classes: [named] }), []);
  });

  it('reads parameters with collection types', () => {
    const lists = cls('OrderService', 'public static void show(List<String> nums, Map<Id, List<String>> extra, List<String> who) { List<Order> o = [SELECT Id FROM Order WHERE ContactId IN :who]; }');
    const show = (nums: string, who: string): string => `${PROFILE}OrderService.show(new List<String>{ r.${nums} }, new Map<Id, List<String>>(), new List<String>{ r.${who} });`;
    assert.deepEqual(check({ apex: show('orderNumber', 'contactId'), classes: [lists] }), []);
    assert.deepEqual(check({ apex: show('contactId', 'orderNumber'), classes: [lists] }), READ);
  });

  it('follows several classes in a row, and stops at recursive calls', () => {
    const chain = [
      cls('OrderService', 'public static void cancel(String num, String who) { OrderDomain.cancel(num, who); }'),
      cls('OrderDomain', 'public static void cancel(String a, String b) { if (a == null) { OrderService.cancel(a, b); } OrderDao.cancel(a); }'),
      cls('OrderDao', 'public static void cancel(String id) { delete new Order(Id = id); }'),
    ];
    assert.deepEqual(check({ apex: call, classes: chain }), CHANGE);
    chain[1] = chain[1].replace('OrderDao.cancel(a)', 'OrderDao.cancel(b)');
    assert.deepEqual(check({ apex: call, classes: chain }), OWN_CHANGE);
  });

  it('follows methods that return the result of calling themselves', () => {
    const retry = (where: string): string => cls('Finder', `public static Order find(String v, Integer n) { if (n > 0) { return find(v, n - 1); } return [SELECT Id FROM Order WHERE ${where} LIMIT 1]; }`);
    const run = `${PROFILE}Order o = Finder.find(r.contactId, 2);\nupdate o;`;
    assert.deepEqual(check({ apex: run, classes: [retry('ContactId = :v')] }), OWN_CHANGE);
    assert.deepEqual(check({ apex: run, classes: [retry("Status = 'Open'")] }), CHANGE);
    const members = 'static Order again(String v) { if (v == null) { return again(v); } return [SELECT Id FROM Order WHERE ContactId = :v LIMIT 1]; }';
    assert.deepEqual(check({ apex: 'Order o = again(r.contactId);\nupdate o;', members }), OWN_CHANGE);
  });

  it('checks code that branches too much to copy every call', () => {
    const levels = (last: string): string[] =>
      Array.from({ length: 12 }, (_, i) =>
        cls(`Level${i}`, `public static void go(String a) { ${i < 11 ? `Level${i + 1}.go(a); Level${i + 1}.go(a.trim()); Level${i + 1}.go(String.valueOf(a));` : last} }`)
      );
    const apex = `${PROFILE}Level0.go(r.contactId);`;
    assert.deepEqual(check({ apex, classes: levels('List<Order> o = [SELECT Id FROM Order WHERE ContactId = :a];') }), []);
    assert.deepEqual(check({ apex: `${apex}\nLevel7.go(r.orderNumber);`, classes: levels('List<Order> o = [SELECT Id FROM Order WHERE ContactId = :a];') }), READ);
    assert.deepEqual(check({ apex, classes: levels('delete new Order(Id = Label.Default_Order);') }), CHANGE);
  });

  it('follows records that another class returns', () => {
    const selector = (where: string): string => cls('OrderSelector', `public static List<Order> find(String num, String who) { return [SELECT Id, ContactId FROM Order WHERE ${where}]; }`);
    const find = `${PROFILE}List<Order> o = OrderSelector.find(r.orderNumber, r.contactId);\n`;
    const own = selector('OrderNumber = :num AND ContactId = :who');
    const any = selector('OrderNumber = :num');
    assert.deepEqual(check({ apex: `${find}update o;`, classes: [own] }), OWN_CHANGE);
    assert.deepEqual(check({ apex: `${find}update o;`, classes: [any] }), CHANGE);
    const guard = 'if (o.isEmpty() || o[0].ContactId != r.contactId) { return; }\n';
    assert.deepEqual(check({ apex: `${find}${guard}update o;`, classes: [any] }), OWN_CHANGE);
    assert.deepEqual(check({ apex: `${find}update o;\n${guard}`, classes: [any] }), CHANGE);
    // A second, unchecked call is not covered by the first check
    assert.deepEqual(check({ apex: `${find}${guard}List<Order> x = OrderSelector.find(r.orderNumber, null);\nupdate x;`, classes: [any] }), CHANGE);
  });

  it('follows IDs that another class returns', () => {
    const ids = cls('Ids', 'public static String clean(String v) { return v.trim(); }\npublic static String other(String v) { return Label.Default_Contact; }');
    const query = (name: string, field: string): string => `List<Order> o = [SELECT Id FROM Order WHERE ContactId = :Ids.${name}(r.${field})];`;
    assert.deepEqual(check({ apex: query('clean', 'contactId'), classes: [ids] }), []);
    assert.deepEqual(check({ apex: `${PROFILE}${query('clean', 'orderNumber')}`, classes: [ids] }), READ);
    assert.deepEqual(check({ apex: `${PROFILE}${query('other', 'contactId')}`, classes: [ids] }), READ);
  });

  it('follows objects, constructors, fields and interfaces', () => {
    const worker = cls('Canceller', 'private String target;\npublic Canceller(String target) { this.target = target; }\npublic void run() { update new Contact(Id = target); }');
    for (const run of ['new Canceller(X).run();', 'Canceller w = new Canceller(X);\nw.run();', 'List<Canceller> all1 = new List<Canceller>{ new Canceller(X) };\nfor (Canceller w : all1) { w.run(); }']) {
      assert.deepEqual(check({ apex: PROFILE + run.replace('X', 'r.orderNumber'), classes: [worker] }), CHANGE, run);
      assert.deepEqual(check({ apex: PROFILE + run.replace('X', 'r.contactId'), classes: [worker] }), OWN_CHANGE, run);
    }
    const setter = cls('Canceller', 'public String target;\npublic void run() { update new Contact(Id = target); }');
    assert.deepEqual(check({ apex: `${PROFILE}Canceller w = new Canceller();\nw.target = r.orderNumber;\nw.run();`, classes: [setter] }), CHANGE);
    assert.deepEqual(check({ apex: `${PROFILE}Canceller w = new Canceller();\nw.target = r.contactId;\nw.run();`, classes: [setter] }), OWN_CHANGE);
    const plugin = [cls('Factory', 'public static Step make() { return new CancelStep(); }'), 'public interface Step { void run(String id); }', 'public class CancelStep implements Step { public void run(String id) { delete new Order(Id = id); } }'];
    assert.deepEqual(check({ apex: `${PROFILE}Factory.make().run(r.orderNumber);`, classes: plugin }), CHANGE);
    assert.deepEqual(check({ apex: `${PROFILE}Step s = Factory.make();\ns.run(r.orderNumber);`, classes: plugin }), CHANGE);
    const base = 'public virtual class BaseAction { protected void drop(String id) { delete new Order(Id = id); } }';
    for (const run of ['drop(r.orderNumber);', 'this.drop(r.orderNumber);', 'super.drop(r.orderNumber);']) {
      assert.deepEqual(check({ apex: PROFILE + run, header: 'WorkService extends BaseAction', classes: [base] }), CHANGE, run);
    }
  });

  it('follows calls on a value in brackets', () => {
    const service2 = cls('OrderSvc', 'public static Object make() { return new OrderSvc(); }\npublic void remove(String who) { delete new Contact(Id = who); }');
    const maker = cls('Maker', 'public OrderSvc make() { return new OrderSvc(); }');
    for (const apex of ['Object x = OrderSvc.make();\n((OrderSvc) x).remove(X);', '(new OrderSvc()).remove(X);', "((OrderSvc) JSON.deserialize('{}', OrderSvc.class)).remove(X);", 'new List<OrderSvc>{ new OrderSvc() }.get(0).remove(X);',
      '((new Maker()).make()).remove(X);', 'Object m = new Maker();\n(((Maker) m).make()).remove(X);', 'OrderSvc s;\n(s = new OrderSvc()).remove(X);', '(c == null ? new OrderSvc() : new Maker().make()).remove(X);', "((String) c.get('t') == 'x' ? new OrderSvc() : new Maker().make()).remove(X);"]) {
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.orderNumber'), classes: [service2, maker] }), CHANGE, apex);
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.contactId'), classes: [service2, maker] }), OWN_CHANGE, apex);
    }
  });

  it('ignores test classes that stand in for the real one', () => {
    const source = 'public interface Source { List<Order> mine(String c); }';
    const real = 'public class RealSource implements Source { public List<Order> mine(String c) { return [SELECT Id FROM Order WHERE ContactId = :c]; } }';
    const mock = '@IsTest private class MockSource implements Source { public List<Order> mine(String c) { return [SELECT Id FROM Order]; } }';
    const apex = 'Source s = new RealSource();\nList<Order> o = s.mine(r.contactId);';
    assert.deepEqual(check({ apex, classes: [source, real, mock] }), []);
    assert.deepEqual(check({ apex, classes: [source, real, mock.replace('@IsTest private', 'public')] }), READ);
  });

  it('follows work that runs later', () => {
    const job = 'public class CancelJob implements Queueable { private String id; public CancelJob(String id) { this.id = id; } public void execute(QueueableContext ctx) { delete new Order(Id = this.id); } }';
    assert.deepEqual(check({ apex: `${PROFILE}System.enqueueJob(new CancelJob(r.orderNumber));`, classes: [job] }), CHANGE);
    const last = 'public class Last implements Finalizer { String id; public Last(String id) { this.id = id; } public void execute(FinalizerContext ctx) { delete new Order(Id = id); } }';
    assert.deepEqual(check({ apex: `${PROFILE}System.attachFinalizer(new Last(r.orderNumber));`, classes: [last] }), CHANGE);
    const batch = (where: string): string =>
      `public class CancelBatch implements Database.Batchable<SObject> { String num; String who; public CancelBatch(String num, String who) { this.num = num; this.who = who; }
      public Database.QueryLocator start(Database.BatchableContext ctx) { return Database.getQueryLocator([SELECT Id FROM Order WHERE ${where}]); }
      public void execute(Database.BatchableContext ctx, List<Order> scope) { delete scope; }
      public void finish(Database.BatchableContext ctx) {} }`;
    const start = `${PROFILE}Database.executeBatch(new CancelBatch(r.orderNumber, r.contactId));`;
    assert.deepEqual(check({ apex: start, classes: [batch('OrderNumber = :num')] }), CHANGE);
    assert.deepEqual(check({ apex: start, classes: [batch('OrderNumber = :num AND ContactId = :who')] }), OWN_CHANGE);
  });

  it('follows request objects and parameter classes field by field', () => {
    const takes = (type: string, where: string): string => cls('OrderService', `public class Params { public String num; public String who; public String contactId; }\npublic static void show(${type} p) { List<Order> o = [SELECT Id FROM Order WHERE ${where}]; }`);
    const show = `${PROFILE}OrderService.show(r);`;
    assert.deepEqual(check({ apex: show, classes: [takes('WorkService.Req', 'ContactId = :p.contactId')] }), []);
    assert.deepEqual(check({ apex: show, classes: [takes('WorkService.Req', 'OrderNumber = :p.orderNumber')] }), READ);
    const params = (who: string): string => `${PROFILE}OrderService.Params p = new OrderService.Params();\np.num = r.orderNumber;\np.${who};\nOrderService.show(p);`;
    assert.deepEqual(check({ apex: params('who = r.contactId'), classes: [takes('Params', 'OrderNumber = :p.num AND ContactId = :p.who')] }), []);
    assert.deepEqual(check({ apex: params('who = r.contactId'), classes: [takes('Params', 'ContactId = :p.num')] }), READ);
    // The same field name as the trusted input, filled with something else
    assert.deepEqual(check({ apex: params('contactId = r.orderNumber'), classes: [takes('Params', 'ContactId = :p.contactId')] }), READ);
    const loop = cls('OrderService', 'public static void showAll(List<WorkService.Req> items) { for (WorkService.Req i : items) { List<Order> o = [SELECT Id FROM Order WHERE ContactId = :i.contactId]; } }');
    assert.deepEqual(check({ apex: 'OrderService.showAll(reqs);', classes: [loop] }), []);
  });

  it('notices when another class changes what it is given', () => {
    const query = 'List<Order> o = [SELECT Id FROM Order WHERE ContactId IN :ids];';
    const collect = cls('Ids', 'public static void collect(Set<String> target, String v) { target.add(v); }');
    const collected = (field: string): string => `${PROFILE}Set<String> ids = new Set<String>{ r.contactId };\nIds.collect(ids, r.${field});\n${query}`;
    assert.deepEqual(check({ apex: collected('orderNumber'), classes: [collect] }), READ);
    assert.deepEqual(check({ apex: collected('contactId'), classes: [collect] }), []);
    const move = cls('Ids', 'public static void move(Order target, String v) { target.Id = v; }');
    const moved = 'Order o = [SELECT Id FROM Order WHERE ContactId = :r.contactId LIMIT 1];\nIds.move(o, r.orderNumber);\nupdate o;';
    assert.deepEqual(check({ apex: moved, classes: [move] }), CHANGE);
    const put = cls('Ids', 'public static void move(List<Order> target, String v) { target.set(0, new Order(Id = v)); }');
    assert.deepEqual(check({ apex: moved.replace('Order o =', 'List<Order> o ='), classes: [put] }), CHANGE);
    const swap = cls('Ids', 'public static void swap(WorkService.Req q) { q.contactId = q.orderNumber; }');
    assert.deepEqual(check({ apex: `${PROFILE}Ids.swap(r);\nList<Order> o = [SELECT Id FROM Order WHERE ContactId = :r.contactId];`, classes: [swap] }), READ);
  });

  it('follows shared fields and properties', () => {
    const context = cls('Ctx', 'public static String who;\npublic static List<Order> orders { get { return [SELECT Id FROM Order WHERE ContactId = :who]; } }\npublic static void close() { update orders; }');
    const read = (field: string): string => `${PROFILE}Ctx.who = r.${field};\nCtx.close();`;
    assert.deepEqual(check({ apex: read('contactId'), classes: [context] }), OWN_CHANGE);
    assert.deepEqual(check({ apex: read('orderNumber'), classes: [context] }), CHANGE);
  });

  it('does not trust what the action reads back from an object of another class', () => {
    const finder = cls(
      'Finder',
      `public String who;
public List<String> ids = new List<String>();
public Order o;
public Finder(String who) { this.who = who; ids.add(who); o = [SELECT Id FROM Order WHERE ContactId = :who LIMIT 1]; }
public List<String> getIds() { return ids; }
public Order getO() { return o; }
public List<String> ping(Integer n) { if (n > 0) { return pong(n); } return ids; }
public List<String> pong(Integer n) { return ping(n - 1); }
public void close() { update [SELECT Id FROM Order WHERE ContactId = :who]; }
public static List<Order> byContact(String id) { return [SELECT Id FROM Order WHERE ContactId = :id]; }
public List<Order> find(String id) { return [SELECT Id FROM Order WHERE ContactId = :id]; }`
    );
    const util = cls('Util', 'public static void add(List<String> l, String v) { l.add(v); }');
    const job = cls('Job', 'private List<String> ids;\npublic Job(List<String> ids) { this.ids = ids; }\npublic void go() { update [SELECT Id FROM Order WHERE ContactId IN :ids]; }');
    const run = (apex: string): string[] => check({ apex: `${PROFILE}Finder b = new Finder(r.contactId);\n${apex}`, classes: [finder, util, job] });
    const byIds = 'update [SELECT Id FROM Order WHERE ContactId IN :b.getIds()];';
    for (const apex of [
      `b.getIds().add(r.orderNumber);\n${byIds}`,
      `b.getIds()[0] = r.orderNumber;\n${byIds}`,
      `Util.add(b.getIds(), r.orderNumber);\n${byIds}`,
      `List<String> z = b.getIds();\nz.add(r.orderNumber);\n${byIds}`,
      'b.getIds().add(r.orderNumber);\nupdate [SELECT Id FROM Order WHERE ContactId IN :b.ping(1) AND ContactId IN :b.pong(1)];',
      'b.getO().Id = r.orderNumber;\nupdate b.getO();',
      'b.getO().Id = r.orderNumber;\nOrder z = b.o;\nupdate z;',
      'b.getIds().add(r.orderNumber);\nnew Job(b.getIds()).go();',
      'b = ((List<Finder>) JSON.deserialize(r.orderNumber, List<Finder>.class))[0];\nupdate [SELECT Id FROM Order WHERE ContactId = :b.who];',
      "b = (Finder) JSON.deserialize(r.orderNumber, Type.forName('Finder'));\nupdate [SELECT Id FROM Order WHERE ContactId = :b.who];",
      'b = (Finder) JSON.createParser(r.orderNumber).readValueAs(Finder.class);\nupdate [SELECT Id FROM Order WHERE ContactId = :b.who];',
      'b.getIds().add(r.orderNumber);\nOrder x = [SELECT Id, ContactId FROM Order WHERE Id = :r.orderNumber];\nif (x.ContactId != b.getIds()[0]) { return; }\nupdate x;',
    ]) {
      assert.deepEqual(run(apex), CHANGE, apex);
    }
    // The object's own methods can use its fields, and results that depend only on arguments are still trusted
    for (const apex of ['b.close();', 'update Finder.byContact(r.contactId);', 'update b.find(r.contactId);']) {
      assert.deepEqual(run(apex), OWN_CHANGE, apex);
    }
  });

  it('does not trust what the action reads back from a data object it made', () => {
    const fields = 'public String who;\npublic Dto part;';
    const orders = cls('Orders', 'public static void close(Dto d) { update [SELECT Id FROM Order WHERE ContactId = :d.who]; }');
    const util = cls('Util', 'public static void fill(Object x, String v) { ((Dto) x).who = v; }\npublic static void each(List<Dto> l, String v) { for (Dto e : l) { e.who = v; } }');
    for (const own of [true, false]) {
      const classes = own ? [util] : [util, cls('Dto', fields), orders];
      const members = own ? `public class Dto { ${fields} }` : '';
      const run = (apex: string): string[] =>
        check({ apex: `${PROFILE}Dto d = new Dto();\nd.who = r.contactId;\nList<Dto> l = new List<Dto>{ d };\n${apex}`, classes, members });
      const use = 'update [SELECT Id FROM Order WHERE ContactId = :d.who];';
      for (const write of [
        'for (Dto e : l) { e.who = r.orderNumber; }',
        'l[0].who = r.orderNumber;',
        'd.who += r.orderNumber;',
        'Object x = d;\n((Dto) x).who = r.orderNumber;',
        'd.part = d;\nd.part.who = r.orderNumber;',
        'String z = d.who = r.orderNumber;',
        'Util.fill(d, r.orderNumber);',
        'Util.each(l, r.orderNumber);',
      ]) {
        assert.deepEqual(run(`${write}\n${use}`), CHANGE, write);
        assert.deepEqual(run(`${write}\nString w = d.who;\nupdate [SELECT Id FROM Order WHERE ContactId = :w];`), CHANGE, write);
      }
      // A class that receives the object can use the field
      if (!own) assert.deepEqual(run('Orders.close(d);'), OWN_CHANGE);
    }
    assert.deepEqual(check({ apex: `${PROFILE}Req q = r;\nupdate [SELECT Id FROM Order WHERE ContactId = :q.contactId];` }), OWN_CHANGE);
  });

  it('is not confused by a variable with the same name as a type, field or method', () => {
    const service2 = cls('OrderService', "public static void run(String contactId, String status) { Order order = [SELECT Id, Status FROM Order WHERE ContactId = :contactId LIMIT 1];\norder.Status = status;\nupdate order; }");
    assert.deepEqual(check({ apex: 'OrderService.run(r.contactId, r.orderNumber);', classes: [service2] }), OWN_CHANGE);
    const found = 'private static List<Order> find(String who) { return [SELECT Id FROM Order WHERE ContactId = :who]; }';
    const other = cls('OrderSelector', 'public static List<Order> find(String num) { return [SELECT Id FROM Order WHERE OrderNumber = :num]; }');
    assert.deepEqual(check({ apex: `${PROFILE}List<Order> a = find(r.contactId);\nList<Order> o = OrderSelector.find(r.orderNumber);\nupdate o;`, members: found, classes: [other] }), CHANGE);
  });
});

describe('calls that cannot be followed (#83)', () => {
  it('reports chat input passed to a missing class instead of clearing the action', () => {
    for (const apex of [
      'OrderCancelService.cancel(r.orderNumber);',
      'String id = r.orderNumber;\nOrderCancelService.cancel(id);',
      'OrderCancelService.cancel(new List<String>{ r.orderNumber });',
      'OrderCancelService.run(r);',
      'new OrderCancelService(r.orderNumber).run();',
      'OrderCancelService s = new OrderCancelService();\ns.orderId = r.orderNumber;\ns.run();',
      'ext.OrderCancelService.cancel(r.orderNumber);',
      "((Callable) Type.forName('OrderCancelService').newInstance()).call('cancel', new Map<String, Object>{ 'id' => r.orderNumber });",
      "Flow.Interview f = Flow.Interview.createInterview('Cancel_Order', new Map<String, Object>{ 'id' => r.orderNumber });\nf.start();",
      'cancelInBase(r.orderNumber);',
    ]) {
      assert.deepEqual(check({ apex: PROFILE + apex }), READ, apex);
    }
  });

  it('recognises chat input that comes back from another class', () => {
    const store = cls('Store', 'private static String num;\npublic static void keep(String v) { num = v; }\npublic static String read() { return num; }');
    const apex = (field: string): string => `${PROFILE}Store.keep(r.${field});\nOrderCancelService.cancel(Store.read());`;
    assert.deepEqual(check({ apex: apex('orderNumber'), classes: [store] }), READ);
    assert.deepEqual(check({ apex: apex('contactId'), classes: [store] }), []);
  });

  it('does not trust a method name that platform classes also use', () => {
    for (const apex of [
      "((IOrders) Type.forName('X').newInstance()).remove(r.orderNumber);",
      "OrderStore s = new OrderStore();\ns.put(r.orderNumber, 'Cancelled');",
      'Refunds.getInstance().send(r.orderNumber);',
      'Services.orders().remove(r.orderNumber);',
      '((Services.all()).orders()).remove(r.orderNumber);',
      "System.Callable k = (System.Callable) Type.forName('X').newInstance();\nk.call('cancel', new Map<String, Object>{ 'id' => r.orderNumber });",
      "Store s = (Store) Type.forName('X').newInstance();\ns.remove(r.orderNumber);",
      "Sender s = (Sender) Type.forName('X').newInstance();\ns.send(r.orderNumber);",
    ]) {
      const classes = ['public interface Store { void remove(String id); }', '@IsTest private class MockStore implements Store { public void remove(String id) {} }', 'public abstract class Sender { public abstract void send(String id); }'];
      assert.deepEqual(check({ apex: PROFILE + apex, classes }), READ, apex);
      assert.deepEqual(check({ apex: PROFILE + apex.replace('r.orderNumber', 'r.contactId'), classes }), [], apex);
    }
  });

  it('keeps track of chat input on its way to the call', () => {
    for (const apex of [
      "String s = '';\ns += X;\nMissing.cancel(s);",
      "String a = 'x', b = X;\nMissing.cancel(b);",
      'String[] a = new String[1];\na[0] = X;\nMissing.cancel(a);',
      "Map<String, String> m = new Map<String, String>();\nm.put(X, 'Cancelled');\nMissing.setStatus(m);",
      'Missing.Req q = new Missing.Req();\nq.ids.add(X);\nMissing.cancel(q);',
      'Missing.Req q = new Missing.Req();\nq.order.id = X;\nMissing.cancel(q);',
      "JSONGenerator g = JSON.createGenerator(true);\ng.writeStringField('id', X);\nMissing.cancel(g.getAsString());",
      "Map<String, Object> m = new Map<String, Object>();\n((Map<String, Object>) m.get('a')).put('id', X);\nMissing.cancel(m);",
      'Missing.Dto d = new Missing.Dto();\nMissing.Dto e = d;\ne.id = X;\nMissing.cancel(d);',
      'Missing.Dto d = new Missing.Dto();\nfor (Missing.Part p : d.parts) { p.id = X; }\nMissing.cancel(d);',
      'Builder b = new Builder();\nb.fill(X);\nMissing.cancel(b.text);',
    ]) {
      const classes = [cls('Builder', "public String text = '';\npublic void fill(String v) { text += v; }")];
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.orderNumber'), classes }), READ, apex);
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.contactId'), classes }), [], apex);
    }
  });

  it('keeps track of chat input held in the fields of an object', () => {
    const job = (send: string): string => `class Job { String id; List<String> ids = new List<String>(); Job() {} Job(String i) { this.id = i; } void setId(String i) { id = i; } void add(String i) { this.ids.add(i); } void go() { ${send} } }`;
    for (const [apex, send] of [
      ['new Job(X).go();', 'Missing.cancel(this.id);'],
      ['new Job(X).go();', 'Missing.cancel(this);'],
      ['Job j = new Job();\nj.add(X);\nj.go();', 'Missing.cancel(this.ids);'],
      ['Job j = new Job();\nj.setId(X);\nMissing.cancel(j);', ''],
    ]) {
      for (const where of [{ members: job(send) }, { classes: [`public ${job(send)}`] }]) {
        assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.orderNumber'), ...where }), READ, apex + send);
        assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.contactId'), ...where }), [], apex + send);
      }
    }
  });

  it('counts a field that is set from outside its class', () => {
    const inner = (name: string): string => `class ${name} { String who; List<String> ids = new List<String>(); ${name}(String w) { this.who = w; this.ids.add(w); } void go() { List<Order> o = [SELECT Id FROM Order WHERE ContactId = :this.who]; List<Case> k = [SELECT Id FROM Case WHERE ContactId IN :ids]; } }`;
    for (const apex of ['Inner b = new Inner(r.contactId);\nb.who = X;\nb.go();', 'Inner b = new Inner(r.contactId);\nOther o2 = new Other(X);\nb.go();', 'Inner b = new Inner(r.contactId);\nb.ids.add(X);\nb.go();']) {
      const members = inner('Inner') + inner('Other');
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.orderNumber'), members }), READ, apex);
      // In the action's own file, what is passed to a constructor is never trusted
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.contactId'), members }), READ, apex);
      const classes = [`public ${inner('Inner')}`, `public ${inner('Other')}`];
      const expected = apex.includes('Other') ? [] : READ;
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.orderNumber'), classes }), expected, apex);
      assert.deepEqual(check({ apex: PROFILE + apex.replace('X', 'r.contactId'), classes }), [], apex);
    }
  });

  it('notices other ways to change a field', () => {
    const finder = "Finder { public String who; public List<String> ids = new List<String>(); public Finder(String w) { this.who = w; this.ids.add(w); } public void go() { List<Order> o = [SELECT Id FROM Order WHERE ContactId = :who]; List<Case> k = [SELECT Id FROM Case WHERE ContactId IN :ids]; } }";
    for (const write of [
      'Object x = b;\n((Finder) x).who = X;',
      'b = (Finder) JSON.deserialize(X, Finder.class);',
      'b.ids[0] = X;',
      'List<String> z = b.ids;\nz.add(X);',
      'List<String> z = b.ids;\nz.addAll(new List<String>{ X });',
    ]) {
      const apex = `${PROFILE}Finder b = new Finder(r.contactId);\n${write.replace('X', 'r.orderNumber')}\nb.go();`;
      assert.deepEqual(check({ apex, classes: [`public class ${finder}`] }), READ, write);
      assert.deepEqual(check({ apex, members: `public class ${finder}` }), READ, write);
    }
    const parts = ['public virtual class Base { public String who; }', 'public class Sub extends Base { public Sub(String w) { who = w; } public void go() { List<Order> o = [SELECT Id FROM Order WHERE ContactId = :who]; } }'];
    const run = `${PROFILE}Sub b = new Sub(r.contactId);\nY\nb.go();`;
    assert.deepEqual(check({ apex: run.replace('Y', 'b.who = r.orderNumber;'), classes: parts }), READ);
    assert.deepEqual(check({ apex: run.replace('Y', ''), classes: parts }), []);
    const own = { members: 'static String who;\nstatic void go() { List<Order> o = [SELECT Id FROM Order WHERE ContactId = :who]; }' };
    assert.deepEqual(check({ apex: `${PROFILE}who = r.contactId;\nWorkService.who = r.orderNumber;\ngo();`, ...own }), READ);
    assert.deepEqual(check({ apex: `${PROFILE}who = r.contactId;\ngo();`, ...own }), []);
  });

  it('reports calls nested too deeply to follow, instead of failing', () => {
    const chain = Array.from({ length: 3000 }, (_, i) => cls(`K${i}`, `public static void go(String a) { ${i < 2999 ? `K${i + 1}.go(a);` : 'delete new Order(Id = a);'} }`));
    const { findings, gaps } = analyze({ apex: `${PROFILE}K0.go(r.orderNumber);`, classes: chain });
    assert.deepEqual(findings.map((f) => f.ruleId), ['SBC-001b']);
    assert.match(gaps.map((g) => g.reason).join(), /'K100\.go'/);
  });

  it('names the call in the finding and in a coverage gap', () => {
    const { findings, gaps } = analyze({ apex: `${PROFILE}OrderCancelService.cancel(r.orderNumber);` });
    assert.match(findings[0].evidence, /could not be followed: OrderCancelService\.cancel/);
    assert.equal(gaps.length, 1);
    assert.match(gaps[0].reason, /'WorkService' calls 'OrderCancelService\.cancel'/);
  });

  it('keeps a gap but no finding when only the trusted ID is passed', () => {
    const result = analyze({ apex: `${PROFILE}OrderCancelService.notify(r.contactId, c.Id, 'text');` });
    assert.deepEqual(result.findings, []);
    assert.equal(result.gaps.length, 1);
  });

  it('rates it by the action when nothing else touches records', () => {
    const apex = 'OrderCancelService.run(r.orderNumber);';
    assert.deepEqual(check({ apex, bindings: ['orderNumber = ...'] }), ['SBC-001 medium']);
    assert.deepEqual(check({ apex, bindings: ['orderNumber = ...'], action: 'cancel_order' }), ['SBC-001 high']);
    assert.deepEqual(check({ apex, action: 'cancel_order' }), ['SBC-001b high']);
  });

  it('does not report platform classes and methods', () => {
    const apex = `${PROFILE}String n = String.valueOf(r.orderNumber).trim().toUpperCase().replace('A', 'B');
List<String> parts = n.split(',');
parts.sort();
Map<String, Object> body = new Map<String, Object>{ 'n' => parts[0] };
System.debug(JSON.serialize(body));
Integer i = Integer.valueOf(n.substring(0, 2)).intValue();
c.put('Description', n);
c.addError(n);
Policy__mdt p = Policy__mdt.getInstance(n);
Pattern.compile('[0-9]+').matcher(n).matches();
Contact[] list1 = new Contact[]{ c };
list1.add(c);
List<Task> tasks = new List<Task>();
insert as user tasks;
tasks.add(new Task(Subject = n));
String either = (r.orderNumber == null ? '' : r.orderNumber).trim() + (r.orderNumber ?? 'x').replace('a', n);
Level level = Level.valueOf(n);
Entitlement e1 = new Entitlement();
e1.put('Name', n);
Boolean same = c.LastName.contains(n) || (n + 'x').contains(n) || 'abc'.contains(n) || tasks[0].Subject.equals(n) || new Set<String>{ 'a' }.contains(n);
String type = WorkService.class.getName() + Contact.SObjectType.getDescribe().getName();
if (n == 'X') { throw new WorkException(n); }
try { parts.clear(); } catch (WorkException e) { c.addError(e.getMessage() + n); }
Order copy = new Order(OrderNumber = n);
if (String.isBlank(n)) { throw new AuraHandledException(n); }`;
    const { findings, gaps } = analyze({ apex, members: 'public class WorkException extends Exception {}\npublic enum Level { LOW, HIGH }' });
    assert.deepEqual([findings.map((f) => f.severity), gaps], [['medium'], []]);
  });
});

describe('approvals (#83)', () => {
  const approve = (id: string): string => `Approval.ProcessWorkitemRequest q = new Approval.ProcessWorkitemRequest();\nq.setAction('Approve');\nq.setWorkitemId(${id});\nApproval.process(q);`;

  it('treats an approval as a change to the chosen record', () => {
    assert.deepEqual(check({ apex: PROFILE + approve('r.orderNumber') }), CHANGE);
    const own = 'Order o = [SELECT Id FROM Order WHERE ContactId = :r.contactId LIMIT 1];\n';
    assert.deepEqual(check({ apex: `${own}Approval.ProcessSubmitRequest q = new Approval.ProcessSubmitRequest();\nq.setObjectId(o.Id);\nApproval.process(q);` }), OWN_CHANGE);
    assert.deepEqual(check({ apex: `${own}Approval.lock(o.Id);` }), OWN_CHANGE);
    assert.deepEqual(check({ apex: `${own}Approval.unlock(r.orderNumber);` }), CHANGE);
    assert.deepEqual(check({ apex: approve('r.orderNumber'), bindings: ['orderNumber = ...'] }), ['SBC-001 critical', 'SBC-002 high']);
  });

  it('follows it into another class', () => {
    const approver = cls('Approver', `public static void approve(String id) { ${approve('id')} }`);
    assert.deepEqual(check({ apex: `${PROFILE}Approver.approve(r.orderNumber);`, classes: [approver] }), CHANGE);
  });
});
