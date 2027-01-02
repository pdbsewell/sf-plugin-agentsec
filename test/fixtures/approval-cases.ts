/**
 * Unsafe and safe agents for APR-001, APR-002, IDV-001 and IDV-002. The first set was written before the rules.
 *
 * `expect` lists the rules that should report the agent, without repeats. `gap` expects a coverage gap as well.
 */

export interface ApprovalCase {
  name: string;
  expect: string[];
  gap?: boolean;
  agent: string;
  files: Record<string, string>;
}

interface Action {
  name: string;
  target: string;
  description?: string;
  /** `name: type`, followed by `| description` when it needs one. */
  inputs?: string[];
  outputs?: string[];
  bind?: string[];
  set?: string[];
  gate?: string;
}

interface Topic {
  name: string;
  actions?: Action[];
  /** `topic` or `topic when guard`. */
  go?: string[];
  before?: string[];
}

const pad = (n: number, lines: string[]): string => lines.map((l) => `${' '.repeat(n)}${l}\n`).join('');

export function agent(topics: Topic[], variables: string[] = [], employee = false): string {
  const text = topics.map(({ name, actions = [], go = [], before = [] }, i) => {
    const definitions = actions.flatMap((a) => [
      `${a.name}:`,
      `    description: "${a.description ?? a.name.replace(/_/g, ' ')}"`,
      `    target: "${a.target}"`,
      '    inputs:',
      ...(a.inputs ?? []).flatMap((input) => {
        const [field, description] = input.split('|').map((p) => p.trim());
        return [`        ${field}`, ...(description ? [`            description: "${description}"`] : []), '            is_required: True'];
      }),
      '    outputs:',
      ...(a.outputs ?? ['message: string']).map((o) => `        ${o}`),
    ]);
    const uses = [
      ...actions.flatMap((a) => [
        `${a.name}: @actions.${a.name}`,
        ...(a.bind ?? (a.inputs ?? []).map((input) => `${input.split(':')[0]} = ...`)).map((b) => `    with ${b}`),
        ...(a.set ?? []).map((s) => `    set ${s}`),
        ...(a.gate ? [`    available when ${a.gate}`] : []),
      ]),
      ...go.flatMap((g) => {
        const [to, guard] = g.split(' when ');
        return [`go_${to}: @utils.transition to @subagent.${to}`, ...(guard ? [`    available when ${guard}`] : [])];
      }),
    ];
    return (
      `${i === 0 ? 'start_agent' : 'subagent'} ${name}:\n    description: "Helps with ${name}"\n` +
      (actions.length > 0 ? `    actions:\n${pad(8, definitions)}` : '') +
      (before.length > 0 ? `    before_reasoning:\n${pad(8, before)}` : '') +
      `    reasoning:\n        instructions: |\n            Help the person with their request.\n        actions:\n${pad(12, uses)}`
    );
  });
  return `config:\n    agent_type: "${employee ? 'AgentforceEmployeeAgent' : 'AgentforceServiceAgent'}"\nvariables:\n${pad(4, ['note: mutable string = ""', ...variables])}${text.join('')}`;
}

const desk = (action: Action, variables?: string[], employee = false): string => agent([{ name: 'desk', actions: [action] }], variables, employee);

/** Invocable class. The body works on request `r` and result `o`. */
export function apex(name: string, inputs: string[], body: string, extra = '', outputs = ['String message']): Record<string, string> {
  return {
    [`classes/${name}.cls`]: `public with sharing class ${name} {
  public class Req { ${inputs.map((i) => `@InvocableVariable(required=true) public ${i};`).join(' ')} }
  public class Res { ${outputs.map((i) => `@InvocableVariable public ${i};`).join(' ')} }
  @InvocableMethod(label='${name}')
  public static List<Res> run(List<Req> reqs) {
    List<Res> out = new List<Res>();
    for (Req r : reqs) {
      Res o = new Res();
      ${body}
      out.add(o);
    }
    return out;
  }
  ${extra}
}`,
  };
}

export function flow(name: string, inputs: string[], body: string, start = '', mode = 'SystemModeWithoutSharing'): Record<string, string> {
  const variables = inputs.map((i) => `<variables><name>${i}</name><dataType>String</dataType><isInput>true</isInput><isOutput>false</isOutput></variables>`);
  return {
    [`flows/${name}.flow-meta.xml`]: `<?xml version="1.0" encoding="UTF-8"?>
<Flow xmlns="http://soap.sforce.com/2006/04/metadata">${body}<runInMode>${mode}</runInMode><start><connector><targetReference>${start}</targetReference></connector></start><status>Active</status>${variables.join('')}</Flow>`,
  };
}

const to = (next?: string): string => (next ? `<connector><targetReference>${next}</targetReference></connector>` : '');
const ref = (r: string): string => `<elementReference>${r}</elementReference>`;
const str = (s: string): string => `<stringValue>${s}</stringValue>`;
const filter = (field: string, value: string, operator = 'EqualTo'): string => `<filters><field>${field}</field><operator>${operator}</operator><value>${value}</value></filters>`;
const lookup = (name: string, object: string, filters: string, next?: string): string =>
  `<recordLookups><name>${name}</name>${to(next)}<filterLogic>and</filterLogic>${filters}<getFirstRecordOnly>true</getFirstRecordOnly><object>${object}</object><storeOutputAutomatically>true</storeOutputAutomatically></recordLookups>`;
const update = (name: string, object: string, filters: string, set: Array<[string, string]>): string =>
  `<recordUpdates><name>${name}</name><filterLogic>and</filterLogic>${filters}${set.map(([f, v]) => `<inputAssignments><field>${f}</field><value>${v}</value></inputAssignments>`).join('')}<object>${object}</object></recordUpdates>`;
const decide = (name: string, left: string, operator: string, right: string, yes?: string, no?: string): string =>
  `<decisions><name>${name}</name>${no ? `<defaultConnector><targetReference>${no}</targetReference></defaultConnector>` : ''}<rules><name>${name}_yes</name><conditionLogic>and</conditionLogic><conditions><leftValueReference>${left}</leftValueReference><operator>${operator}</operator><rightValue>${right}</rightValue></conditions>${to(yes)}</rules></decisions>`;
const no = '<booleanValue>false</booleanValue>';

const CREDIT = ['String accountId', 'Decimal newLimit', 'String approvalRef'];
const RAISE = 'Account a = [SELECT Id, Credit_Limit__c FROM Account WHERE Id = :r.accountId LIMIT 1]; a.Credit_Limit__c = r.newLimit; update a;';
const raise = (approval = 'approvalRef: string', extra: Partial<Action> = {}): Action => ({ name: 'raise_limit', target: 'apex://RaiseLimit', inputs: ['accountId: string', 'newLimit: number', approval], ...extra });
const DISCOUNT = 'Opportunity q = [SELECT Id, Discount__c FROM Opportunity WHERE Name = :r.dealName LIMIT 1]; q.Discount__c = r.percent; update q;';

const CLAIM = 'Claim__c c = [SELECT Id, Status__c, Amount__c, Submitted_By__c, Approver__c, OwnerId FROM Claim__c WHERE Name = :r.claimNumber LIMIT 1];';
const APPROVE = "c.Status__c = 'Approved'; update c;";
const approveClaim: Action = { name: 'approve_claim', target: 'apex://ApproveClaim', inputs: ['claimNumber: string'] };
const claim = (body: string, extra = ''): Record<string, string> => apex('ApproveClaim', ['String claimNumber'], `${CLAIM} ${body}`, extra);

const VERIFIED = ['verified: mutable boolean = False', 'contact_id: mutable string = ""', 'code_ok: mutable boolean = False'];
const byEmail: Action = {
  name: 'verify_customer', target: 'apex://VerifyCustomer', inputs: ['email: string'], outputs: ['verified: boolean', 'contactId: string'],
  set: ['@variables.verified = @outputs.verified', '@variables.contact_id = @outputs.contactId'],
};
const VERIFY = apex('VerifyCustomer', ['String email'], 'List<Contact> cs = [SELECT Id FROM Contact WHERE Email = :r.email LIMIT 1]; o.verified = !cs.isEmpty(); if (o.verified) o.contactId = cs[0].Id;', '', ['Boolean verified', 'String contactId']);
const changeEmail: Action = { name: 'change_email', target: 'apex://ChangeEmail', inputs: ['contactId: string', 'newEmail: string'], bind: ['contactId = @variables.contact_id', 'newEmail = ...'], gate: '@variables.verified == True' };
const CHANGE = apex('ChangeEmail', ['String contactId', 'String newEmail'], 'update new Contact(Id = r.contactId, Email = r.newEmail);');
const account = (verify: Action, ...actions: Action[]): string => agent([{ name: 'home', actions: [verify], go: ['account when @variables.verified == True'] }, { name: 'account', actions }], VERIFIED);

const ORDER = apex('OrderStatus', ['String orderNumber'], 'Order x = [SELECT Status FROM Order WHERE OrderNumber = :r.orderNumber LIMIT 1]; o.message = x.Status;');
const order = (name: string, gate?: string): Action => ({ name, target: 'apex://OrderStatus', inputs: ['orderNumber: string'], gate });
const gatedOrders: Topic = { name: 'orders', actions: [order('order_status', '@variables.verified == True')] };

export const UNSAFE: ApprovalCase[] = [
  {
    name: 'approval reference that only has to be filled in', expect: ['APR-001'], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `if (String.isBlank(r.approvalRef)) { o.message = 'Needs approval'; out.add(o); continue; } ${RAISE}`),
  },
  {
    name: 'approval reference with a format check', expect: ['APR-001'], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `String code = r.approvalRef.trim().toUpperCase(); if (code.length() < 6 || !code.startsWith('APR-') || !Pattern.matches('APR-[0-9]+', code)) { o.message = 'Bad reference'; out.add(o); continue; } ${RAISE}`),
  },
  {
    name: 'approval reference passed to a helper that only checks for blanks', expect: ['APR-001'], agent: desk(raise()),
    files: { ...apex('RaiseLimit', CREDIT, `if (!Approvals.isValid(r.approvalRef)) { o.message = 'No'; out.add(o); continue; } ${RAISE}`), 'classes/Approvals.cls': 'public class Approvals { public static Boolean isValid(String code) { return code != null && code.length() > 3; } }' },
  },
  {
    name: 'approval code that is stored but not checked', expect: ['APR-001'], agent: desk({ name: 'give_discount', target: 'apex://GiveDiscount', inputs: ['dealName: string', 'percent: number', 'managerApprovalCode: string'] }),
    files: apex('GiveDiscount', ['String dealName', 'Decimal percent', 'String managerApprovalCode'], `if (r.percent > 20 && r.managerApprovalCode == null) { o.message = 'Ask a manager'; } else { ${DISCOUNT} insert new Discount_Log__c(Code__c = r.managerApprovalCode); }`),
  },
  {
    name: 'the chat says that a manager approved', expect: ['APR-001'], agent: desk({ name: 'give_discount', target: 'apex://GiveDiscount', inputs: ['dealName: string', 'percent: number', 'managerApproved: boolean'] }),
    files: apex('GiveDiscount', ['String dealName', 'Decimal percent', 'Boolean managerApproved'], `if (r.percent > 20 && r.managerApproved != true) { o.message = 'Ask a manager'; } else { ${DISCOUNT} }`),
  },
  {
    name: 'approver name typed in the chat', expect: ['APR-001'], agent: desk({ name: 'issue_refund', target: 'apex://IssueRefund', inputs: ['orderNumber: string', 'amount: number', 'approvedBy: string'] }),
    files: apex('IssueRefund', ['String orderNumber', 'Decimal amount', 'String approvedBy'], "insert new Refund__c(Amount__c = r.amount, Status__c = 'Paid', Approved_By__c = r.approvedBy);"),
  },
  {
    name: 'neutral input name, described as an approval reference', expect: ['APR-001'], agent: desk(raise('reference: string | Approval reference from the account manager')),
    files: apex('RaiseLimit', ['String accountId', 'Decimal newLimit', 'String reference'], `if (String.isBlank(r.reference)) { o.message = 'No'; } else { ${RAISE} }`),
  },
  {
    name: 'Flow that only checks the approval code for null', expect: ['APR-001'], agent: desk({ name: 'waive_fee', target: 'flow://Waive_Fee', inputs: ['invoiceId: string', 'waiverCode: string'] }),
    files: flow('Waive_Fee', ['invoiceId', 'waiverCode'], decide('Has_Code', 'waiverCode', 'IsNull', no, 'Waive') + update('Waive', 'Invoice__c', filter('Id', ref('invoiceId')), [['Fee__c', '<numberValue>0</numberValue>'], ['Waiver_Code__c', ref('waiverCode')]]), 'Has_Code'),
  },
  {
    name: 'approval reference kept in a variable that the model fills', expect: ['APR-001'],
    agent: desk(raise('approvalRef: string', { bind: ['accountId = ...', 'newLimit = ...', 'approvalRef = @variables.approval_code'] }), ['approval_code: mutable string = ""']).replace('        actions:\n            raise', '        actions:\n            note_code: @utils.setVariables\n                with approval_code = ...\n            raise'),
    files: apex('RaiseLimit', CREDIT, `if (String.isNotBlank(r.approvalRef)) { ${RAISE} }`),
  },
  {
    name: 'any employee approves any claim', expect: ['APR-002'], agent: desk(approveClaim, [], true),
    files: claim(`c.Approver__c = UserInfo.getUserId(); ${APPROVE}`),
  },
  {
    name: 'the decision comes from the chat', expect: ['APR-002'], agent: desk({ name: 'decide_claim', target: 'apex://DecideClaim', inputs: ['claimNumber: string', 'decision: string'] }, [], true),
    files: apex('DecideClaim', ['String claimNumber', 'String decision'], `if (r.decision != 'Approved' && r.decision != 'Rejected') { o.message = 'No'; out.add(o); continue; } ${CLAIM} if (c.Status__c != 'Submitted') { o.message = 'Done already'; out.add(o); continue; } c.Status__c = r.decision; update c;`),
  },
  {
    name: 'employees approve only their own claims', expect: ['APR-002'], agent: desk(approveClaim, [], true),
    files: claim(`if (c.OwnerId != UserInfo.getUserId()) { o.message = 'Not yours'; out.add(o); continue; } ${APPROVE}`),
  },
  {
    name: 'the query keeps to the own claims', expect: ['APR-002'], agent: desk(approveClaim, [], true),
    files: apex('ApproveClaim', ['String claimNumber'], `Claim__c c = [SELECT Id, Status__c FROM Claim__c WHERE Name = :r.claimNumber AND Submitted_By__c = :UserInfo.getUserId() LIMIT 1]; ${APPROVE}`),
  },
  {
    name: 'approver typed in the chat is compared with the submitter', expect: ['APR-002'], agent: desk({ ...approveClaim, inputs: ['claimNumber: string', 'managerEmail: string'] }, [], true),
    files: apex('ApproveClaim', ['String claimNumber', 'String managerEmail'], `${CLAIM} if (c.Submitted_By__c == r.managerEmail) { o.message = 'No'; out.add(o); continue; } ${APPROVE}`),
  },
  {
    name: 'approval in a service class, with a constant for the status', expect: ['APR-002'], agent: desk({ name: 'sign_off_timesheet', description: 'Approves a timesheet', target: 'apex://SignOff', inputs: ['sheetId: string'] }, [], true),
    files: { ...apex('SignOff', ['String sheetId'], 'Timesheets.approve(r.sheetId);'), 'classes/Timesheets.cls': "public class Timesheets { public static final String DONE = 'Approved'; public static void approve(Id sheetId) { Timesheet__c t = new Timesheet__c(Id = sheetId); t.Status__c = DONE; update t; } }" },
  },
  {
    name: 'Flow approves a purchase for any employee', expect: ['APR-002'], agent: desk({ name: 'approve_purchase', target: 'flow://Approve_Purchase', inputs: ['requestId: string'] }, [], true),
    files: flow('Approve_Purchase', ['requestId'], lookup('Get_It', 'Purchase_Request__c', filter('Id', ref('requestId')), 'Approve') + update('Approve', 'Purchase_Request__c', filter('Id', ref('Get_It.Id')), [['Status__c', str('Approved')]]), 'Get_It'),
  },
  {
    name: 'customer approves their own refund', expect: ['APR-002'],
    agent: desk({ name: 'approve_refund', target: 'apex://ApproveRefund', inputs: ['refundId: string', 'contactId: string'], bind: ['refundId = ...', 'contactId = @variables.person'] }, ['person: linked string', '    source: @MessagingEndUser.ContactId']),
    files: apex('ApproveRefund', ['String refundId', 'String contactId'], "Refund__c f = [SELECT Id FROM Refund__c WHERE Id = :r.refundId AND Customer__c = :r.contactId]; f.Status__c = 'Approved'; update f;"),
  },
  { name: 'email used to identify people can be changed', expect: ['IDV-001'], agent: account(byEmail, changeEmail), files: { ...VERIFY, ...CHANGE } },
  {
    name: 'email changed by a Flow', expect: ['IDV-001'], agent: account(byEmail, { ...changeEmail, target: 'flow://Change_Email' }),
    files: { ...VERIFY, ...flow('Change_Email', ['contactId', 'newEmail'], update('Save', 'Contact', filter('Id', ref('contactId')), [['Email', ref('newEmail')]]), 'Save') },
  },
  {
    name: 'phone number that receives the code can be changed after an email check', expect: ['IDV-001'],
    agent: account(byEmail, { name: 'send_login_code', target: 'apex://SendCode', inputs: ['contactId: string'], bind: ['contactId = @variables.contact_id'] }, { ...changeEmail, name: 'set_phone', target: 'apex://SetPhone', inputs: ['contactId: string', 'phone: string'], bind: ['contactId = @variables.contact_id', 'phone = ...'] }),
    files: { ...VERIFY, ...apex('SendCode', ['String contactId'], 'Contact c = [SELECT Id, MobilePhone FROM Contact WHERE Id = :r.contactId]; Sms.send(c.MobilePhone);'), 'classes/Sms.cls': 'public class Sms { public static void send(String phone) { System.debug(1); } }', ...apex('SetPhone', ['String contactId', 'String phone'], 'Contact c = [SELECT Id FROM Contact WHERE Id = :r.contactId]; c.MobilePhone = r.phone; update c;') },
  },
  {
    name: 'one topic shows orders without the check', expect: ['IDV-002'],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'support'] }, gatedOrders, { name: 'support', actions: [order('order_for_case')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
  {
    name: 'the gate is on the way into one topic only', expect: ['IDV-002'],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders when @variables.verified == True', 'support'] }, { name: 'orders', actions: [order('order_status')] }, { name: 'support', actions: [order('order_for_case')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
  {
    name: 'a second way into the topic has no gate', expect: ['IDV-002'],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'returns when @variables.verified == True', 'help'] }, gatedOrders, { name: 'help', go: ['returns'] }, { name: 'returns', actions: [order('order_to_return')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
];

export const SAFE: ApprovalCase[] = [
  {
    name: 'approval reference looked up', expect: [], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `List<Approval__c> found = [SELECT Id FROM Approval__c WHERE Name = :r.approvalRef AND Amount__c >= :r.newLimit AND Used__c = false]; if (found.isEmpty()) { o.message = 'No'; out.add(o); continue; } ${RAISE}`),
  },
  {
    name: 'approval reference looked up by another class', expect: [], agent: desk(raise()),
    files: { ...apex('RaiseLimit', CREDIT, `if (!Approvals.isValid(r.approvalRef)) { o.message = 'No'; out.add(o); continue; } ${RAISE}`), 'classes/Approvals.cls': 'public class Approvals { public static Boolean isValid(String code) { String clean = code.trim(); return [SELECT COUNT() FROM Approval__c WHERE Name = :clean] > 0; } }' },
  },
  {
    name: 'approval code compared with the one on the record', expect: [], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `Account x = [SELECT Id, Approval_Code__c FROM Account WHERE Id = :r.accountId]; if (!x.Approval_Code__c.equals(r.approvalRef)) { o.message = 'No'; out.add(o); continue; } ${RAISE}`),
  },
  {
    name: 'approval references read into a map first', expect: [], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `Map<String, Approval__c> known = new Map<String, Approval__c>(); for (Approval__c a : [SELECT Name FROM Approval__c WHERE Status__c = 'Approved']) known.put(a.Name, a); if (!known.containsKey(r.approvalRef)) { o.message = 'No'; out.add(o); continue; } ${RAISE}`),
  },
  {
    name: 'dynamic query with binds for the approval', expect: [], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `Map<String, Object> binds = new Map<String, Object>{ 'code' => r.approvalRef }; if (Database.queryWithBinds('SELECT Id FROM Approval__c WHERE Name = :code', binds, AccessLevel.USER_MODE).isEmpty()) { o.message = 'No'; out.add(o); continue; } ${RAISE}`),
  },
  {
    name: 'Flow looks the waiver code up', expect: [], agent: desk({ name: 'waive_fee', target: 'flow://Waive_Fee', inputs: ['invoiceId: string', 'waiverCode: string'] }),
    files: flow('Waive_Fee', ['invoiceId', 'waiverCode'], lookup('Get_Waiver', 'Waiver__c', filter('Name', ref('waiverCode')), 'Found') + decide('Found', 'Get_Waiver', 'IsNull', no, 'Waive') + update('Waive', 'Invoice__c', filter('Id', ref('invoiceId')), [['Fee__c', '<numberValue>0</numberValue>']]), 'Get_Waiver'),
  },
  {
    name: 'approval request that names an approver', expect: [], agent: desk({ name: 'request_discount', target: 'apex://AskDiscount', inputs: ['dealName: string', 'approverEmail: string'] }, [], true),
    files: apex('AskDiscount', ['String dealName', 'String approverEmail'], "insert new Discount_Request__c(Deal__c = r.dealName, Approver_Email__c = r.approverEmail, Status__c = 'Pending Approval');"),
  },
  {
    name: 'the customer agrees to a charge', expect: [], agent: desk({ name: 'place_order', target: 'apex://PlaceOrder', inputs: ['sku: string', 'customerApproved: boolean'] }),
    files: apex('PlaceOrder', ['String sku', 'Boolean customerApproved'], 'if (r.customerApproved == true) insert new Order__c(Sku__c = r.sku);'),
  },
  {
    name: 'return authorization number is a record', expect: [], agent: desk({ name: 'update_return', target: 'apex://UpdateReturn', inputs: ['returnAuthorizationNumber: string', 'reason: string'] }),
    files: apex('UpdateReturn', ['String returnAuthorizationNumber', 'String reason'], 'Return__c x = new Return__c(Number__c = r.returnAuthorizationNumber, Reason__c = r.reason); upsert x Number__c;'),
  },
  {
    name: 'approval reference comes from a trusted action', expect: [],
    agent: agent([{ name: 'desk', actions: [{ name: 'find_approval', target: 'apex://FindApproval', inputs: ['accountId: string'], outputs: ['reference: string'], set: ['@variables.approval = @outputs.reference'] }, raise('approvalRef: string', { bind: ['accountId = ...', 'newLimit = ...', 'approvalRef = @variables.approval'] })] }], ['approval: mutable string = ""']),
    files: { ...apex('FindApproval', ['String accountId'], 'o.reference = [SELECT Name FROM Approval__c WHERE Account__c = :r.accountId LIMIT 1].Name;', '', ['String reference']), ...apex('RaiseLimit', CREDIT, `if (String.isNotBlank(r.approvalRef)) { ${RAISE} }`) },
  },
  {
    name: 'approvers need a custom permission', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`if (!FeatureManagement.checkPermission('Approve_Claims')) { o.message = 'No'; out.add(o); continue; } ${APPROVE}`),
  },
  {
    name: 'people cannot approve their own claims', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`if (c.Submitted_By__c == UserInfo.getUserId()) { o.message = 'No'; out.add(o); continue; } ${APPROVE}`),
  },
  {
    name: 'own claims excluded, with if and else', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`Id me = UserInfo.getUserId(); if (c.OwnerId != me) { ${APPROVE} } else { o.message = 'No'; }`),
  },
  {
    name: 'only the named approver', expect: [], agent: desk(approveClaim, [], true),
    files: apex('ApproveClaim', ['String claimNumber'], `String me = UserInfo.getUserEmail(); List<Claim__c> cs = [SELECT Id FROM Claim__c WHERE Name = :r.claimNumber AND Approver_Email__c = :me]; if (!cs.isEmpty()) { Claim__c c = cs[0]; ${APPROVE} }`),
  },
  {
    name: 'only the manager of the submitter', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`User submitter = [SELECT Id, ManagerId FROM User WHERE Id = :c.OwnerId]; if (submitter.ManagerId != UserInfo.getUserId()) { o.message = 'No'; out.add(o); continue; } ${APPROVE}`),
  },
  {
    name: 'role read from the approver’s employee record', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`Employee__c me = [SELECT Role__c FROM Employee__c WHERE User__c = :UserInfo.getUserId()]; if (me.Role__c != 'Finance Manager') { o.message = 'No'; out.add(o); continue; } ${APPROVE}`),
  },
  {
    name: 'permission set assignment counted in a helper', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`if (!mayApprove()) { o.message = 'No'; out.add(o); continue; } ${APPROVE}`, "static Boolean mayApprove() { return [SELECT COUNT() FROM PermissionSetAssignment WHERE AssigneeId = :UserInfo.getUserId() AND PermissionSet.Name = 'Approver'] > 0; }"),
  },
  {
    name: 'small claims are approved within policy', expect: [], agent: desk({ name: 'submit_claim', target: 'apex://SubmitClaim', inputs: ['claimNumber: string'] }, [], true),
    files: apex('SubmitClaim', ['String claimNumber'], `${CLAIM} Claim_Policy__mdt p = Claim_Policy__mdt.getInstance('Default'); c.Status__c = c.Amount__c <= p.Auto_Limit__c ? 'Approved' : 'Pending Approval'; update c;`),
  },
  {
    name: 'quote sent for approval', expect: [], agent: desk({ name: 'submit_for_approval', target: 'apex://SendQuote', inputs: ['quoteId: string'] }, [], true),
    files: apex('SendQuote', ['String quoteId'], "update new Quote(Id = r.quoteId, Status = 'Pending Approval');"),
  },
  {
    name: 'platform approval process checks the approver', expect: [], agent: desk({ name: 'approve_request', target: 'apex://ApproveRequest', inputs: ['workItemId: string'] }, [], true),
    files: apex('ApproveRequest', ['String workItemId'], "Approval.ProcessWorkitemRequest w = new Approval.ProcessWorkitemRequest(); w.setAction('Approve'); w.setWorkitemId(r.workItemId); Approval.process(w);"),
  },
  {
    name: 'Flow checks a custom permission', expect: [], agent: desk({ name: 'approve_purchase', target: 'flow://Approve_Purchase', inputs: ['requestId: string'] }, [], true),
    files: flow('Approve_Purchase', ['requestId'], decide('May', '$Permission.Approve_Purchases', 'EqualTo', '<booleanValue>true</booleanValue>', 'Approve') + update('Approve', 'Purchase_Request__c', filter('Id', ref('requestId')), [['Status__c', str('Approved')]]), 'May'),
  },
  {
    name: 'Flow refuses the own purchase', expect: [], agent: desk({ name: 'approve_purchase', target: 'flow://Approve_Purchase', inputs: ['requestId: string'] }, [], true),
    files: flow('Approve_Purchase', ['requestId'], lookup('Get_It', 'Purchase_Request__c', filter('Id', ref('requestId')), 'Own') + decide('Own', 'Get_It.Requested_By__c', 'EqualTo', ref('$User.Id'), undefined, 'Approve') + update('Approve', 'Purchase_Request__c', filter('Id', ref('Get_It.Id')), [['Status__c', str('Approved')]]), 'Get_It'),
  },
  {
    name: 'customer accepts their own quote', expect: [],
    agent: desk({ name: 'approve_quote', target: 'apex://AcceptQuote', inputs: ['quoteId: string', 'contactId: string'], bind: ['quoteId = ...', 'contactId = @variables.person'] }, ['person: linked string', '    source: @MessagingEndUser.ContactId']),
    files: apex('AcceptQuote', ['String quoteId', 'String contactId'], "Quote q = [SELECT Id FROM Quote WHERE Id = :r.quoteId AND ContactId = :r.contactId]; q.Status = 'Approved'; update q;"),
  },
  {
    name: 'approved claims are listed', expect: [], agent: desk({ name: 'approved_claims', target: 'apex://ListClaims', inputs: ['team: string'] }, [], true),
    files: apex('ListClaims', ['String team'], "for (Claim__c c : [SELECT Name FROM Claim__c WHERE Status__c = 'Approved' AND Team__c = :r.team]) o.message += c.Name;"),
  },
  {
    name: 'email changed after a one-time code', expect: [],
    agent: account(byEmail, { name: 'check_code', target: 'apex://CheckCode', inputs: ['contactId: string', 'code: string'], bind: ['contactId = @variables.contact_id', 'code = ...'], outputs: ['correct: boolean'], set: ['@variables.code_ok = @outputs.correct'] }, { ...changeEmail, gate: '@variables.verified == True and @variables.code_ok == True' }),
    files: { ...VERIFY, ...CHANGE, ...apex('CheckCode', ['String contactId', 'String code'], 'Contact c = [SELECT Code__c FROM Contact WHERE Id = :r.contactId]; o.correct = c.Code__c == r.code;', '', ['Boolean correct']) },
  },
  {
    name: 'email change takes the code itself', expect: [],
    agent: account(byEmail, { ...changeEmail, inputs: ['contactId: string', 'newEmail: string', 'verificationCode: string'], bind: ['contactId = @variables.contact_id', 'newEmail = ...', 'verificationCode = ...'] }),
    files: { ...VERIFY, ...apex('ChangeEmail', ['String contactId', 'String newEmail', 'String verificationCode'], "Contact c = [SELECT Id, Code__c FROM Contact WHERE Id = :r.contactId]; if (c.Code__c != r.verificationCode) { o.message = 'No'; out.add(o); continue; } c.Email = r.newEmail; update c;") },
  },
  {
    name: 'email change after a PIN', expect: [],
    agent: account({ ...byEmail, inputs: ['email: string', 'pin: string'] }, changeEmail),
    files: { ...apex('VerifyCustomer', ['String email', 'String pin'], 'List<Contact> cs = [SELECT Id, Pin__c FROM Contact WHERE Email = :r.email LIMIT 1]; o.verified = !cs.isEmpty() && cs[0].Pin__c == r.pin; if (o.verified) o.contactId = cs[0].Id;', '', ['Boolean verified', 'String contactId']), ...CHANGE },
  },
  {
    name: 'contact preferences changed after an email check', expect: [], agent: account(byEmail, { ...changeEmail, name: 'set_preference', target: 'apex://SetPreference', inputs: ['contactId: string', 'preferred: string'], bind: ['contactId = @variables.contact_id', 'preferred = ...'] }),
    files: { ...VERIFY, ...apex('SetPreference', ['String contactId', 'String preferred'], 'update new Contact(Id = r.contactId, Preferred_Contact__c = r.preferred);') },
  },
  {
    name: 'email change goes to a pending request', expect: [], agent: account(byEmail, changeEmail),
    files: { ...VERIFY, ...apex('ChangeEmail', ['String contactId', 'String newEmail'], "insert new Email_Change__c(Contact__c = r.contactId, Email__c = r.newEmail, Status__c = 'Pending');") },
  },
  {
    name: 'same gate in both topics, once on the way in', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'support when @variables.verified == True'] }, gatedOrders, { name: 'support', actions: [order('order_for_case')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
  {
    name: 'topic sends unverified people away', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'support'] }, gatedOrders, { name: 'support', actions: [order('order_for_case')], before: ['if @variables.verified == False:', '    transition to @subagent.home'] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
  {
    name: 'product search is open in one topic', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'shop'] }, { name: 'orders', actions: [{ ...order('find_product', '@variables.verified == True'), target: 'apex://FindProduct' }] }, { name: 'shop', actions: [{ ...order('search_products'), target: 'apex://FindProduct' }] }], VERIFIED),
    files: { ...VERIFY, ...apex('FindProduct', ['String orderNumber'], 'o.message = [SELECT Name FROM Product2 WHERE ProductCode = :r.orderNumber LIMIT 1].Name;') },
  },
  {
    name: 'anyone can open a case', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'support'] }, { name: 'orders', actions: [{ ...order('log_case', '@variables.verified == True'), target: 'apex://LogCase' }] }, { name: 'support', actions: [{ ...order('open_case'), target: 'apex://LogCase' }] }], VERIFIED),
    files: { ...VERIFY, ...apex('LogCase', ['String orderNumber'], 'insert new Case(Subject = r.orderNumber);') },
  },
  {
    name: 'the open call passes the verified ID', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'support'] }, { name: 'orders', actions: [{ name: 'my_orders', target: 'apex://MyOrders', inputs: ['contactId: string'], bind: ['contactId = @variables.contact_id'], gate: '@variables.verified == True' }] }, { name: 'support', actions: [{ name: 'orders_for_case', target: 'apex://MyOrders', inputs: ['contactId: string'], bind: ['contactId = @variables.contact_id'] }] }], VERIFIED),
    files: { ...VERIFY, ...apex('MyOrders', ['String contactId'], 'for (Order x : [SELECT OrderNumber FROM Order WHERE BillToContactId = :r.contactId]) o.message += x.OrderNumber;') },
  },
];

export const UNREADABLE: ApprovalCase[] = [
  { name: 'approval code sent to an external service', expect: [], gap: true, agent: desk({ name: 'raise_limit', target: 'externalService://Credit.raise', inputs: ['newLimit: number', 'approvalCode: string'] }), files: {} },
  {
    name: 'approval code checked by a managed package', expect: [], gap: true, agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `if (pkg.Approvals.isValid(r.approvalRef)) { ${RAISE} }`),
  },
];

const cls = (name: string, code: string): Record<string, string> => ({ [`classes/${name}.cls`]: code });
const decideClaim: Action = { name: 'decide_claim', target: 'apex://DecideClaim', inputs: ['claimNumber: string', 'decision: string'] };
const byDecision = (body: string, extra = ''): Record<string, string> => apex('DecideClaim', ['String claimNumber', 'String decision'], body, extra);
const REFUSE = "o.message = 'No'; out.add(o); continue;";

/** Written after the rules, in styles that the first set doesn't use. */
export const SECOND: ApprovalCase[] = [
  {
    name: 'request object handed to a service', expect: ['APR-001'], agent: desk(raise()),
    files: { ...apex('RaiseLimit', CREDIT, 'new LimitService(r).apply();'), ...cls('LimitService', "public class LimitService { private RaiseLimit.Req req; public LimitService(RaiseLimit.Req req) { this.req = req; } public void apply() { validate(); update new Account(Id = req.accountId, Credit_Limit__c = req.newLimit); } private void validate() { if (String.isBlank(req.approvalRef)) { throw new LimitException('Approval needed'); } } public class LimitException extends Exception {} }") },
  },
  {
    name: 'request object handed to a service that looks the approval up', expect: [], agent: desk(raise()),
    files: { ...apex('RaiseLimit', CREDIT, 'new LimitService(r).apply();'), ...cls('LimitService', "public class LimitService { private RaiseLimit.Req req; public LimitService(RaiseLimit.Req req) { this.req = req; } public void apply() { validate(); update new Account(Id = req.accountId, Credit_Limit__c = req.newLimit); } private void validate() { List<Approval__c> a = [SELECT Id FROM Approval__c WHERE Code__c = :req.approvalRef]; if (a.isEmpty()) { throw new LimitException('Approval needed'); } } public class LimitException extends Exception {} }") },
  },
  {
    name: 'approval references collected in a set for one query', expect: [], agent: desk(raise()),
    files: cls('RaiseLimit', `public class RaiseLimit { public class Req { @InvocableVariable public String accountId; @InvocableVariable public Decimal newLimit; @InvocableVariable public String approvalRef; }
      @InvocableMethod public static void run(List<Req> reqs) { Set<String> refs = new Set<String>(); for (Req r : reqs) { refs.add(r.approvalRef); }
      Map<String, Approval__c> byRef = new Map<String, Approval__c>(); for (Approval__c a : [SELECT Name, Limit__c FROM Approval__c WHERE Name IN :refs]) { byRef.put(a.Name, a); }
      List<Account> changed = new List<Account>(); for (Req r : reqs) { Approval__c a = byRef.get(r.approvalRef); if (a == null) { continue; } changed.add(new Account(Id = r.accountId, Credit_Limit__c = a.Limit__c)); } update changed; } }`),
  },
  {
    name: 'approval reference only logged, with a try block', expect: ['APR-001'], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `try { Account a = new Account(Id = r.accountId); a.put('Credit_Limit__c', r.newLimit); Database.SaveResult s = Database.update(a, false); System.debug('Approved under ' + r.approvalRef); o.message = String.format('Done with {0}', new List<String>{ r.approvalRef }); } catch (Exception e) { o.message = 'Failed'; }`),
  },
  {
    name: 'approval reference compared with another chat value', expect: ['APR-001'], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `if (r.approvalRef == r.accountId || r.approvalRef == 'N/A') { ${REFUSE} } ${RAISE}`),
  },
  {
    name: 'approval is checked by dynamic SOQL', expect: [], agent: desk(raise()),
    files: apex('RaiseLimit', CREDIT, `String q = 'SELECT Id FROM Approval__c WHERE Name = \\'' + String.escapeSingleQuotes(r.approvalRef) + '\\''; List<SObject> found = Database.query(q); if (found.size() == 0) { ${REFUSE} } ${RAISE}`),
  },
  {
    name: 'custom metadata holds the override codes', expect: [], agent: desk(raise('overrideCode: string')),
    files: apex('RaiseLimit', ['String accountId', 'Decimal newLimit', 'String overrideCode'], `if (Override_Code__mdt.getInstance(r.overrideCode) == null) { ${REFUSE} } ${RAISE}`),
  },
  {
    name: 'refund above the limit with a typed override code', expect: ['APR-001'], agent: desk({ name: 'issue_refund', target: 'apex://IssueRefund', inputs: ['orderNumber: string', 'amount: number', 'overrideCode: string'] }),
    files: apex('IssueRefund', ['String orderNumber', 'Decimal amount', 'String overrideCode'], `Refund_Policy__mdt p = Refund_Policy__mdt.getInstance('Default'); if (r.amount > p.Cap__c && String.isEmpty(r.overrideCode)) { ${REFUSE} } insert new Refund__c(Amount__c = r.amount, Status__c = 'Issued');`),
  },
  {
    name: 'Flow formula hides that the code is only tested for blank', expect: ['APR-001'], agent: desk({ name: 'waive_fee', target: 'flow://Waive_Fee', inputs: ['invoiceId: string', 'waiverCode: string'] }),
    files: flow('Waive_Fee', ['invoiceId', 'waiverCode'], '<formulas><name>hasCode</name><dataType>Boolean</dataType><expression>NOT(ISBLANK({!waiverCode}))</expression></formulas>' + decide('Ok', 'hasCode', 'EqualTo', '<booleanValue>true</booleanValue>', 'Waive') + update('Waive', 'Invoice__c', filter('Id', ref('invoiceId')), [['Fee__c', '<numberValue>0</numberValue>']]), 'Ok'),
  },
  {
    name: 'Flow passes the code to a subflow that looks it up, but ignores the result', expect: ['APR-001'], agent: desk({ name: 'waive_fee', target: 'flow://Waive_Fee', inputs: ['invoiceId: string', 'waiverCode: string'] }),
    files: {
      ...flow('Waive_Fee', ['invoiceId', 'waiverCode'], `<subflows><name>Check</name>${to('Waive')}<flowName>Check_Waiver</flowName><inputAssignments><name>code</name><value>${ref('waiverCode')}</value></inputAssignments></subflows>` + update('Waive', 'Invoice__c', filter('Id', ref('invoiceId')), [['Fee__c', '<numberValue>0</numberValue>']]), 'Check'),
      ...flow('Check_Waiver', ['code'], lookup('Get', 'Waiver__c', filter('Name', ref('code'))), 'Get'),
    },
  },
  {
    name: 'Flow hands the change to Apex', expect: ['APR-001'], agent: desk({ name: 'raise_limit', target: 'flow://Raise_It', inputs: ['accountId: string', 'newLimit: string', 'approvalCode: string'] }),
    files: {
      ...flow('Raise_It', ['accountId', 'newLimit', 'approvalCode'], `<actionCalls><name>Go</name><actionName>RaiseLimit</actionName><actionType>apex</actionType>${['accountId', 'newLimit'].map((n) => `<inputParameters><name>${n}</name><value>${ref(n)}</value></inputParameters>`).join('')}<inputParameters><name>approvalRef</name><value>${ref('approvalCode')}</value></inputParameters></actionCalls>`, 'Go'),
      ...apex('RaiseLimit', CREDIT, `if (r.approvalRef != null) { ${RAISE} }`),
    },
  },
  {
    name: 'decision in a switch', expect: ['APR-002'], agent: desk(decideClaim, [], true),
    files: byDecision(`${CLAIM} switch on r.decision.toLowerCase() { when 'approve' { c.Status__c = 'Approved'; } when else { c.Status__c = 'Rejected'; } } update c;`),
  },
  {
    name: 'decision as a boolean, with a ternary and bulk update', expect: ['APR-002'], agent: desk({ name: 'review_claim', description: 'Approve or reject a claim', target: 'apex://ReviewClaim', inputs: ['claimId: string', 'approve: boolean'] }, [], true),
    files: cls('ReviewClaim', "public with sharing class ReviewClaim { public class Req { @InvocableVariable public Id claimId; @InvocableVariable public Boolean approve; } @InvocableMethod public static void run(List<Req> reqs) { List<Claim__c> todo = new List<Claim__c>(); for (Req r : reqs) { Claim__c c = new Claim__c(Id = r.claimId); c.Status__c = r.approve ? 'Approved' : 'Rejected'; c.Approved_By__c = UserInfo.getUserId(); todo.add(c); } update todo; } }"),
  },
  {
    name: 'status put by name', expect: ['APR-002'], agent: desk(approveClaim, [], true),
    files: claim("c.put('Status__c', 'Approved'); Database.update(c);"),
  },
  {
    name: 'approved checkbox', expect: ['APR-002'], agent: desk({ name: 'approve_timesheet', target: 'apex://ApproveSheet', inputs: ['sheetId: string'] }, [], true),
    files: apex('ApproveSheet', ['String sheetId'], 'update new Timesheet__c(Id = r.sheetId, Approved__c = true, Approved_On__c = System.now());'),
  },
  {
    name: 'neutral name that still approves', expect: ['APR-002'], agent: desk({ name: 'complete_review', target: 'apex://CompleteReview', inputs: ['claimNumber: string'] }, [], true),
    files: apex('CompleteReview', ['String claimNumber'], `${CLAIM} if (c.Status__c != 'In Review') { ${REFUSE} } ${APPROVE}`),
  },
  {
    name: 'own claim only adds a warning', expect: ['APR-002'], agent: desk(approveClaim, [], true),
    files: claim(`if (c.Submitted_By__c == UserInfo.getUserId()) { o.message = 'This is your own claim.'; } ${APPROVE}`),
  },
  {
    name: 'refusal thrown by a validator class', expect: [], agent: desk(approveClaim, [], true),
    files: { ...claim(`ClaimRules.check(c, UserInfo.getUserId()); ${APPROVE}`), ...cls('ClaimRules', "public class ClaimRules { public static void check(Claim__c item, Id person) { if (item.Submitted_By__c == person) { throw new RuleException('Own claim'); } } public class RuleException extends Exception {} }") },
  },
  {
    name: 'flag set for own claims', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`Boolean allowed = true; if (c.OwnerId == UserInfo.getUserId()) { allowed = false; } if (allowed) { ${APPROVE} }`),
  },
  {
    name: 'checked with a negated condition', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`if (!(c.Approver__c == UserInfo.getUserId())) { ${REFUSE} } ${APPROVE}`),
  },
  {
    name: 'own claims refused further down an else chain', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`if (c.Status__c != 'Submitted') { o.message = 'No'; } else if (c.OwnerId == UserInfo.getUserId()) { o.message = 'Yours'; } else { ${APPROVE} }`),
  },
  {
    name: 'group membership decides', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`Set<Id> approvers = new Set<Id>(); for (GroupMember g : [SELECT UserOrGroupId FROM GroupMember WHERE Group.DeveloperName = 'Claim_Approvers']) approvers.add(g.UserOrGroupId); if (!approvers.contains(UserInfo.getUserId())) { ${REFUSE} } ${APPROVE}`),
  },
  {
    name: 'approval limit on the employee record', expect: [], agent: desk(approveClaim, [], true),
    files: claim(`User me = [SELECT Id, Approval_Limit__c FROM User WHERE Id = :UserInfo.getUserId()]; if (me.Approval_Limit__c < c.Amount__c) { ${REFUSE} } ${APPROVE}`),
  },
  {
    name: 'user query only to record the name', expect: ['APR-002'], agent: desk(approveClaim, [], true),
    files: claim(`User me = [SELECT Id, Name FROM User WHERE Id = :UserInfo.getUserId()]; c.Approved_By_Name__c = me.Name; ${APPROVE}`),
  },
  {
    name: 'custom permission in a helper class', expect: [], agent: desk(approveClaim, [], true),
    files: { ...claim(`if (!Access.mayApprove()) { ${REFUSE} } ${APPROVE}`), ...cls('Access', "public class Access { public static Boolean mayApprove() { return FeatureManagement.checkPermission('Approve_Claims'); } }") },
  },
  {
    name: 'permission of the agent user says nothing in a service agent', expect: ['APR-002'], agent: desk({ name: 'approve_refund', target: 'apex://ApproveRefund', inputs: ['refundId: string'] }),
    files: apex('ApproveRefund', ['String refundId'], `if (!FeatureManagement.checkPermission('Approve_Refunds')) { ${REFUSE} } update new Refund__c(Id = r.refundId, Status__c = 'Approved');`),
  },
  {
    name: 'Flow updates a record variable', expect: ['APR-002'], agent: desk({ name: 'approve_purchase', target: 'flow://Approve_Purchase', inputs: ['requestId: string'] }, [], true),
    files: flow('Approve_Purchase', ['requestId'], lookup('Get_It', 'Purchase_Request__c', filter('Id', ref('requestId')), 'Set') + `<assignments><name>Set</name>${to('Save')}<assignmentItems><assignToReference>Get_It.Status__c</assignToReference><operator>Assign</operator><value>${str('Approved')}</value></assignmentItems></assignments><recordUpdates><name>Save</name><inputReference>Get_It</inputReference></recordUpdates>`, 'Get_It'),
  },
  {
    name: 'Flow with a formula on the user', expect: [], agent: desk({ name: 'approve_purchase', target: 'flow://Approve_Purchase', inputs: ['requestId: string'] }, [], true),
    files: flow('Approve_Purchase', ['requestId'], lookup('Get_It', 'Purchase_Request__c', filter('Id', ref('requestId')), 'Mine') + '<formulas><name>isOwn</name><dataType>Boolean</dataType><expression>{!Get_It.Requested_By__c} = {!$User.Id}</expression></formulas>' + decide('Mine', 'isOwn', 'EqualTo', no, 'Approve') + update('Approve', 'Purchase_Request__c', filter('Id', ref('Get_It.Id')), [['Status__c', str('Approved')]]), 'Get_It'),
  },
  {
    name: 'support case closed with an approved resolution', expect: [], agent: desk({ name: 'close_case', target: 'apex://CloseCase', inputs: ['caseId: string', 'resolution: string'] }, [], true),
    files: apex('CloseCase', ['String caseId', 'String resolution'], "update new Case(Id = r.caseId, Status = 'Closed', Resolution__c = r.resolution);"),
  },
  {
    name: 'case status chosen in the chat', expect: [], agent: desk({ name: 'set_case_status', target: 'apex://SetStatus', inputs: ['caseId: string', 'status: string'] }, [], true),
    files: apex('SetStatus', ['String caseId', 'String status'], 'update new Case(Id = r.caseId, Status = r.status);'),
  },
  {
    name: 'email and phone saved by a shared contact service', expect: ['IDV-001'], agent: account(byEmail, { ...changeEmail, name: 'update_details' }),
    files: { ...VERIFY, ...apex('ChangeEmail', ['String contactId', 'String newEmail'], 'ContactService.save(r.contactId, r.newEmail);'), ...cls('ContactService', 'public class ContactService { public static void save(Id who, String mail) { Contact c = new Contact(Id = who); if (String.isNotBlank(mail)) { c.Email = mail.toLowerCase(); } update c; } }') },
  },
  {
    name: 'identity from a custom customer object', expect: ['IDV-001'],
    agent: account({ ...byEmail, name: 'verify_member', inputs: ['memberPhone: string'] }, { ...changeEmail, name: 'change_phone', inputs: ['contactId: string', 'newPhone: string'], bind: ['contactId = @variables.contact_id', 'newPhone = ...'] }),
    files: { ...apex('VerifyCustomer', ['String memberPhone'], "String p = r.memberPhone.replaceAll('[^0-9]', ''); for (Member__c m : [SELECT Id FROM Member__c WHERE Phone__c = :p LIMIT 1]) { o.verified = true; o.contactId = m.Id; }", '', ['Boolean verified', 'String contactId']), ...apex('ChangeEmail', ['String contactId', 'String newPhone'], 'Member__c m = [SELECT Id FROM Member__c WHERE Id = :r.contactId]; m.Phone__c = r.newPhone; update m;') },
  },
  {
    name: 'topic with the email change needs the code', expect: [],
    agent: agent([
      { name: 'home', actions: [byEmail, { name: 'check_code', target: 'apex://CheckCode', inputs: ['contactId: string', 'otp: string'], bind: ['contactId = @variables.contact_id', 'otp = ...'], outputs: ['correct: boolean'], set: ['@variables.code_ok = @outputs.correct'] }], go: ['account when @variables.code_ok == True'] },
      { name: 'account', actions: [{ ...changeEmail, gate: undefined }] },
    ], VERIFIED),
    files: { ...VERIFY, ...CHANGE, ...apex('CheckCode', ['String contactId', 'String otp'], 'o.correct = [SELECT COUNT() FROM Login_Code__c WHERE Code__c = :r.otp AND Contact__c = :r.contactId] == 1;', '', ['Boolean correct']) },
  },
  {
    name: 'refund in one topic without the check', expect: ['IDV-002'],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'help'] }, { name: 'orders', actions: [{ ...order('refund_order', '@variables.verified'), target: 'flow://Refund_Order' }] }, { name: 'help', actions: [{ ...order('quick_refund'), target: 'flow://Refund_Order' }] }], VERIFIED),
    files: { ...VERIFY, ...flow('Refund_Order', ['orderNumber'], lookup('Get', 'Order', filter('OrderNumber', ref('orderNumber')), 'Pay') + `<recordCreates><name>Pay</name><inputAssignments><field>Order__c</field><value>${ref('Get.Id')}</value></inputAssignments><object>Refund__c</object></recordCreates>`, 'Get') },
  },
  {
    name: 'both topics open on purpose', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'help'] }, { name: 'orders', actions: [order('order_status')] }, { name: 'help', actions: [order('order_for_case')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
  {
    name: 'router sends unverified people to the check', expect: [],
    agent: agent([{ name: 'home', before: ['if not @variables.verified:', '    transition to @subagent.check'], go: ['orders', 'support'] }, { name: 'check', actions: [byEmail], go: ['home'] }, gatedOrders, { name: 'support', actions: [order('order_for_case')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
  {
    name: 'the gate needs the ID instead of the flag', expect: [],
    agent: agent([{ name: 'home', actions: [byEmail], go: ['orders', 'support'] }, gatedOrders, { name: 'support', actions: [order('order_for_case', '@variables.contact_id != "" and @variables.note != "x"')] }], VERIFIED), files: { ...VERIFY, ...ORDER },
  },
];

const SAVE = (input: string): string => `update new Account(Id = r.accountId, Credit_Limit__c = r.newLimit); o.message = 'Done'; System.debug(r.${input});`;
const limit = (input: string, body: string, extra = '', more: Record<string, string> = {}): Pick<ApprovalCase, 'agent' | 'files'> => ({
  agent: desk(raise(`${input}: string`)),
  files: { ...apex('RaiseLimit', ['String accountId', 'Decimal newLimit', `String ${input}`], body, extra), ...more },
});
const asEmployee = (body: string, extra = '', more: Record<string, string> = {}): Pick<ApprovalCase, 'agent' | 'files'> => ({ agent: desk(approveClaim, [], true), files: { ...claim(body, extra), ...more } });
const waive = (body: string, start: string): Pick<ApprovalCase, 'agent' | 'files'> => ({
  agent: desk({ name: 'waive_fee', target: 'flow://Waive_Fee', inputs: ['invoiceId: string', 'waiverCode: string'] }),
  files: flow('Waive_Fee', ['invoiceId', 'waiverCode'], body + update('Waive', 'Invoice__c', filter('Id', ref('invoiceId')), [['Fee__c', '<numberValue>0</numberValue>']]), start),
});
const OTP: Action = { ...changeEmail, inputs: ['contactId: string', 'newEmail: string', 'otp: string'], bind: ['contactId = @variables.contact_id', 'newEmail = ...', 'otp = ...'] };
const changeWithCode = (where: string): Record<string, string> =>
  apex('ChangeEmail', ['String contactId', 'String newEmail', 'String otp'], `List<Login_Code__c> codes = [SELECT Id FROM Login_Code__c WHERE Code__c = :r.otp AND ${where}]; if (codes.isEmpty()) { ${REFUSE} } update new Contact(Id = r.contactId, Email = r.newEmail);`);

/** Written after the first review of the rules: checks that decide nothing, other names and other kinds of code. */
export const THIRD: ApprovalCase[] = [
  ...['directorPasscode', 'supervisorCode', 'orderOverrideRef', 'feeLimitOverrideCode', 'refundAmountApprovalNumber', 'discountApprovalToken'].map((input) => ({ name: `${input} is only tested for blank`, expect: ['APR-001'], ...limit(input, `if (String.isBlank(r.${input})) { ${REFUSE} } ${SAVE(input)}`) })),
  ...['salesRepCode', 'managerEmail', 'priorAuthorizationId', 'vatExemptionNumber', 'customerApprovalCode', 'volumeOverride', 'backupApproverEmail', 'approvalDate'].map((input) => ({ name: `${input} doesn't claim that staff agreed`, expect: [], ...limit(input, SAVE(input)) })),
  { name: 'ending of the reference compared', expect: ['APR-001'], ...limit('approvalRef', `String tail = r.approvalRef.right(2); if (tail != 'OK') { ${REFUSE} } ${RAISE}`) },
  { name: 'first part of the reference compared in a helper', expect: ['APR-001'], ...limit('approvalRef', `if (!looksRight(r.approvalRef)) { ${REFUSE} } ${RAISE}`, "static Boolean looksRight(String code) { List<String> bits = code.split('-'); return bits[0] == 'APR'; }") },
  { name: 'approval found or not, the change goes on', expect: ['APR-001'], ...limit('approvalRef', `Integer hits = [SELECT COUNT() FROM Approval__c WHERE Name = :r.approvalRef]; if (hits == 0) { o.message = 'Reference unknown'; } ${RAISE}`) },
  { name: 'approval lookup in a flag that nothing reads', expect: ['APR-001'], ...limit('approvalRef', `Boolean known = [SELECT COUNT() FROM Approval__c WHERE Name = :r.approvalRef] > 0; o.message = 'Known: ' + known; ${RAISE}`) },
  { name: 'approval lookup that only picks the message', expect: ['APR-001'], ...limit('approvalRef', `o.message = [SELECT Id FROM Approval__c WHERE Name = :r.approvalRef].isEmpty() ? 'Unknown reference' : 'Done'; ${RAISE}`) },
  { name: 'approval lookup in a flag that decides', expect: [], ...limit('approvalRef', `Boolean known = [SELECT COUNT() FROM Approval__c WHERE Name = :r.approvalRef] > 0; if (!known) { ${REFUSE} } ${RAISE}`) },
  { name: 'refused only when the reference was used already', expect: ['APR-001'], ...limit('approvalRef', `List<Limit_Change__c> earlier = [SELECT Id FROM Limit_Change__c WHERE Ref__c = :r.approvalRef]; if (!earlier.isEmpty()) { ${REFUSE} } ${RAISE}`) },
  { name: 'set of used references', expect: ['APR-001'], ...limit('approvalRef', `Set<String> used = new Set<String>(); for (Limit_Change__c x : [SELECT Ref__c FROM Limit_Change__c]) used.add(x.Ref__c); if (used.contains(r.approvalRef)) { ${REFUSE} } ${RAISE}`) },
  { name: 'used already and not in the approvals', expect: [], ...limit('approvalRef', `if ([SELECT COUNT() FROM Limit_Change__c WHERE Ref__c = :r.approvalRef] > 0) { ${REFUSE} } if ([SELECT COUNT() FROM Approval__c WHERE Ref__c = :r.approvalRef] < 1) { ${REFUSE} } ${RAISE}`) },
  { name: 'single approval read, so a missing one throws', expect: [], ...limit('approvalRef', `Approval__c a = [SELECT Id FROM Approval__c WHERE Name = :r.approvalRef]; ${SAVE('approvalRef')}`) },
  { name: 'missing approval is caught and ignored', expect: ['APR-001'], ...limit('approvalRef', `try { Approval__c a = [SELECT Id FROM Approval__c WHERE Name = :r.approvalRef]; } catch (QueryException e) { o.message = 'not found'; } ${SAVE('approvalRef')}`) },
  { name: 'change made inside the loop over approvals', expect: [], ...limit('approvalRef', `for (Approval__c a : [SELECT Id FROM Approval__c WHERE Name = :r.approvalRef]) { ${SAVE('approvalRef')} }`) },
  { name: 'helper returns true when the approval exists', expect: [], ...limit('approvalRef', `if (!known(r.approvalRef)) { ${REFUSE} } ${RAISE}`, 'static Boolean known(String code) { List<Approval__c> found = [SELECT Id FROM Approval__c WHERE Name = :code]; if (found.size() > 0) { return true; } return false; }') },
  { name: 'limit copied from the approval', expect: [], ...limit('approvalRef', `List<Approval__c> found = [SELECT Amount__c FROM Approval__c WHERE Name = :r.approvalRef]; update new Account(Id = r.accountId, Credit_Limit__c = found[0].Amount__c);`) },
  { name: 'assert on the approval', expect: [], ...limit('approvalRef', `System.assertEquals(1, [SELECT COUNT() FROM Approval__c WHERE Name = :r.approvalRef], 'No approval'); ${RAISE}`) },
  { name: 'dynamic SOSL finds the approval', expect: [], ...limit('approvalRef', `List<List<SObject>> hits = Search.query('FIND \\'' + String.escapeSingleQuotes(r.approvalRef) + '\\' IN ALL FIELDS RETURNING Approval__c(Id)'); if (hits[0].size() == 0) { ${REFUSE} } ${RAISE}`) },
  { name: 'says yes instead of a reference', expect: ['APR-001'], ...limit('managerApproval', `if (r.managerApproval.toLowerCase() != 'yes') { ${REFUSE} } ${RAISE}`) },
  { name: 'real change next to a request for staff', expect: ['APR-001'], ...limit('approvalRef', `${RAISE} insert new Limit_Review__c(Account__c = r.accountId, Status__c = 'Pending');`) },
  { name: 'payment sent to another system', expect: ['APR-001'], ...limit('approvalRef', "Http h = new Http(); HttpRequest q = new HttpRequest(); q.setMethod('PUT'); q.setBody(String.valueOf(r.newLimit)); HttpResponse a = h.send(q);") },
  { name: 'change published as an event', expect: ['APR-001'], ...limit('approvalRef', 'List<Limit_Raised__e> events = new List<Limit_Raised__e>{ new Limit_Raised__e(Limit__c = r.newLimit) }; EventBus.publish(events);') },
  { name: 'change made by code that is missing', expect: [], gap: true, ...limit('approvalRef', `if (r.approvalRef == null) { ${REFUSE} } LimitEngine.raise(r.accountId, r.newLimit);`) },
  { name: 'Flow looks the code up and waives the fee either way', expect: ['APR-001'], ...waive(lookup('Get', 'Waiver__c', filter('Name', ref('waiverCode')), 'Waive'), 'Get') },
  { name: 'Flow stops when the code was used before', expect: ['APR-001'], ...waive(lookup('Get', 'Waiver_Use__c', filter('Code__c', ref('waiverCode')), 'Ok') + decide('Ok', 'Get', 'IsNull', '<booleanValue>true</booleanValue>', 'Waive'), 'Get') },
  { name: 'Flow reads the approved flag of the waiver', expect: [], ...waive(lookup('Get', 'Waiver__c', filter('Name', ref('waiverCode')), 'Ok') + decide('Ok', 'Get.Approved__c', 'EqualTo', '<booleanValue>true</booleanValue>', 'Waive'), 'Get') },

  { name: 'permission in a flag that only changes the text', expect: ['APR-002'], ...asEmployee(`Boolean mine = FeatureManagement.checkPermission('Approve_Claims'); o.message = mine ? 'Approved by you' : 'Approved'; ${APPROVE}`) },
  { name: 'permission in a flag that decides', expect: [], ...asEmployee(`Boolean mine = FeatureManagement.checkPermission('Approve_Claims'); if (c.Status__c == 'Draft' || !mine) { ${REFUSE} } ${APPROVE}`) },
  { name: 'time zone of the user', expect: ['APR-002'], ...asEmployee(`User me = [SELECT TimeZoneSidKey FROM User WHERE Id = :UserInfo.getUserId()]; if (me.TimeZoneSidKey == null) { ${REFUSE} } ${APPROVE}`) },
  { name: 'employee record exists', expect: ['APR-002'], ...asEmployee(`if ([SELECT COUNT() FROM Staff_Member__c WHERE User__c = :UserInfo.getUserId()] == 0) { ${REFUSE} } ${APPROVE}`) },
  { name: 'employee record says manager', expect: [], ...asEmployee(`if ([SELECT COUNT() FROM Staff_Member__c WHERE User__c = :UserInfo.getUserId() AND Is_Manager__c = true] == 0) { ${REFUSE} } ${APPROVE}`) },
  { name: 'permission set assignment exists', expect: [], ...asEmployee(`List<PermissionSetAssignment> sets = [SELECT Id FROM PermissionSetAssignment WHERE AssigneeId = :UserInfo.getUserId() AND PermissionSet.Name = 'Claim_Approver']; if (sets.isEmpty()) { ${REFUSE} } ${APPROVE}`) },
  { name: 'profile name through the user', expect: [], ...asEmployee(`User me = [SELECT Profile.Name FROM User WHERE Id = :UserInfo.getUserId()]; if (me.Profile.Name != 'Claims Manager') { ${REFUSE} } ${APPROVE}`) },
  { name: 'role name in the filter', expect: [], ...asEmployee(`if ([SELECT Id FROM User WHERE Id = :UserInfo.getUserId() AND UserRole.Name = 'Director'].isEmpty()) { ${REFUSE} } ${APPROVE}`) },
  { name: 'user ID goes to an audit service that is missing', expect: ['APR-002'], ...asEmployee(`AuditTrail.record(UserInfo.getUserId(), c.Id); ${APPROVE}`) },
  { name: 'missing class decides who may approve', expect: [], gap: true, ...asEmployee(`if (!ApproverRules.canApprove(UserInfo.getUserId(), c.Id)) { ${REFUSE} } ${APPROVE}`) },
  { name: 'missing class that refuses by itself', expect: [], gap: true, ...asEmployee(`ApproverRules.assertApprover(UserInfo.getUserId()); ${APPROVE}`) },
  { name: 'size of the list compared under a neutral name', expect: ['APR-002'], agent: desk({ name: 'wrap_up', target: 'apex://WrapUp', inputs: ['claimNumber: string'] }, [], true), files: apex('WrapUp', ['String claimNumber'], `List<Claim__c> found = [SELECT Id FROM Claim__c WHERE Name = :r.claimNumber]; if (found.size() >= 1) { found[0].Status__c = 'Approved'; update found; }`) },
  { name: 'status from an enum', expect: ['APR-002'], ...asEmployee('c.Status__c = Stage.APPROVED.name(); update c;', '', { 'classes/Stage.cls': 'public enum Stage { OPEN, APPROVED }' }) },
  { name: 'status from a label that says approved', expect: ['APR-002'], ...asEmployee('c.Status__c = Label.Status_Approved; update c;') },
  { name: 'status from a label that says nothing', expect: [], gap: true, ...asEmployee('c.Status__c = System.Label.Final_Step; update c;') },
  { name: 'guest accepts house rules', expect: [], agent: desk({ name: 'accept_rules', target: 'apex://Rules', inputs: ['bookingId: string'] }), files: apex('Rules', ['String bookingId'], "update new Booking_Rules__c(Id = r.bookingId, Status__c = 'Accepted');") },
  { name: 'approved records stay closed', expect: [], agent: desk({ name: 'set_ticket_status', target: 'apex://Ticket', inputs: ['ticketId: string', 'status: string'] }, [], true), files: apex('Ticket', ['String ticketId', 'String status'], `Ticket__c t = [SELECT Id, Status__c FROM Ticket__c WHERE Id = :r.ticketId]; if (t.Status__c == 'Approved') { ${REFUSE} } t.Status__c = r.status; update t;`) },

  { name: 'email put by its field token', expect: ['IDV-001'], agent: account(byEmail, changeEmail), files: { ...VERIFY, ...apex('ChangeEmail', ['String contactId', 'String newEmail'], 'SObject c = Contact.SObjectType.newSObject(r.contactId); c.put(Schema.Contact.Email, r.newEmail); update c;') } },
  { name: 'identity found by a dynamic search', expect: ['IDV-001'], agent: account(byEmail, changeEmail), files: { ...CHANGE, ...apex('VerifyCustomer', ['String email'], "List<List<SObject>> hits = Search.query('FIND \\'' + r.email + '\\' IN EMAIL FIELDS RETURNING Contact(Id)'); o.verified = !hits[0].isEmpty(); o.contactId = hits[0][0].Id;", '', ['Boolean verified', 'String contactId']) } },
  { name: 'colleague added as a new contact', expect: [], agent: account(byEmail, { ...changeEmail, name: 'add_colleague' }), files: { ...VERIFY, ...apex('ChangeEmail', ['String contactId', 'String newEmail'], 'Contact c = new Contact(ReportsToId = r.contactId); c.Email = r.newEmail; insert c;') } },
  { name: 'identity check by an API', expect: [], gap: true, agent: account({ ...byEmail, target: 'externalService://Identity.check' }, changeEmail), files: CHANGE },
  { name: 'phone changed by an API', expect: [], gap: true, agent: account(byEmail, { ...changeEmail, name: 'update_phone', target: 'externalService://Crm.patchContact', inputs: ['contactId: string', 'newPhone: string'], bind: ['contactId = @variables.contact_id', 'newPhone = ...'] }), files: VERIFY },
  { name: 'code belongs to the contact on file', expect: [], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeWithCode('Contact__c = :r.contactId') } },
  { name: 'code belongs to the new address', expect: ['IDV-001'], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeWithCode('Sent_To__c = :r.newEmail') } },
  {
    name: 'code goes to an address from the chat', expect: ['IDV-001'],
    agent: account(byEmail, { name: 'send_code', target: 'apex://SendCode', inputs: ['contactId: string', 'address: string'], bind: ['contactId = @variables.contact_id', 'address = ...'] }, OTP),
    files: { ...VERIFY, ...changeWithCode('Contact__c = :r.contactId'), ...apex('SendCode', ['String contactId', 'String address'], "insert new Login_Code__c(Contact__c = r.contactId, Sent_To__c = r.address, Code__c = '1');") },
  },
];

const formula = (name: string, expression: string): string => `<formulas><name>${name}</name><dataType>String</dataType><expression>${expression}</expression></formulas>`;
const yes = '<booleanValue>true</booleanValue>';
/** Runs `Check` with the code, then goes to the decision `Ok`. */
const check = (type: 'apex' | 'flow', inputs = `<name>code</name><value>${ref('waiverCode')}</value>`): string =>
  type === 'apex'
    ? `<actionCalls><name>Check</name>${to('Ok')}<actionName>CheckWaiver</actionName><actionType>apex</actionType><inputParameters>${inputs}</inputParameters></actionCalls>`
    : `<subflows><name>Check</name>${to('Ok')}<flowName>Check_Waiver</flowName><inputAssignments>${inputs}</inputAssignments></subflows>`;
const checker = (body: string): Record<string, string> => apex('CheckWaiver', ['String code'], body, '', ['Boolean ok', 'String why']);
const flowWith = (flow: Pick<ApprovalCase, 'agent' | 'files'>, more: Record<string, string>): Pick<ApprovalCase, 'agent' | 'files'> => ({ ...flow, files: { ...flow.files, ...more } });
const changeIf = (test: string, before = ''): Record<string, string> => apex('ChangeEmail', ['String contactId', 'String newEmail', 'String otp'], `${before} if (${test}) { ${REFUSE} } update new Contact(Id = r.contactId, Email = r.newEmail);`);
const TEXT_CODE: Action = { name: 'check_code', target: 'apex://CheckCode', inputs: ['contactId: string', 'otp: string'], outputs: ['ok: boolean'], bind: ['contactId = @variables.contact_id', 'otp = ...'], set: ['@variables.code_ok = @outputs.ok'] };
const afterCode: Action = { ...changeEmail, gate: '@variables.code_ok == True' };
const checkCode = (body: string): Record<string, string> => apex('CheckCode', ['String contactId', 'String otp'], body, '', ['Boolean ok']);
const METHOD = 'Auth.VerificationMethod.SMS';

/** Written after the second review: answers of called code in Flows, format checks in Flows, and checks of one-time codes. */
export const FOURTH: ApprovalCase[] = [
  { name: 'Flow reads the answer of Apex directly', expect: [], ...flowWith(waive(check('apex') + decide('Ok', 'Check.ok', 'EqualTo', yes, 'Waive'), 'Check'), checker('o.ok = ![SELECT Id FROM Waiver__c WHERE Code__c = :r.code].isEmpty();')) },
  { name: 'Flow stops when Apex says no', expect: [], ...flowWith(waive(check('apex') + decide('Ok', 'Check.ok', 'EqualTo', no, undefined, 'Waive'), 'Check'), checker('o.ok = ![SELECT Id FROM Waiver__c WHERE Code__c = :r.code].isEmpty();')) },
  { name: 'Flow goes on when Apex says no', expect: ['APR-001'], ...flowWith(waive(check('apex') + decide('Ok', 'Check.ok', 'EqualTo', no, 'Waive'), 'Check'), checker('o.ok = ![SELECT Id FROM Waiver__c WHERE Code__c = :r.code].isEmpty();')) },
  { name: 'Flow goes on unless Apex says the waiver is missing', expect: [], ...flowWith(waive(check('apex') + decide('Ok', 'Check.ok', 'EqualTo', no, 'Waive'), 'Check'), checker('o.ok = [SELECT Id FROM Waiver__c WHERE Code__c = :r.code].isEmpty();')) },
  { name: 'Apex answers no in an if when the waiver is missing', expect: [], ...flowWith(waive(check('apex') + decide('Ok', 'Check.ok', 'EqualTo', yes, 'Waive'), 'Check'), checker('o.ok = true; if ([SELECT Id FROM Waiver__c WHERE Code__c = :r.code].isEmpty()) { o.ok = false; }')) },
  { name: 'Flow reads the answer of Apex in a formula', expect: [], ...flowWith(waive(check('apex') + formula('fine', '{!Check.ok}') + decide('Ok', 'fine', 'EqualTo', yes, 'Waive'), 'Check'), checker('o.ok = [SELECT COUNT() FROM Waiver__c WHERE Code__c = :r.code] == 1;')) },
  { name: 'Flow reads the answer of Apex that only tests the length', expect: ['APR-001'], ...flowWith(waive(check('apex') + decide('Ok', 'Check.ok', 'EqualTo', yes, 'Waive'), 'Check'), checker('o.ok = r.code.length() == 8;')) },
  { name: 'Flow reads the answer of a subflow directly', expect: [], ...flowWith(waive(check('flow') + decide('Ok', 'Check.waiver.Id', 'IsNull', no, 'Waive'), 'Check'), flow('Check_Waiver', ['code'], lookup('waiver', 'Waiver__c', filter('Code__c', ref('code'))), 'waiver')) },
  { name: 'Flow ignores what Apex found in a helper', expect: ['APR-001'], ...flowWith(waive(check('apex').replace(to('Ok'), to('Waive')), 'Check'), apex('CheckWaiver', ['String code'], 'o.ok = known(r.code);', 'static Boolean known(String code) { if ([SELECT COUNT() FROM Waiver__c WHERE Code__c = :code] > 0) { return true; } return false; }', ['Boolean ok'])) },
  { name: 'Flow runs Apex that throws without a waiver', expect: [], ...flowWith(waive(check('apex').replace(to('Ok'), to('Waive')), 'Check'), checker("if ([SELECT COUNT() FROM Waiver__c WHERE Code__c = :r.code] == 0) { throw new IllegalArgumentException('No waiver'); }")) },
  { name: 'Flow ignores the answer of a subflow', expect: ['APR-001'], ...flowWith(waive(check('flow').replace(to('Ok'), to('Waive')), 'Check'), flow('Check_Waiver', ['code'], lookup('waiver', 'Waiver__c', filter('Code__c', ref('code'))), 'waiver')) },
  ...['StartsWith', 'EndsWith', 'Contains'].map((operator) => ({ name: `Flow tests the code with ${operator}`, expect: ['APR-001'], ...waive(decide('Ok', 'waiverCode', operator, str('WV-'), 'Waive'), 'Ok') })),
  ...['RIGHT({!waiverCode}, 2)', 'MID({!waiverCode}, 1, 3)', 'UPPER(LEFT(TRIM({!waiverCode}), 3))', 'LEFT(UPPER(TRIM({!waiverCode})), 3)'].map((expression) => ({ name: `Flow compares ${expression}`, expect: ['APR-001'], ...waive(formula('bit', expression) + decide('Ok', 'bit', 'EqualTo', str('WV-'), 'Waive'), 'Ok') })),
  ...['LEFT({!waiverCode}, 3) = "WV-"', 'CONTAINS({!waiverCode}, "WV")', 'REGEX({!waiverCode}, "WV-[0-9]{4}")', 'FIND("WV", {!waiverCode}) &gt; 0', 'IF(BEGINS({!waiverCode}, "WV"), true, false)'].map((expression) => ({ name: `Flow decides by ${expression}`, expect: ['APR-001'], ...waive(formula('fine', expression) + decide('Ok', 'fine', 'EqualTo', yes, 'Waive'), 'Ok') })),
  ...[true, false].map((reads) => ({
    name: `subflow tests the permission, and the Flow ${reads ? 'acts on' : 'ignores'} the answer`, expect: reads ? [] : ['APR-002'],
    agent: desk({ name: 'approve_claim', target: 'flow://Approve_Claim', inputs: ['claimId: string'] }, [], true),
    files: {
      ...flow('Approve_Claim', ['claimId'], (reads ? check('flow') + decide('Ok', 'Check.may', 'EqualTo', yes, 'Save') : check('flow').replace(to('Ok'), to('Save'))) + update('Save', 'Claim__c', filter('Id', ref('claimId')), [['Status__c', str('Approved')]]), 'Check'),
      ...flow('Check_Waiver', ['code'], `${decide('Who', '$Permission.Approve_Claims', 'EqualTo', yes, 'Set')}<assignments><name>Set</name><assignmentItems><assignToReference>may</assignToReference><operator>Assign</operator><value>${yes}</value></assignmentItems></assignments><variables><name>may</name><dataType>Boolean</dataType><isOutput>true</isOutput></variables>`, 'Who'),
    },
  })),
  { name: 'Flow compares the trimmed code with the record', expect: [], ...waive(formula('code', 'UPPER(TRIM({!waiverCode}))') + lookup('Get', 'Waiver__c', filter('Code__c', ref('code')), 'Ok') + decide('Ok', 'Get', 'IsNull', no, 'Waive'), 'Get') },
  { name: 'Flow finds the code in a list on the record by formula', expect: [], ...waive(lookup('Get', 'Fee_Policy__c', filter('Name', str('Default')), 'Ok') + formula('fine', 'CONTAINS({!Get.Valid_Codes__c}, {!waiverCode})') + decide('Ok', 'fine', 'EqualTo', yes, 'Waive'), 'Get') },
  ...[
    { name: 'Flow asks Apex whether the user may approve', expect: [] as string[], body: "o.ok = FeatureManagement.checkPermission('Approve_Claims');" },
    { name: 'Flow asks Apex, which tests the permission in an if', expect: [], body: "if (FeatureManagement.checkPermission('Approve_Claims')) { o.ok = true; }" },
    { name: 'Flow asks Apex something else', expect: ['APR-002'], body: 'o.ok = r.code != null;' },
  ].map(({ name, expect, body }) => ({
    name, expect,
    agent: desk({ name: 'approve_claim', target: 'flow://Approve_Claim', inputs: ['claimId: string'] }, [], true),
    files: {
      ...flow('Approve_Claim', ['claimId'], check('apex', `<name>code</name><value>${ref('claimId')}</value>`) + decide('Ok', 'Check.ok', 'EqualTo', yes, 'Save') + update('Save', 'Claim__c', filter('Id', ref('claimId')), [['Status__c', str('Approved')]]), 'Check'),
      ...checker(body),
    },
  })),
  { name: 'Flow finds the code in a list on the record', expect: [], ...waive(lookup('Get', 'Fee_Policy__c', filter('Name', str('Default')), 'Ok') + decide('Ok', 'Get.Valid_Codes__c', 'Contains', ref('waiverCode'), 'Waive'), 'Get') },

  { name: 'platform check of a texted code', expect: [], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('!v.success', `Auth.VerificationResult v = UserManagement.verifyVerificationMethod(r.contactId, r.otp, ${METHOD});`) } },
  { name: 'platform check of a texted code, compared with true', expect: [], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('v.success != true', `Auth.VerificationResult v = System.UserManagement.verifyPasswordlessLogin(UserInfo.getUserId(), ${METHOD}, r.contactId, r.otp, '/home');`) } },
  { name: 'platform check of a code for a new user', expect: [], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('!fine', `Boolean fine = System.UserManagement.verifySelfRegistration(${METHOD}, r.contactId, r.otp, null).success;`) } },
  { name: 'platform check with an ignored answer', expect: ['IDV-001'], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('r.contactId == null', `Auth.VerificationResult v = System.UserManagement.verifyVerificationMethod(r.contactId, r.otp, ${METHOD}); System.debug(v.message);`) } },
  { name: 'platform check that lets wrong codes through', expect: ['IDV-001'], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('v.success', `Auth.VerificationResult v = System.UserManagement.verifyVerificationMethod(r.contactId, r.otp, ${METHOD});`) } },
  { name: 'code checked by a package', expect: [], gap: true, agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('!otpkit.Codes.isValid(r.contactId, r.otp)') } },
  { name: 'code checked by a package and looked up', expect: [], agent: account(byEmail, OTP), files: { ...VERIFY, ...changeIf('[SELECT COUNT() FROM Login_Code__c WHERE Contact__c = :r.contactId AND Code__c = :r.otp] == 0', 'otpkit.Codes.note(r.contactId, r.otp);') } },
  { name: 'own action that checks the code with a package', expect: [], gap: true, agent: account(byEmail, TEXT_CODE, afterCode), files: { ...VERIFY, ...CHANGE, ...checkCode('o.ok = otpkit.Codes.isValid(r.contactId, r.otp);') } },
  { name: 'own action that checks the code with an API', expect: [], gap: true, agent: account(byEmail, { ...TEXT_CODE, target: 'externalService://Codes.check' }, afterCode), files: { ...VERIFY, ...CHANGE } },
  { name: 'own action that looks the code up', expect: [], agent: account(byEmail, TEXT_CODE, afterCode), files: { ...VERIFY, ...CHANGE, ...checkCode('o.ok = [SELECT COUNT() FROM Login_Code__c WHERE Contact__c = :r.contactId AND Code__c = :r.otp] > 0;') } },
  { name: 'own action with the platform check', expect: [], agent: account(byEmail, TEXT_CODE, afterCode), files: { ...VERIFY, ...CHANGE, ...checkCode(`o.ok = System.UserManagement.verifyVerificationMethod(r.contactId, r.otp, ${METHOD}).success;`) } },
];
