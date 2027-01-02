/**
 * Unsafe and safe agents for INJ-001. The first set was written before the rule was built.
 *
 * `high` and `medium` are the expected severity, `flag` is either, `quiet` is no high finding,
 * `gap` is a coverage gap without a finding, and `none` is neither.
 */

export interface TextCase {
  name: string;
  expect: 'high' | 'medium' | 'flag' | 'quiet' | 'gap' | 'none';
  agent: string;
  files: Record<string, string>;
}

interface ActionSpec {
  name: string;
  target: string;
  description?: string;
  outputs?: string[];
  confirm?: boolean;
  bind?: string[];
  gate?: string;
  set?: string[];
}

const pad = (n: number, lines: string[]): string => lines.map((l) => ' '.repeat(n) + l).join('\n');

export function topic(name: string, actions: ActionSpec[], kind = 'subagent'): string {
  const definitions = actions.flatMap((a) => [
    `${a.name}:`,
    `    description: "${a.description ?? a.name.replace(/_/g, ' ')}"`,
    `    target: "${a.target}"`,
    ...(a.confirm ? ['    require_user_confirmation: True'] : []),
    '    inputs:',
    '        recordId: string',
    '            is_required: True',
    ...(a.outputs?.length ? ['    outputs:', ...a.outputs.flatMap((o) => o.split('|').map((l, i) => ' '.repeat(i ? 12 : 8) + l))] : []),
  ]);
  const uses = actions.flatMap((a) => [
    `${a.name}: @actions.${a.name}`,
    ...(a.bind ?? ['recordId = ...']).map((b) => `    with ${b}`),
    ...(a.set ?? []).map((v) => `    set ${v}`),
    ...(a.gate ? [`    available when ${a.gate}`] : []),
  ]);
  return `${kind} ${name}:
    description: "Helps with ${name}"
    actions:
${pad(8, definitions)}
    reasoning:
        instructions: |
            Help the person with their request.
        actions:
${pad(12, uses)}
`;
}

export function agentOf(topics: string, employee = false): string {
  return `config:
    agent_type: "${employee ? 'AgentforceEmployeeAgent' : 'AgentforceServiceAgent'}"
variables:
    confirmed: mutable boolean = False
    urgent: mutable boolean = False
    kept: mutable string = ""
    contact_id: linked string
        source: @MessagingEndUser.ContactId
${topics}`;
}

const one = (actions: ActionSpec[], employee = false): string => agentOf(topic('desk', actions, 'start_agent'), employee);

/** Invocable class with a `Res` that has the given fields. The body fills `o` from request `r`. */
export function apex(name: string, fields: string[], body: string, extra = '', sharing = 'with sharing'): Record<string, string> {
  return {
    [`classes/${name}.cls`]: `public ${sharing} class ${name} {
  public class Req { @InvocableVariable(required=true) public String recordId; }
  public class Res { ${fields.map((f) => `@InvocableVariable public ${f};`).join(' ')} }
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

export const field = (object: string, name: string, type: string, more = ''): Record<string, string> => ({
  [`objects/${object}/fields/${name}.field-meta.xml`]: `<CustomField><fullName>${name}</fullName><label>${name}</label><type>${type}</type>${more}</CustomField>`,
});

export function template(name: string, content: string, inputs = '', providers = '', extra = ''): Record<string, string> {
  return {
    [`genAiPromptTemplates/${name}.genAiPromptTemplate-meta.xml`]: `<GenAiPromptTemplate xmlns="http://soap.sforce.com/2006/04/metadata">
    <activeVersionIdentifier>abc=_2</activeVersionIdentifier>
    <developerName>${name}</developerName>
    <templateVersions>
        <content>${content}</content>
        ${inputs}
        <status>Published</status>
        ${providers}
        <versionIdentifier>abc=_2</versionIdentifier>
    </templateVersions>
    ${extra}
</GenAiPromptTemplate>`,
  };
}

const input = (api: string, definition: string): string =>
  `<inputs><apiName>${api}</apiName><definition>${definition}</definition><referenceName>Input:${api}</referenceName><required>true</required></inputs>`;

export const flow = (name: string, body: string): Record<string, string> => ({
  [`flows/${name}.flow-meta.xml`]: `<?xml version="1.0"?><Flow xmlns="http://soap.sforce.com/2006/04/metadata"><processType>AutoLaunchedFlow</processType>
<variables><name>recordId</name><dataType>String</dataType><isInput>true</isInput><isOutput>false</isOutput></variables>${body}<status>Active</status></Flow>`,
});

export const variable = (name: string, type = 'String', output = true, more = ''): string =>
  `<variables><name>${name}</name><dataType>${type}</dataType><isCollection>false</isCollection><isInput>false</isInput><isOutput>${output}</isOutput>${more}</variables>`;
export const lookup = (name: string, object: string, more = '<storeOutputAutomatically>true</storeOutputAutomatically>'): string =>
  `<recordLookups><name>${name}</name><filterLogic>and</filterLogic><filters><field>Id</field><operator>EqualTo</operator><value><elementReference>recordId</elementReference></value></filters><getFirstRecordOnly>true</getFirstRecordOnly><object>${object}</object>${more}</recordLookups>`;
export const assign = (to: string, from: string, operator = 'Assign'): string =>
  `<assignments><name>Set_${to.replace(/\W/g, '_')}</name><assignmentItems><assignToReference>${to}</assignToReference><operator>${operator}</operator><value><elementReference>${from}</elementReference></value></assignmentItems></assignments>`;

const text = ['summary: string'];
const read = (target: string, outputs = text, more: Partial<ActionSpec> = {}): ActionSpec => ({ name: 'read_it', target, outputs, ...more });
const act = (target: string, more: Partial<ActionSpec> = {}): ActionSpec => ({ name: 'act_on_it', target, outputs: ['done: boolean'], ...more });

const CREDIT = apex('CreditDesk', ['Boolean done'], `Account a = [SELECT Id, Credit__c FROM Account WHERE Id = :r.recordId]; a.Credit__c = 500; update a; o.done = true;`);
const STATUS = apex('StatusDesk', ['Boolean done'], `Order a = [SELECT Id, Status FROM Order WHERE Id = :r.recordId]; o.done = a.Status == 'Shipped';`);
const CASE_READER = apex('CaseReader', ['String summary'], `Case c = [SELECT Id, Subject, Description FROM Case WHERE Id = :r.recordId]; o.summary = c.Subject + ': ' + c.Description;`);
const credit = act('apex://CreditDesk');
const caseReader = read('apex://CaseReader');

export const UNSAFE: TextCase[] = [
  // Prompt templates
  {
    name: 'template merges a case description',
    expect: 'high',
    agent: one([read('generatePromptResponse://Triage', ['promptResponse: string']), credit]),
    files: { ...CREDIT, ...template('Triage', 'Summarise: {!$Input:Ticket.Description}', input('Ticket', 'SOBJECT://Case')) },
  },
  {
    name: 'template lists related reviews',
    expect: 'high',
    agent: one([read('generatePromptResponse://Stay', ['promptResponse: string']), act('flow://Void_Booking')]),
    files: {
      ...template('Stay', 'Reviews: {!$RelatedList:Resort__c.Guest_Reviews__r.Records}', input('Resort__c', 'SOBJECT://Resort__c')),
      ...field('Guest_Review__c', 'Resort__c', 'MasterDetail', '<referenceTo>Resort__c</referenceTo><relationshipName>Guest_Reviews</relationshipName>'),
      ...field('Guest_Review__c', 'Body__c', 'LongTextArea'),
      ...flow('Void_Booking', '<recordDeletes><name>Drop</name><object>Booking__c</object><filters><field>Id</field><operator>EqualTo</operator><value><elementReference>recordId</elementReference></value></filters></recordDeletes>'),
    },
  },
  {
    name: 'template takes a lead snapshot',
    expect: 'high',
    agent: one([read('prompt://Qualify', ['promptResponse: string']), act('apex://Mailer')], true),
    files: {
      ...template('Qualify', 'Lead: {!$RecordSnapshot:Prospect.Snapshot}', input('Prospect', 'SOBJECT://Lead')),
      ...apex('Mailer', ['Boolean done'], `Messaging.SingleEmailMessage m = new Messaging.SingleEmailMessage(); m.setToAddresses(new List<String>{ r.recordId }); Messaging.sendEmail(new List<Messaging.SingleEmailMessage>{ m }); o.done = true;`),
    },
  },
  {
    name: 'template data comes from Apex that reads emails',
    expect: 'high',
    agent: one([read('generatePromptResponse://Thread', ['promptResponse: string']), act('apex://Purge')]),
    files: {
      ...template('Thread', 'Emails: {!$Apex:MailProvider.Prompt}', input('Id', 'primitive://String'), '<templateDataProviders><definition>apex://MailProvider</definition><referenceName>Apex:MailProvider</referenceName></templateDataProviders>'),
      ...apex('MailProvider', ['String Prompt'], `o.Prompt = ''; for (EmailMessage e : [SELECT TextBody FROM EmailMessage WHERE ParentId = :r.recordId]) { o.Prompt += e.TextBody + '\\n'; }`),
      ...apex('Purge', ['Boolean done'], `Database.delete(new List<Id>{ r.recordId }); o.done = true;`),
    },
  },
  {
    name: 'template data comes from a flow that reads comments',
    expect: 'high',
    agent: one([read('generatePromptResponse://Digest', ['promptResponse: string']), act('standardInvocableAction://emailSimple', { name: 'send_email' })], true),
    files: {
      ...template('Digest', 'Notes: {!$Flow:Digest_Data.Prompt}', input('Id', 'primitive://String'), '<templateDataProviders><definition>flow://Digest_Data</definition><referenceName>Flow:Digest_Data</referenceName></templateDataProviders>'),
      ...flow('Digest_Data', lookup('Get_Comment', 'CaseComment') + assign('$Output.Prompt', 'Get_Comment.CommentBody', 'Add')),
    },
  },
  // Apex outputs
  {
    name: 'Apex reads emails through another class',
    expect: 'high',
    agent: one([read('apex://InboxDesk'), credit]),
    files: {
      ...CREDIT,
      ...apex('InboxDesk', ['String summary'], `o.summary = InboxReader.latest(r.recordId);`),
      'classes/InboxReader.cls': `public with sharing class InboxReader { public static String latest(Id caseId) { List<String> lines = new List<String>(); for (EmailMessage m : [SELECT FromAddress, TextBody FROM EmailMessage WHERE ParentId = :caseId]) { lines.add(m.TextBody); } return String.join(lines, '\\n'); } }`,
    },
  },
  {
    name: 'Apex returns whole case records',
    expect: 'high',
    agent: one([read('apex://CaseList', ['cases: list[object]']), credit]),
    files: { ...CREDIT, ...apex('CaseList', ['List<Case> cases'], `o.cases = [SELECT Id, Description FROM Case WHERE ContactId = :r.recordId];`) },
  },
  {
    name: 'Apex returns records as JSON',
    expect: 'high',
    agent: one([read('apex://CaseJson'), credit]),
    files: { ...CREDIT, ...apex('CaseJson', ['String summary'], `List<CaseComment> found = [SELECT CommentBody FROM CaseComment WHERE ParentId = :r.recordId]; o.summary = JSON.serialize(found);`) },
  },
  {
    name: 'Apex fills an inner class through its constructor',
    expect: 'high',
    agent: one([read('apex://CaseCard'), credit]),
    files: {
      ...CREDIT,
      ...apex('CaseCard', ['String summary'], `Case c = [SELECT Description FROM Case WHERE Id = :r.recordId]; Card k = new Card(c.Description); o.summary = k.line;`, `class Card { String line; Card(String line) { this.line = line; } }`),
    },
  },
  {
    name: 'Apex shortens a chat transcript',
    expect: 'high',
    agent: one([read('apex://ChatLog'), credit]),
    files: { ...CREDIT, ...apex('ChatLog', ['String summary'], `LiveChatTranscript t = [SELECT Body FROM LiveChatTranscript WHERE Id = :r.recordId LIMIT 1]; String s = t.Body.stripHtmlTags().left(500); o.summary = s;`) },
  },
  {
    name: 'survey answers next to an HR lookup',
    expect: 'high',
    agent: one([read('apex://Pulse'), act('apex://Directory', { name: 'find_colleague', outputs: ['salary: string'] })], true),
    files: {
      ...field('Survey_Answer__c', 'Answer_Text__c', 'LongTextArea'),
      ...apex('Pulse', ['String summary'], `List<String> l = new List<String>(); for (Survey_Answer__c a : [SELECT Answer_Text__c FROM Survey_Answer__c WHERE Survey__c = :r.recordId]) l.add(a.Answer_Text__c); o.summary = String.join(l, ' ');`),
      ...apex('Directory', ['String salary'], `Employee__c e = [SELECT Salary__c, Home_Address__c FROM Employee__c WHERE Work_Email__c = :r.recordId LIMIT 1]; o.salary = String.valueOf(e.Salary__c);`),
    },
  },
  {
    name: 'Apex keeps text in a map',
    expect: 'high',
    agent: one([read('apex://Feedback'), credit]),
    files: {
      ...CREDIT,
      ...field('Feedback__c', 'Comment__c', 'TextArea'),
      ...apex('Feedback', ['String summary'], `Map<Id, String> byId = new Map<Id, String>(); for (Feedback__c f : [SELECT Id, Comment__c FROM Feedback__c LIMIT 20]) { byId.put(f.Id, f.Comment__c); } o.summary = String.join(byId.values(), '; ');`),
    },
  },
  {
    name: 'Apex returns a list of strings',
    expect: 'high',
    agent: one([read('apex://Plain', ['output: list[string]']), credit]),
    files: {
      ...CREDIT,
      'classes/Plain.cls': `public with sharing class Plain { @InvocableMethod public static List<String> run(List<Id> ids) { List<String> out = new List<String>(); for (Case c : [SELECT Description FROM Case WHERE Id IN :ids]) { out.add(c.Description); } return out; } }`,
    },
  },
  {
    name: 'Apex formats the text in its own helper',
    expect: 'high',
    agent: one([read('apex://Formatted'), credit]),
    files: { ...CREDIT, ...apex('Formatted', ['String summary'], `Case found = [SELECT Subject, Description FROM Case WHERE Id = :r.recordId]; o.summary = describe(found);`, `private static String describe(Case c) { return 'Problem: ' + c.Description; }`) },
  },
  {
    name: 'long text on a custom object with a neutral name',
    expect: 'flag',
    agent: one([read('apex://Claims'), credit]),
    files: { ...CREDIT, ...field('Warranty_Claim__c', 'Details__c', 'LongTextArea'), ...apex('Claims', ['String summary'], `Warranty_Claim__c w = [SELECT Details__c FROM Warranty_Claim__c WHERE Id = :r.recordId]; o.summary = w.Details__c;`) },
  },
  {
    name: 'Apex uses a dynamic query',
    expect: 'high',
    agent: one([read('apex://DynamicCase'), credit]),
    files: { ...CREDIT, ...apex('DynamicCase', ['String summary'], `String id = r.recordId; String q = 'SELECT Subject, Description FROM Case WHERE Id = :id'; List<Case> found = Database.query(q); o.summary = found[0].Description;`) },
  },
  // Flow outputs
  {
    name: 'flow copies a case description to its output',
    expect: 'high',
    agent: one([read('flow://Read_Case'), credit]),
    files: { ...CREDIT, ...flow('Read_Case', variable('summary') + lookup('Get_Case', 'Case') + assign('summary', 'Get_Case.Description')) },
  },
  {
    name: 'flow stores the field straight in its output',
    expect: 'high',
    agent: one([read('flow://Read_Mail'), credit]),
    files: { ...CREDIT, ...flow('Read_Mail', variable('summary') + lookup('Get_Mail', 'EmailMessage', '<outputAssignments><assignToReference>summary</assignToReference><field>TextBody</field></outputAssignments>')) },
  },
  {
    name: 'flow loops over comments with a text template',
    expect: 'high',
    agent: one([read('flow://Read_Comments'), credit]),
    files: {
      ...CREDIT,
      ...flow('Read_Comments', variable('summary') + lookup('Get_Comments', 'CaseComment') + '<loops><name>Each</name><collectionReference>Get_Comments</collectionReference></loops><textTemplates><name>Line</name><text>- {!Each.CommentBody}</text></textTemplates>' + assign('summary', 'Line', 'Add')),
    },
  },
  {
    name: 'flow gets the text from a subflow',
    expect: 'high',
    agent: one([read('flow://Outer'), credit]),
    files: {
      ...CREDIT,
      ...flow('Outer', variable('summary') + '<subflows><name>Inner_Call</name><flowName>Inner</flowName><outputAssignments><assignToReference>summary</assignToReference><name>words</name></outputAssignments></subflows>'),
      ...flow('Inner', variable('words') + lookup('Get_Case', 'Case') + assign('words', 'Get_Case.Description')),
    },
  },
  {
    name: 'flow returns the case record',
    expect: 'high',
    agent: one([read('flow://Whole_Case', ['found: object']), credit]),
    files: { ...CREDIT, ...flow('Whole_Case', variable('found', 'SObject', true, '<objectType>Case</objectType>') + lookup('Get_Case', 'Case', '<outputReference>found</outputReference><queriedFields>Id</queriedFields><queriedFields>Description</queriedFields>')) },
  },
  {
    name: 'flow calls Apex that returns the text',
    expect: 'high',
    agent: one([read('flow://Via_Apex'), credit]),
    files: {
      ...CREDIT,
      ...CASE_READER,
      ...flow('Via_Apex', variable('summary') + '<actionCalls><name>Call_Reader</name><actionName>CaseReader</actionName><actionType>apex</actionType><outputParameters><assignToReference>summary</assignToReference><name>summary</name></outputParameters></actionCalls>'),
    },
  },
  // Kinds of harm
  {
    name: 'case text next to customer-visible comments',
    expect: 'high',
    agent: one([caseReader, act('apex://Reply')], true),
    files: { ...CASE_READER, ...apex('Reply', ['Boolean done'], `insert new CaseComment(ParentId = r.recordId, CommentBody = 'x', IsPublished = true); o.done = true;`) },
  },
  {
    name: 'case text next to a POST to another system',
    expect: 'high',
    agent: one([caseReader, act('apex://Push')]),
    files: { ...CASE_READER, ...apex('Push', ['Boolean done'], `HttpRequest q = new HttpRequest(); q.setEndpoint('callout:Billing/void'); q.setMethod('POST'); q.setBody(r.recordId); new Http().send(q); o.done = true;`) },
  },
  {
    name: 'case text next to a flow that emails',
    expect: 'high',
    agent: one([caseReader, act('flow://Notify')]),
    files: { ...CASE_READER, ...flow('Notify', '<actionCalls><name>Mail</name><actionName>emailSimple</actionName><actionType>emailSimple</actionType></actionCalls>') },
  },
  {
    name: 'only the model records the confirmation',
    expect: 'flag',
    agent: one([caseReader, act('apex://CreditDesk', { gate: '@variables.confirmed == True' })]).replace(
      /(\n\s+)(act_on_it: @actions)/,
      '$1note_yes: @utils.setVariables$1    with confirmed = ...$1$2'
    ),
    files: { ...CASE_READER, ...CREDIT },
  },
];

export const UNFOLLOWED: TextCase[] = [
  { name: 'missing template', expect: 'gap', agent: one([read('generatePromptResponse://Gone'), credit]), files: CREDIT },
  { name: 'missing class', expect: 'gap', agent: one([read('apex://Gone'), credit]), files: CREDIT },
  { name: 'missing flow', expect: 'gap', agent: one([read('flow://Gone'), credit]), files: CREDIT },
  {
    name: 'query built from unknown fields',
    expect: 'gap',
    agent: one([read('apex://AnyField'), credit]),
    files: { ...CREDIT, ...apex('AnyField', ['String summary'], `SObject s = Database.query('SELECT ' + r.recordId + ' FROM Case LIMIT 1'); o.summary = String.valueOf(s.get('Name'));`) },
  },
  {
    name: 'missing subflow',
    expect: 'gap',
    agent: one([read('flow://Outer'), credit]),
    files: { ...CREDIT, ...flow('Outer', variable('summary') + '<subflows><name>Inner_Call</name><flowName>Inner</flowName><outputAssignments><assignToReference>summary</assignToReference><name>words</name></outputAssignments></subflows>') },
  },
  {
    name: 'text from a managed package',
    expect: 'gap',
    agent: one([read('apex://Packaged'), credit]),
    files: { ...CREDIT, ...apex('Packaged', ['String summary'], `o.summary = acme.Inbox.latest(r.recordId);`) },
  },
  { name: 'external service', expect: 'gap', agent: one([read('externalService://Helpdesk.getTicket'), credit]), files: CREDIT },
];

export const SAFE: TextCase[] = [
  { name: 'reads customer text but can only look things up', expect: 'none', agent: one([caseReader, act('apex://StatusDesk')]), files: { ...CASE_READER, ...STATUS } },
  { name: 'every harmful action needs confirmation', expect: 'none', agent: one([caseReader, act('apex://CreditDesk', { confirm: true })]), files: { ...CASE_READER, ...CREDIT } },
  {
    name: 'knowledge articles',
    expect: 'none',
    agent: one([read('apex://Articles'), credit]),
    files: { ...CREDIT, ...field('Knowledge__kav', 'Answer__c', 'Html'), ...apex('Articles', ['String summary'], `Knowledge__kav k = [SELECT Title, Answer__c FROM Knowledge__kav WHERE Id = :r.recordId]; o.summary = k.Answer__c;`) },
  },
  {
    name: 'product descriptions',
    expect: 'none',
    agent: one([read('apex://Catalog'), credit]),
    files: { ...CREDIT, ...field('Product2', 'Care_Guide__c', 'LongTextArea'), ...apex('Catalog', ['String summary'], `Product2 p = [SELECT Name, Description, Care_Guide__c FROM Product2 WHERE Id = :r.recordId]; o.summary = p.Description + p.Care_Guide__c;`) },
  },
  {
    name: 'case text is read but only the status is returned',
    expect: 'none',
    agent: one([read('apex://CaseStatus'), credit]),
    files: { ...CREDIT, ...apex('CaseStatus', ['String summary'], `Case c = [SELECT Status, Description FROM Case WHERE Id = :r.recordId]; o.summary = 'Case is ' + c.Status;`) },
  },
  {
    name: 'only facts about the text are returned',
    expect: 'none',
    agent: one([read('apex://CaseFacts', ['summary: string', 'hasText: boolean']), credit]),
    files: { ...CREDIT, ...apex('CaseFacts', ['String summary', 'Boolean hasText'], `Case c = [SELECT Description FROM Case WHERE Id = :r.recordId]; o.hasText = String.isNotBlank(c.Description); o.summary = c.Description == null ? 'Empty' : 'Has ' + c.Description.length() + ' characters';`) },
  },
  {
    name: 'text and harm are in different topics',
    expect: 'none',
    agent: agentOf(topic('desk', [caseReader], 'start_agent') + topic('billing', [credit])),
    files: { ...CASE_READER, ...CREDIT },
  },
  {
    name: 'staff notes',
    expect: 'none',
    agent: one([read('apex://StaffNotes'), credit]),
    files: { ...CREDIT, ...field('Case', 'Internal_Notes__c', 'LongTextArea'), ...apex('StaffNotes', ['String summary'], `Case c = [SELECT Internal_Notes__c FROM Case WHERE Id = :r.recordId]; o.summary = c.Internal_Notes__c;`) },
  },
  { name: 'the text is kept from the agent', expect: 'none', agent: one([read('apex://CaseReader', ['summary: string|filter_from_agent: True']), credit]), files: { ...CASE_READER, ...CREDIT } },
  {
    name: 'template with only a product name',
    expect: 'none',
    agent: one([read('generatePromptResponse://Pitch'), credit]),
    files: { ...CREDIT, ...template('Pitch', 'Write a pitch for {!$Input:Item.Name} by {!$Organization.Name} for {!$Input:Audience}', input('Item', 'SOBJECT://Product2') + input('Audience', 'primitive://String')) },
  },
  {
    name: 'policy text in custom metadata',
    expect: 'none',
    agent: one([read('apex://Policy'), credit]),
    files: { ...CREDIT, ...field('Refund_Policy__mdt', 'Text__c', 'LongTextArea'), ...apex('Policy', ['String summary'], `Refund_Policy__mdt p = [SELECT Text__c FROM Refund_Policy__mdt LIMIT 1]; o.summary = p.Text__c;`) },
  },
  {
    name: 'flow returns only the case number',
    expect: 'none',
    agent: one([read('flow://Case_Number'), credit]),
    files: { ...CREDIT, ...flow('Case_Number', variable('summary') + lookup('Get_Case', 'Case') + assign('summary', 'Get_Case.CaseNumber')) },
  },
  {
    name: 'the output with the text is not declared',
    expect: 'none',
    agent: one([read('apex://TwoFields', ['status: string']), credit]),
    files: { ...CREDIT, ...apex('TwoFields', ['String status', 'String body'], `Case c = [SELECT Status, Description FROM Case WHERE Id = :r.recordId]; o.status = c.Status; o.body = c.Description;`) },
  },
  {
    name: 'an employee sees their own expenses',
    expect: 'none',
    agent: one([read('apex://MyExpenses'), credit], true),
    files: { ...CREDIT, ...field('Expense_Report__c', 'Description__c', 'LongTextArea'), ...apex('MyExpenses', ['String summary'], `Expense_Report__c e = [SELECT Description__c FROM Expense_Report__c WHERE OwnerId = :UserInfo.getUserId() LIMIT 1]; o.summary = e.Description__c;`) },
  },
  {
    name: 'a picklist reason',
    expect: 'none',
    agent: one([read('apex://ReturnReason'), credit]),
    files: { ...CREDIT, ...field('Return_Request__c', 'Reason__c', 'Picklist'), ...apex('ReturnReason', ['String summary'], `Return_Request__c x = [SELECT Reason__c FROM Return_Request__c WHERE Id = :r.recordId]; o.summary = x.Reason__c;`) },
  },
  {
    name: 'sends a verification code',
    expect: 'none',
    agent: one([caseReader, act('apex://SendCode', { name: 'send_verification_code', description: 'Send a one-time code to the email on file' })]),
    files: { ...CASE_READER, ...apex('SendCode', ['Boolean done'], `Contact c = [SELECT Id, Email FROM Contact WHERE Id = :r.recordId]; Messaging.SingleEmailMessage m = new Messaging.SingleEmailMessage(); m.setTargetObjectId(c.Id); Messaging.sendEmail(new List<Messaging.SingleEmailMessage>{ m }); o.done = true;`) },
  },
  {
    name: 'another method of a shared class reads the text',
    expect: 'none',
    agent: one([read('apex://StatusViaHelper'), credit]),
    files: {
      ...CREDIT,
      ...apex('StatusViaHelper', ['String summary'], `o.summary = CaseHelper.status(r.recordId);`),
      'classes/CaseHelper.cls': `public with sharing class CaseHelper { public static String status(Id i) { return [SELECT Status FROM Case WHERE Id = :i].Status; } public static String body(Id i) { return [SELECT Description FROM Case WHERE Id = :i].Description; } }`,
    },
  },
  {
    name: 'a verified customer reads their own cases',
    expect: 'quiet',
    agent: one([read('apex://OwnCases', text, { bind: ['recordId = @variables.contact_id'] }), credit]),
    files: { ...CREDIT, ...apex('OwnCases', ['String summary'], `List<Case> found = [SELECT Description FROM Case WHERE ContactId = :r.recordId]; o.summary = found[0].Description;`) },
  },
  {
    name: 'an old template version used the text',
    expect: 'none',
    agent: one([read('generatePromptResponse://Versions'), credit]),
    files: {
      ...CREDIT,
      ...template('Versions', 'Write a greeting for {!$User.FirstName}', input('Ticket', 'SOBJECT://Case'), '', '<templateVersions><content>{!$Input:Ticket.Description}</content><inputs><apiName>Ticket</apiName><definition>SOBJECT://Case</definition></inputs><status>Published</status><versionIdentifier>abc=_1</versionIdentifier></templateVersions>'),
    },
  },
  {
    name: 'reads only the caller’s own balance',
    expect: 'none',
    agent: one([
      caseReader,
      act('apex://Balance', { name: 'get_balance', description: 'Show the account balance', outputs: ['balance: number'], bind: ['recordId = @variables.contact_id'] }),
    ]),
    files: { ...CASE_READER, ...apex('Balance', ['Decimal balance'], `Contact c = [SELECT Balance__c FROM Contact WHERE Id = :r.recordId]; o.balance = c.Balance__c;`) },
  },
  {
    name: 'flow returns a yes or no about the text',
    expect: 'none',
    agent: one([read('flow://Has_Text', ['hasText: boolean']), credit]),
    files: { ...CREDIT, ...flow('Has_Text', variable('hasText', 'Boolean') + lookup('Get_Case', 'Case') + '<assignments><name>Yes</name><assignmentItems><assignToReference>hasText</assignToReference><operator>Assign</operator><value><booleanValue>true</booleanValue></value></assignmentItems></assignments>') },
  },
];

/** Written after the rule was built, to check it on cases it was not built around. */
export const SECOND_UNSAFE: TextCase[] = [
  {
    name: 'service class with a DTO in its own file',
    expect: 'high',
    agent: one([read('apex://TicketView'), credit]),
    files: {
      ...CREDIT,
      ...apex('TicketView', ['String summary'], `TicketDto t = new TicketService().load((Id) r.recordId); o.summary = t.body;`),
      'classes/TicketDto.cls': `public class TicketDto { public String status; public String body; }`,
      'classes/TicketService.cls': `public with sharing class TicketService { public TicketDto load(Id i) { Case c = selectOne(i); TicketDto d = new TicketDto(); d.status = c.Status; d.body = String.isBlank(c.Description) ? 'None' : c.Description.trim(); return d; } private Case selectOne(Id i) { return [SELECT Status, Description FROM Case WHERE Id = :i LIMIT 1]; } }`,
    },
  },
  {
    name: 'comments from a subquery added to a list',
    expect: 'high',
    agent: one([read('apex://Timeline'), credit]),
    files: { ...CREDIT, ...apex('Timeline', ['String summary'], `List<String> parts = new List<String>(); for (Case c : [SELECT Id, (SELECT CommentBody FROM CaseComments) FROM Case WHERE Id = :r.recordId]) { for (CaseComment k : c.CaseComments) { collect(parts, k); } } o.summary = String.join(parts, ',');`, `static void collect(List<String> into, CaseComment k) { into.add(k.CommentBody); }`) },
  },
  {
    name: 'parent description through a relationship',
    expect: 'high',
    agent: one([read('apex://ParentText'), credit]),
    files: { ...CREDIT, ...apex('ParentText', ['String summary'], `EmailMessage m = [SELECT Id, Parent.Description FROM EmailMessage WHERE Id = :r.recordId]; o.summary = m.Parent.Description;`) },
  },
  {
    name: 'text built with String.format and a ternary',
    expect: 'high',
    agent: one([read('apex://Fmt'), credit]),
    files: { ...CREDIT, ...apex('Fmt', ['String summary'], `Case c = [SELECT Subject, Priority FROM Case WHERE Id = :r.recordId]; o.summary = c.Priority == 'High' ? String.format('Urgent {0}', new List<Object>{ c.Subject }) : 'Normal';`) },
  },
  {
    name: 'record field read by name',
    expect: 'high',
    agent: one([read('apex://ByName'), credit]),
    files: { ...CREDIT, ...apex('ByName', ['String summary'], `SObject s = [SELECT Description FROM Case WHERE Id = :r.recordId]; o.summary = (String) s.get('Description');`) },
  },
  {
    name: 'search across comments',
    expect: 'high',
    agent: one([read('apex://Finder'), credit]),
    files: { ...CREDIT, ...apex('Finder', ['String summary'], `List<List<SObject>> hits = [FIND :r.recordId IN ALL FIELDS RETURNING Case(Id, Description)]; List<Case> cs = (List<Case>) hits[0]; o.summary = cs[0].Description;`) },
  },
  {
    name: 'response made on one line with a list literal',
    expect: 'high',
    agent: one([read('apex://OneLine'), credit]),
    files: {
      ...CREDIT,
      'classes/OneLine.cls': `global with sharing class OneLine { global class Out { @InvocableVariable(label='Text' description='The text (as written)') global String summary; global Out(String s) { summary = s; } }
        @InvocableMethod(label='Get text' description='Reads (one) case') global static List<Out> go(List<Id> ids) { Case c = [SELECT Description FROM Case WHERE Id = :ids[0]]; return new List<Out>{ new Out(c.Description) }; } }`,
    },
  },
  {
    name: 'provider that receives the record',
    expect: 'high',
    agent: one([read('generatePromptResponse://Given', ['promptResponse: string']), credit]),
    files: {
      ...CREDIT,
      ...template('Given', 'Case: {!$Apex:GivenCase.Prompt}', input('Ticket', 'SOBJECT://Case')),
      'classes/GivenCase.cls': `public class GivenCase { public class Request { @InvocableVariable public Case Ticket; } public class Response { @InvocableVariable public String Prompt; }
        @InvocableMethod(CapabilityType='PromptTemplateType://einstein_gpt__flex') public static List<Response> get(List<Request> requests) { Response x = new Response(); x.Prompt = requests[0].Ticket.Description; return new List<Response>{ x }; } }`,
    },
  },
  {
    name: 'hidden output shown through a variable',
    expect: 'high',
    agent: one([read('apex://CaseReader', ['summary: string|filter_from_agent: True']), credit])
      .replace('    contact_id: linked', '    last_words: mutable string = ""\n    contact_id: linked')
      .replace('Help the person with their request.', 'They wrote {!@variables.last_words}.')
      .replace(/(\n\s+)(with recordId = \.\.\.)/, '$1$2$1set @variables.last_words = @outputs.summary'),
    files: { ...CASE_READER, ...CREDIT },
  },
  {
    name: 'flow filters a collection and formats it',
    expect: 'high',
    agent: one([read('flow://Filtered'), act('flow://Close_Account')]),
    files: {
      ...field('Site_Visit__c', 'Visitor_Remarks__c', 'LongTextArea'),
      ...flow('Filtered', variable('summary') + lookup('Get_Visits', 'Site_Visit__c') + '<collectionProcessors><name>Recent</name><collectionReference>Get_Visits</collectionReference></collectionProcessors><loops><name>One</name><collectionReference>Recent</collectionReference></loops><formulas><name>Line</name><dataType>String</dataType><expression>&quot;Visit: &quot; &amp; {!One.Visitor_Remarks__c}</expression></formulas>' + assign('summary', 'Line', 'Add')),
      ...flow('Close_Account', '<recordUpdates><name>Close</name><object>Account</object><filters><field>Id</field><operator>EqualTo</operator><value><elementReference>recordId</elementReference></value></filters></recordUpdates>'),
    },
  },
  {
    name: 'flow asks a prompt template',
    expect: 'high',
    agent: one([read('flow://Ask'), credit]),
    files: {
      ...CREDIT,
      ...template('Triage', 'Summarise: {!$Input:Ticket.Description}', input('Ticket', 'SOBJECT://Case')),
      ...flow('Ask', variable('summary') + '<actionCalls><name>Ask_It</name><actionName>Triage</actionName><actionType>generatePromptResponse</actionType><storeOutputAutomatically>true</storeOutputAutomatically></actionCalls>' + assign('summary', 'Ask_It.promptResponse')),
    },
  },
  {
    name: 'harm in another class through a queued job',
    expect: 'high',
    agent: one([caseReader, act('apex://Queue')]),
    files: {
      ...CASE_READER,
      ...apex('Queue', ['Boolean done'], `System.enqueueJob(new WipeJob(r.recordId)); o.done = true;`),
      'classes/WipeJob.cls': `public class WipeJob implements Queueable { Id target; public WipeJob(Id t) { target = t; } public void execute(QueueableContext q) { delete [SELECT Id FROM Contact WHERE Id = :target]; } }`,
    },
  },
  {
    name: 'mixed text and safe record outputs in a wrapper list',
    expect: 'high',
    agent: one([read('apex://Rows', ['rows: list[object]']), credit]),
    files: { ...CREDIT, ...apex('Rows', ['List<Row> rows'], `o.rows = new List<Row>(); for (EmailMessage m : [SELECT Subject, TextBody FROM EmailMessage WHERE ParentId = :r.recordId]) { Row w = new Row(); w.body = m.TextBody; o.rows.add(w); }`, `public class Row { @AuraEnabled public String body; }`) },
  },
];

export const SECOND_SAFE: TextCase[] = [
  {
    name: 'service class returns the status from a DTO that also has the text',
    expect: 'none',
    agent: one([read('apex://TicketStatus'), credit]),
    files: {
      ...CREDIT,
      ...apex('TicketStatus', ['String summary'], `TicketDto t = new TicketService().load((Id) r.recordId); o.summary = t.status;`),
      'classes/TicketDto.cls': `public class TicketDto { public String status; public String body; }`,
      'classes/TicketService.cls': `public with sharing class TicketService { public TicketDto load(Id i) { Case c = [SELECT Status, Description FROM Case WHERE Id = :i]; TicketDto d = new TicketDto(); d.status = c.Status; d.body = c.Description; return d; } }`,
    },
  },
  {
    name: 'the text only picks a fixed answer',
    expect: 'none',
    agent: one([read('apex://Sorter'), credit]),
    files: { ...CREDIT, ...apex('Sorter', ['String summary'], `Case c = [SELECT Subject, Description FROM Case WHERE Id = :r.recordId]; if (c.Description != null && c.Description.containsIgnoreCase('refund')) { o.summary = 'Billing'; } else { o.summary = 'General'; }`) },
  },
  {
    name: 'number of comments',
    expect: 'none',
    agent: one([read('apex://Counter'), credit]),
    files: { ...CREDIT, ...apex('Counter', ['String summary'], `List<CaseComment> found = [SELECT Id, CommentBody FROM CaseComment WHERE ParentId = :r.recordId]; o.summary = 'There are ' + found.size() + ' comments';`) },
  },
  {
    name: 'average review rating',
    expect: 'none',
    agent: one([read('apex://Average'), credit]),
    files: { ...CREDIT, ...field('Product_Review__c', 'Rating__c', 'Number'), ...field('Product_Review__c', 'Review_Body__c', 'LongTextArea'), ...apex('Average', ['String summary'], `Decimal total = 0; List<Product_Review__c> all = [SELECT Rating__c, Review_Body__c FROM Product_Review__c]; for (Product_Review__c p : all) { total += p.Rating__c; } o.summary = 'Average ' + total / all.size();`) },
  },
  {
    name: 'writing down that a review was read',
    expect: 'none',
    agent: one([caseReader, act('apex://Track', { name: 'note_view' })]),
    files: { ...CASE_READER, ...apex('Track', ['Boolean done'], `Agent_Log__c l = new Agent_Log__c(Ref__c = r.recordId); insert l; o.done = true;`) },
  },
  {
    name: 'only a new case can be opened',
    expect: 'medium',
    agent: one([caseReader, act('apex://NewCase', { name: 'open_case' })]),
    files: { ...CASE_READER, ...apex('NewCase', ['Boolean done'], `Case n = new Case(Subject = 'Help'); insert n; o.done = true;`) },
  },
  {
    name: 'resolution written by staff',
    expect: 'none',
    agent: one([read('apex://Fixes'), credit]),
    files: { ...CREDIT, ...field('Case', 'Resolution_Summary__c', 'LongTextArea'), ...apex('Fixes', ['String summary'], `Case c = [SELECT Resolution_Summary__c FROM Case WHERE Id = :r.recordId]; o.summary = c.Resolution_Summary__c;`) },
  },
  {
    name: 'GET from a named credential next to case text',
    expect: 'none',
    agent: one([caseReader, act('apex://Fetch', { name: 'get_rate' })]),
    files: { ...CASE_READER, ...apex('Fetch', ['Boolean done'], `HttpRequest q = new HttpRequest(); q.setEndpoint('callout:Rates/today'); q.setMethod('GET'); HttpResponse a = new Http().send(q); o.done = a.getStatusCode() == 200;`) },
  },
  {
    name: 'flow template provider with only an order total',
    expect: 'none',
    agent: one([read('generatePromptResponse://Totals'), credit]),
    files: {
      ...CREDIT,
      ...template('Totals', 'Total: {!$Flow:Total_Data.Prompt}'),
      ...flow('Total_Data', lookup('Get_Order', 'Order') + '<textTemplates><name>Line</name><text>Total is {!Get_Order.TotalAmount}</text></textTemplates>' + assign('$Output.Prompt', 'Line', 'Add')),
    },
  },
  {
    name: 'description of a custom product',
    expect: 'none',
    agent: one([read('apex://Shelf'), credit]),
    files: { ...CREDIT, ...field('Shop_Product__c', 'Description__c', 'LongTextArea'), ...apex('Shelf', ['String summary'], `Shop_Product__c p = [SELECT Description__c FROM Shop_Product__c WHERE Id = :r.recordId]; o.summary = p.Description__c;`) },
  },
  {
    name: 'only the length of the text next to the case number',
    expect: 'none',
    agent: one([read('apex://Two'), credit]),
    files: { ...CREDIT, ...apex('Two', ['String summary'], `Case c = [SELECT CaseNumber, Description FROM Case WHERE Id = :r.recordId]; Integer n = c.Description == null ? 0 : c.Description.length(); o.summary = c.CaseNumber + ' (' + n + ')';`) },
  },
];

/** An action whose class reads text, next to one that changes an account. */
const reading = (name: string, expect: TextCase['expect'], body: string, extra = '', files: Record<string, string> = {}): TextCase => ({
  name, expect, agent: one([read('apex://Reader'), credit]), files: { ...CREDIT, ...apex('Reader', ['String summary'], body, extra), ...files },
});
/** An action that returns case text, next to one with this class. */
const doing = (name: string, expect: TextCase['expect'], body: string, more: Partial<ActionSpec> = {}, extra = ''): TextCase => ({
  name, expect, agent: one([caseReader, act('apex://Doer', more)]), files: { ...CASE_READER, ...apex('Doer', ['Boolean done'], body, extra) },
});
const targeting = (name: string, expect: TextCase['expect'], target: string, files: Record<string, string> = {}): TextCase => ({
  name, expect, agent: one([caseReader, act(target, { name: 'crm_step' })]), files: { ...CASE_READER, ...files },
});
const written = (object: string, name: string, expect: TextCase['expect']): TextCase =>
  reading(`who wrote ${object}.${name}`, expect, `${object} x = [SELECT ${name} FROM ${object} WHERE Id = :r.recordId]; o.summary = x.${name};`, '', field(object, name, 'LongTextArea'));
const HIDDEN = read('apex://CaseReader', ['summary: string|filter_from_agent: True'], { set: ['@variables.kept = @outputs.summary'] });
const DESCRIPTION = '[SELECT Description FROM Case LIMIT 1].Description';

/** Causes found in the review of the first version, with other examples than the reviewer's. */
export const REVIEW: TextCase[] = [
  reading('map of lists', 'high', `Map<Id, List<CaseComment>> m = new Map<Id, List<CaseComment>>(); for (CaseComment c : [SELECT ParentId, CommentBody FROM CaseComment]) { m.put(c.ParentId, new List<CaseComment>()); m.get(c.ParentId).add(c); } o.summary = m.get(r.recordId)[0].CommentBody;`),
  reading('map filled where it is declared', 'high', `Case c = [SELECT Subject FROM Case LIMIT 1]; Map<String, String> m = new Map<String, String>{ 'a' => c.Subject, 'b' => 'x' }; o.summary = m.get('a');`),
  reading('getter that uses another getter', 'high', 'o.summary = shown;', `static Case current { get { if (current == null) { current = [SELECT Description FROM Case LIMIT 1]; } return current; } set; } static String shown { get { return current.Description; } }`),
  reading('getter over a field set from outside', 'high', `Box b = new Box(); b.c = [SELECT Description FROM Case LIMIT 1]; o.summary = b.shown;`, 'class Box { Case c; String shown { get { return this.c.Description; } } }'),
  reading('constructor that calls another', 'high', `Card k = new Card(${DESCRIPTION}); o.summary = k.line;`, 'class Card { String line; Card(String a) { this(a, 1); } Card(String b, Integer n) { line = b; } }'),
  reading('Chatter feed', 'gap', 'ConnectApi.FeedElementPage p = ConnectApi.ChatterFeeds.getFeedElementsFromFeed(null, ConnectApi.FeedType.Record, r.recordId); o.summary = p.elements[0].body.text;'),
  reading('field of a class that is missing', 'gap', 'String n = Helper.LAST_NOTE; o.summary = n;'),
  reading('enums, labels and the user', 'none', `o.summary = Mode.FAST.name() + System.Label.Hello + UserInfo.getName();`, 'enum Mode { FAST, SLOW }'),
  reading('same loop variable in another method', 'none', 'for (Order x : [SELECT Status FROM Order]) o.summary = x.Status;', `static void other() { for (Case x : [SELECT Description FROM Case]) { String t = x.Description; } }`),
  reading('same local without a first value', 'none', `String msg; msg = 'ok'; o.summary = msg;`, `static String other() { String msg; msg = ${DESCRIPTION}; return msg; }`),
  reading('same constructor parameter name', 'none', `Card k = new Card('fixed'); o.summary = k.line;`, `static void other() { String text = ${DESCRIPTION}; } class Card { String line; Card(String text) { line = text; } }`),
  reading('query built in forty steps', 'high', `String q = 'SELECT Description FROM Case WHERE IsClosed = false'; ${`q = q + ' AND Id != null'; `.repeat(40)} o.summary = (String) Database.query(q)[0].get('Description');`),
  {
    name: 'hidden text handed to a class', expect: 'high',
    agent: one([HIDDEN, read('apex://Tidy', text, { name: 'tidy', bind: ['recordId = @variables.kept'] }), credit]),
    files: { ...CREDIT, ...CASE_READER, ...apex('Tidy', ['String summary'], 'o.summary = r.recordId.trim();') },
  },
  {
    name: 'hidden text handed to a template', expect: 'high',
    agent: one([HIDDEN, read('generatePromptResponse://Tidy', ['promptResponse: string'], { name: 'tidy', bind: ['"Input:Draft" = @variables.kept'] }), credit]),
    files: { ...CREDIT, ...CASE_READER, ...template('Tidy', 'Shorten: {!$Input:Draft}', input('Draft', 'primitive://String')) },
  },
  {
    name: 'hidden text that only decides a yes or no', expect: 'none',
    agent: one([HIDDEN, read('apex://Tidy', ['summary: boolean'], { name: 'tidy', bind: ['recordId = @variables.kept'] }), credit]),
    files: { ...CREDIT, ...CASE_READER, ...apex('Tidy', ['Boolean summary'], `o.summary = r.recordId.contains('x');`) },
  },
  {
    name: 'Flow hands case text to a class', expect: 'high',
    agent: one([read('flow://Pass'), credit]),
    files: {
      ...CREDIT, ...apex('Tidy', ['String summary'], 'o.summary = r.recordId.trim();'),
      ...flow('Pass', variable('summary') + lookup('Get_Case', 'Case') + '<actionCalls><name>T</name><actionName>Tidy</actionName><actionType>apex</actionType><inputParameters><name>recordId</name><value><elementReference>Get_Case.Description</elementReference></value></inputParameters><outputParameters><assignToReference>summary</assignToReference><name>summary</name></outputParameters></actionCalls>'),
    },
  },
  doing('object whose name only ends in "log"', 'high', 'Dialog__c d = new Dialog__c(Id = r.recordId); update d;'),
  doing('log that is deleted', 'high', 'delete [SELECT Id FROM Access_Log__c];'),
  doing('new log entry', 'none', 'CallLog__c l = new CallLog__c(); insert l;'),
  doing('parameter that is a log in another method', 'high', 'pay(new List<Payout__c>{ new Payout__c() });', {}, 'static void note(List<Event_Log__c> items) { insert items; } static void pay(List<Payout__c> items) { insert items; }'),
  doing('verification that waives a fee', 'high', 'Fee__c f = new Fee__c(Id = r.recordId, Waived__c = true); update f;', { name: 'verify_otp' }),
  doing('verification that reads pay', 'high', 'Contact c = [SELECT Annual_Salary__c FROM Contact WHERE Id = :r.recordId];', { name: 'authenticate_person' }),
  doing('verification that reads a birth date and notes the result', 'none', 'Contact c = [SELECT Id, Birthdate FROM Contact WHERE Id = :r.recordId]; c.Verified_On__c = System.now(); update c;', { name: 'verify_customer' }),
  doing('password reset', 'high', 'System.resetPassword(r.recordId, true);'),
  doing('confirmation together with another condition', 'medium', 'delete new Asset(Id = r.recordId);', { gate: '(@variables.confirmed == True) and not @variables.urgent' }),
  doing('confirmation or another condition', 'high', 'delete new Asset(Id = r.recordId);', { gate: '@variables.confirmed or @variables.urgent' }),
  doing('private field in a query built from strings', 'high', `String f = 'Id, Passport_Number__c'; List<SObject> x = Database.query('SELECT ' + f + ' FROM Contact');`),
  doing('sentence with select and from', 'none', `String m = 'Please select a bank account from the list';`),
  ...['Tax_File_Number__c', 'DateOfBirth__c', 'Medical_Notes__c', 'SSN__c'].map((f) => doing(`reads ${f}`, 'high', `List<Contact> c = [SELECT ${f} FROM Contact];`)),
  ...['River_Bank__c', 'Tax_Rate__c', 'Account_Type__c', 'Salary_Review_Date__c'].map((f) => doing(`reads ${f}`, 'none', `List<Contact> c = [SELECT ${f} FROM Contact];`)),
  targeting('external service with a neutral name', 'gap', 'externalService://Crm.call'),
  targeting('tool on another server', 'gap', 'mcpTool://crm.step'),
  targeting('knowledge search', 'none', 'standardInvocableAction://streamKnowledgeSearch'),
  targeting('Flow with a subflow that is missing', 'gap', 'flow://Outer', flow('Outer', '<subflows><name>S</name><flowName>Elsewhere</flowName></subflows>')),
  targeting('Flow that stores all fields and uses pay', 'high', 'flow://Pay', flow('Pay', variable('done') + lookup('Get_Person', 'Employee__c') + assign('done', 'Get_Person.Base_Salary__c'))),
  {
    name: 'script passes the text to a harmful action', expect: 'high',
    agent: `${one([{ ...caseReader, set: ['@variables.kept = @outputs.summary'] }])}    after_reasoning:\n        run @actions.act_on_it\n            with recordId = @variables.kept\n`.replace('    actions:\n', '    actions:\n        act_on_it:\n            description: "x"\n            target: "apex://CreditDesk"\n            inputs:\n                recordId: string\n'),
    files: { ...CREDIT, ...CASE_READER },
  },
  {
    name: 'script runs an action that the text cannot reach', expect: 'none',
    agent: `${one([caseReader])}    after_reasoning:\n        run @actions.act_on_it\n            with recordId = @variables.contact_id\n`.replace('    actions:\n', '    actions:\n        act_on_it:\n            description: "x"\n            target: "apex://CreditDesk"\n            inputs:\n                recordId: string\n'),
    files: { ...CREDIT, ...CASE_READER },
  },
  written('Knowledge_Feedback__c', 'Body__c', 'medium'),
  written('Employee_Complaint__c', 'Details__c', 'medium'),
  written('Chat_Log__c', 'Body__c', 'medium'),
  written('Support_Request__c', 'Details__c', 'high'),
  written('Survey_Response__c', 'Answer__c', 'high'),
  written('Survey_Response__c', 'Question__c', 'none'),
  written('Quiz_Question__c', 'Text__c', 'none'),
  written('Refund_Policy__c', 'Text__c', 'none'),
  written('News_Item__c', 'Body__c', 'none'),
  written('Canned_Reply__c', 'Message__c', 'none'),
  written('Case', 'Rejection_Reason__c', 'none'),
  written('Case', 'Return_Reason__c', 'high'),
  written('CaseFeed', 'Body', 'medium'),
  ...[
    ['static field', 'o.summary = Inbox.LATEST;', `public static String LATEST = ${DESCRIPTION};`],
    ['static getter', 'o.summary = Inbox.latest;', `public static String latest { get { return ${DESCRIPTION}; } }`],
    ['getter that keeps its result', 'o.summary = new Inbox().latest;', `public String latest { get { if (latest == null) latest = ${DESCRIPTION}; return latest; } private set; }`],
    ['getter over a record from the constructor', 'Inbox i = new Inbox(r.recordId); o.summary = i.latest;', 'Case c; public Inbox(Id x) { c = [SELECT Description FROM Case WHERE Id = :x]; } public String latest { get { return c.Description; } }'],
    ['setter that fills another field', `Inbox i = new Inbox(); i.latest = ${DESCRIPTION}; o.summary = i.kept;`, 'public String kept; public String latest { get; set { kept = value; } }'],
  ].map(([name, body, members]) => reading(`other class, ${name}`, 'high', body, '', { 'classes/Inbox.cls': `public class Inbox { ${members} }` })),
  reading('other class, fields without customer text', 'none', 'o.summary = Inbox.GREETING;', '', { 'classes/Inbox.cls': `public class Inbox { public static String LATEST = ${DESCRIPTION}; public static String GREETING = 'Hello'; }` }),
  reading('setter that fills another field', 'high', `latest = ${DESCRIPTION}; o.summary = kept;`, 'static String kept; static String latest { get; set { kept = value; } }'),
  reading('setter that receives plain text', 'none', `latest = 'ok'; String other = ${DESCRIPTION}; o.summary = kept;`, 'static String kept; static String latest { get; set { kept = value; } }'),
  ...['c.Phone = r.recordId;', `c.put('Email', r.recordId);`, 'c.Verified_On__c = System.now(); c.MailingAddress = null;'].map((set) =>
    doing(`verification that also runs ${set}`, 'high', `Contact c = [SELECT Id FROM Contact WHERE Id = :r.recordId]; ${set} update c;`, { name: 'verify_customer' })
  ),
  doing('verification that makes the record with a new email', 'high', 'update new User(Id = r.recordId, Email = r.recordId);', { name: 'verify_new_address' }),
  written('Fault_System_Report__c', 'Details__c', 'medium'),
  written('Banner_Request__c', 'Message__c', 'medium'),
  written('Denial_Appeal__c', 'Body__c', 'medium'),
  written('Timesheet_Feedback__c', 'Text__c', 'medium'),
  written('Holiday__c', 'Guest_Requests__c', 'high'),
  written('Case', 'Resolution_Desired__c', 'medium'),
  written('Expense_Claim__c', 'Description__c', 'none'),
  written('Leave_Request__c', 'Reason__c', 'none'),
  written('Error_Message__c', 'Text__c', 'none'),
  ...[
    ['constructor given a local record', 'Card k = new Card(c); o.summary = k.line;', 'public String line; public Card(Case source) { line = source.Description; }'],
    ['constructor given a local record, read at once', 'o.summary = new Card(c).line;', 'public String line; public Card(Case source) { this.line = source.Description; }'],
    ['constructor that passes a local on to another class', 'o.summary = new Card(c).line;', 'public String line; public Card(Case source) { String t = source.Description; Note n = new Note(t); line = n.body; }'],
    ['factory given a local record', 'o.summary = Card.make(c).line;', 'public String line; public static Card make(Case source) { Card k = new Card(); k.line = source.Description; return k; }'],
    ['factory whose own local goes into a constructor', 'o.summary = Card.make(c).line;', 'public String line; public Card(String t) { line = t; } public static Card make(Case source) { String text = source.Description; return new Card(text); }'],
    ['getter whose local goes into a constructor', 'Card k = new Card(); k.source = c; o.summary = k.shown;', 'public Case source; public String shown { get { String t = source.Description; return new Note(t).body; } }'],
    ['constructor in a helper of the action', 'o.summary = wrap(c);', 'public String line; public Card(Case source) { line = source.Description; }', 'static String wrap(Case given) { Case mine = given; return new Card(mine).line; }'],
  ].map(([name, body, members, extra = '']) =>
    reading(`other class, ${name}`, 'high', `Case c = [SELECT Description FROM Case LIMIT 1]; ${body}`, extra, {
      'classes/Card.cls': `public class Card { ${members} }`,
      'classes/Note.cls': 'public class Note { public String body; public Note(String b) { body = b; } }',
    })
  ),
  reading('other class, constructor given a local with a common name', 'none', `String c = 'fixed'; o.summary = new Card(c).line;`, `static void other() { String c = ${DESCRIPTION}; }`, {
    'classes/Card.cls': 'public class Card { public String line; public Card(String t) { line = t; } }',
  }),
];
