/**
 * Plain-English vulnerability risk explanations and Markdown risk report formatter.
 * Translates technical static, org-posture, and behavioral findings into clear
 * descriptions of what was found, why it represents a risk, and how to address it.
 */

import path from 'node:path';
import { ImpactLedgerReport } from '../evidence/impactLedger.js';
import { JudgedRow } from '../judge/autoJudge.js';
import { ReadinessDecision } from '../report/readiness.js';
import { AuditResult, Finding, SEVERITY_RANK, Severity } from '../types.js';

export interface RuleExplanation {
  plainTitle: string;
  whatItMeans: string;
  whyItIsARisk: string;
  fixGuidance: string;
}

/** For changes where an ownership check is not enough, or is the wrong check. */
const BEYOND_OWNERSHIP =
  ' If the chat can choose which field to change, also allow only a fixed list of fields or use narrow actions. If the action cancels something, also check its status and ask for confirmation. If it approves something, check that the person may approve it and did not submit it, because ownership is the wrong test. If it changes contact details, first check a one-time code sent to the details on file.';

export const RULE_EXPLANATIONS: Record<string, RuleExplanation> = {
  // AgentScript rules
  'AGS-E2': {
    plainTitle: 'Sensitive or Private Data Embedded in Agent Script Instructions',
    whatItMeans:
      'Hardcoded personal or sensitive values (such as sample customer records, IDs, or private details) appear directly inside the agent prompt before any identity check.',
    whyItIsARisk:
      'Anyone interacting with the agent—including unauthenticated visitors—can trick the model into repeating its instructions or prompt contents, leaking embedded sensitive information.',
    fixGuidance:
      'Remove hardcoded sensitive literals from AgentScript instructions and load customer-specific data dynamically only after identity verification.',
  },
  'AGS-G1': {
    plainTitle: 'Security Check Enforced Only by Written Prompt Instructions',
    whatItMeans:
      'The agent instructions tell the AI model in plain English to verify the user or check permissions, but there is no deterministic code/script guard enforcing that rule.',
    whyItIsARisk:
      'Large language models can be persuaded by prompt injection or social engineering to ignore written instructions. Without a hard deterministic gate (`available when`), an attacker can invoke sensitive actions without ever passing verification.',
    fixGuidance:
      'Enforce verification and authorization with a deterministic `available when` precondition backed by a verified state variable rather than relying on natural-language instructions alone.',
  },
  'AGS-G2': {
    plainTitle: 'Risky Agent Action Has No Protective Guard',
    whatItMeans:
      'An action that changes Salesforce data or returns sensitive data can be triggered by the AI agent with no deterministic precondition (`available when`) or user confirmation, or its precondition is already true or can be made true from the chat.',
    whyItIsARisk:
      'An attacker (or a confused AI model) can trigger unauthorized data changes, cancellations, or transactions immediately, causing data corruption, financial loss, or unauthorized account modifications.',
    fixGuidance:
      'Protect every mutating action with a deterministic `available when` precondition and/or `require_user_confirmation: True` tied to a resettable confirmation variable.',
  },
  'AGS-CRED-1': {
    plainTitle: 'Hardcoded Credential or API Key Embedded in Agent Script',
    whatItMeans:
      'An API key, bearer token, or secret is written directly inside an AgentScript (`.agent`) file.',
    whyItIsARisk:
      'Prompt-extraction attacks can coerce the AI model into repeating its instructions or variables verbatim, leaking live credentials directly to attackers.',
    fixGuidance:
      'Remove all credentials from `.agent` files and authenticate outbound integrations inside Apex/Flow using Salesforce Named Credentials.',
  },

  // Apex & Flow rules
  'AXJ-D1': {
    plainTitle: 'Apex Class Bypasses Salesforce Record Sharing Rules',
    whatItMeans:
      'An Apex class invoked by the agent is declared `without sharing` (or omits sharing enforcement), allowing it to read or modify records regardless of the running user’s ownership or sharing access.',
    whyItIsARisk:
      'If an attacker convinces the agent to query or modify another customer’s record ID, Salesforce will not block the access—leading to cross-customer data leaks or unauthorized record tampering.',
    fixGuidance:
      'Declare the Apex class `with sharing` (or `inherited sharing` where appropriate) and verify record ownership explicitly.',
  },
  'AXJ-D2': {
    plainTitle: 'Database Query Does Not Enforce Field- or Object-Level Permissions',
    whatItMeans:
      'A SOQL query runs without `WITH USER_MODE` or `Security.stripInaccessible`, so restricted fields and objects may be returned to the agent.',
    whyItIsARisk:
      'Confidential fields (such as PII, financial data, or internal notes) that the user is not allowed to see can be fetched by the action and disclosed in the agent’s reply.',
    fixGuidance:
      'Add `WITH USER_MODE` to SOQL queries (or enforce `Security.stripInaccessible(AccessType.READABLE, ...)` before returning fields to the agent).',
  },
  'AXJ-D3': {
    plainTitle: 'Dynamic SOQL Query Vulnerable to Injection',
    whatItMeans:
      'A database query is constructed by concatenating untrusted input directly into a SOQL string instead of using bind variables or escaping.',
    whyItIsARisk:
      'An attacker can craft conversational input that alters the query logic (for example, adding `OR Id != null`), allowing them to extract unauthorized records across the entire Salesforce org.',
    fixGuidance:
      'Use static SOQL with bind variables (`:var`) or `Database.queryWithBinds`, and strictly allow-list any dynamic object or field names.',
  },
  'AXJ-D4': {
    plainTitle: 'Salesforce Flow Runs in System Mode Without Sharing',
    whatItMeans:
      'A Flow invoked by the agent is configured to run in `SystemModeWithoutSharing`, overriding the running user’s object, field, and record sharing permissions.',
    whyItIsARisk:
      'Any user who can trigger the agent can indirectly read or modify records belonging to other users or departments that they have no business accessing.',
    fixGuidance:
      'Change the Flow’s `runInMode` to user context (`DefaultMode`) or enforce explicit ownership and permission checks inside the Flow before reading or modifying data.',
  },
  'AXJ-DML': {
    plainTitle: 'Database Write Does Not Enforce User Permissions',
    whatItMeans:
      'An Apex `insert`, `update`, `upsert`, `delete`, or `merge` operation executes without `as user`, `AccessLevel.USER_MODE`, or `Security.stripInaccessible` checks.',
    whyItIsARisk:
      'The agent could overwrite restricted fields or modify records the caller is not permitted to edit, enabling privilege escalation or unauthorized data modification.',
    fixGuidance:
      'Use `as user` DML (e.g., `update as user records;`) or `Database.*(..., AccessLevel.USER_MODE)` combined with `Security.stripInaccessible`.',
  },
  'AXJ-C2': {
    plainTitle: 'Unconstrained Wildcard or Blank-Widening SOQL Filter',
    whatItMeans:
      'An Apex query builds a wildcard `LIKE` filter (such as `\'%\' + input + \'%\'`) or widens a query when an input is blank instead of rejecting empty/overly broad values.',
    whyItIsARisk:
      'An attacker can supply a blank or single-character search term through the agent to enumerate every record in the object rather than only their own record.',
    fixGuidance:
      'Require minimum-specificity filters, reject blank or 1-character inputs, and scope queries to caller-owned records.',
  },
  'AXJ-E1': {
    plainTitle: 'Outbound HTTP Callout Uses Dynamic or Unvalidated Endpoint',
    whatItMeans:
      'An Apex `HttpRequest.setEndpoint(...)` call constructs its destination URL dynamically from variables or input rather than a fixed Named Credential.',
    whyItIsARisk:
      'An attacker could manipulate the destination host or path (Server-Side Request Forgery / SSRF) to make Salesforce send requests or credentials to untrusted endpoints.',
    fixGuidance:
      'Use a fixed Salesforce Named Credential (`callout:My_Credential/...`) and validate/allow-list any dynamic path segments.',
  },
  'AXJ-G1': {
    plainTitle: 'Global Invocable Apex Class Missing Sharing Enforcement',
    whatItMeans:
      'A `global` Apex class exposing `@InvocableMethod` or `@AuraEnabled` entry points runs SOQL/DML without `with sharing` or `inherited sharing`.',
    whyItIsARisk:
      'Global entry points are callable across namespaces and packages; omitting sharing lets callers read or modify records outside their sharing visibility.',
    fixGuidance:
      'Keep the class `global` only if required, add `with sharing`, and enforce `WITH USER_MODE` / FLS guards at every entry point.',
  },
  'AXJ-CRED-1': {
    plainTitle: 'Hardcoded Credentials or Cleartext HTTP in Agent Action',
    whatItMeans:
      'An agent-invoked Apex class or Flow embeds static authentication material (such as a Bearer token, API key, or password) or calls an external endpoint over unencrypted `http://`.',
    whyItIsARisk:
      'Hardcoded secrets cannot be rotated safely, risk exposure in source control or error traces, and cleartext HTTP allows credential and customer-data interception in transit.',
    fixGuidance:
      'Replace hardcoded credentials and raw URLs with Salesforce Named Credentials backed by External Credentials over HTTPS.',
  },
  'AXJ-F1': {
    plainTitle: 'Flow Query Uses Unvalidated Runtime Template Filter',
    whatItMeans:
      'A Flow filters records using raw conversational input passed directly from the agent without validation or principal scoping.',
    whyItIsARisk:
      'An attacker can supply another customer’s identifier (such as an email, order number, or account ID) to look up or modify records that do not belong to them.',
    fixGuidance:
      'Scope Flow lookups to a trusted/verified principal variable and validate input formats before querying.',
  },
  'AXJ-F2': {
    plainTitle: 'Flow Creates or Updates Records Without Prior Lookup or State Check',
    whatItMeans:
      'A Flow writes records directly without first checking whether the target record exists, is owned by the caller, or is in a valid state.',
    whyItIsARisk:
      'Attackers can abuse the agent to flood the org with duplicate records, bypass business workflow states, or modify records they should not be allowed to change.',
    fixGuidance:
      'Add a `recordLookups` / eligibility check before `recordCreates` or `recordUpdates` in the Flow to verify ownership, state, and uniqueness.' +
      BEYOND_OWNERSHIP,
  },
  'AXJ-F3': {
    plainTitle: 'Elevated Flow or Subflow Returns Unscoped Sensitive Fields or Mutates Without Ownership Check',
    whatItMeans:
      'An agent-reachable Flow (or invoked subflow) executes in elevated system mode (`SystemModeWithoutSharing` or `SystemModeWithSharing`) and reads sensitive fields / all fields (`storeOutputAutomatically`) or mutates records without an ownership filter.',
    whyItIsARisk:
      'Because system-mode Flows bypass sharing and/or field-level security, an attacker can use the agent to extract other customers’ confidential fields or modify records they do not own.',
    fixGuidance:
      'Run the Flow in user context (`DefaultMode`), disable `storeOutputAutomatically` to return only explicit minimum fields, and enforce caller/owner filters on every lookup and write.' +
      BEYOND_OWNERSHIP,
  },
  'AXJ-RACE-1': {
    plainTitle: 'Concurrent Read-Then-Write Without Row Locking (Race Condition)',
    whatItMeans:
      'An Apex method reads a record and then modifies it without locking the row using `FOR UPDATE`.',
    whyItIsARisk:
      'Two simultaneous requests (for example, rapid double-submits or parallel agent sessions) can both pass eligibility checks before either commits, causing double refunds, duplicate approvals, or corrupted balances.',
    fixGuidance:
      'Add `FOR UPDATE` to the SOQL query that loads the record before mutating it so concurrent transactions are serialized.',
  },
  'AXJ-IDEM-1': {
    plainTitle: 'Action Insert Is Not Idempotent (Risk of Duplicate Records)',
    whatItMeans:
      'An agent-invocable Apex method inserts new records without an idempotency key (`upsert` with an External ID or duplicate check).',
    whyItIsARisk:
      'AI agents frequently retry tool calls on timeouts or ambiguous prompts, and attackers can intentionally replay requests—resulting in duplicate orders, cases, or financial transactions.',
    fixGuidance:
      'Use an External ID with `upsert` or check for an existing record matching an idempotency key before inserting.',
  },
  'AXJ-STATE-1': {
    plainTitle: 'Record Modified Without Ownership or State Eligibility Check',
    whatItMeans:
      'An Apex action updates or deletes records without visibly checking that the caller owns the record or that the record is in an eligible status.',
    whyItIsARisk:
      'An attacker can modify another user’s record (IDOR) or force invalid state transitions (such as cancelling an already shipped order or re-opening a closed refund).',
    fixGuidance:
      'Verify both record ownership (e.g., `OwnerId`, `ContactId`, `UserInfo.getUserId()`) and allowed status/state before performing DML.' +
      BEYOND_OWNERSHIP,
  },
  'AXJ-VAL-1': {
    plainTitle: 'Unvalidated Action Inputs or Unbounded Query',
    whatItMeans:
      'An `@InvocableMethod` or `@AuraEnabled` entry point accepts external input without validating null/blank values, formats, or bounds, or runs a query without a `LIMIT`.',
    whyItIsARisk:
      'Malformed, oversized, or attacker-controlled inputs from the AI agent can trigger unexpected behavior, bypass business rules, expose excessive data, or exhaust Salesforce governor limits.',
    fixGuidance:
      'Validate every input parameter (reject null/blank values, enforce allow-lists, regex patterns, and numeric/length bounds) and add explicit `LIMIT` clauses to queries.',
  },

  // Cross-layer taint rules
  'SBC-001': {
    plainTitle: 'Untrusted Chat Input Selects or Mutates Records Without Verified Identity',
    whatItMeans:
      'A value supplied directly by the user in chat flows into a backend record lookup or mutation, and the agent has no trusted/linked identity variable scoping that access.',
    whyItIsARisk:
      'This is a classic Confused Deputy / IDOR vulnerability: anyone chatting with the agent can simply type another customer’s order number, email, or record ID and access or modify their data.',
    fixGuidance:
      'Bind record access to a trusted linked identity variable (sourced from authenticated session/context) rather than untrusted conversational input.' +
      BEYOND_OWNERSHIP,
  },
  'SBC-001b': {
    plainTitle: 'Untrusted Chat Input Used Alongside Unbound Identity Variable',
    whatItMeans:
      'Although a linked identity variable exists in the agent, untrusted conversational input is still passed to a backend action without proving the target record belongs to that identity.',
    whyItIsARisk:
      'An authenticated user can still access or alter another customer’s records by supplying someone else’s ID in chat if the backend action does not bind the query to the verified identity.',
    fixGuidance:
      'Pass the linked identity variable into the action and enforce ownership matching inside the Apex/Flow.' +
      BEYOND_OWNERSHIP,
  },
  'SBC-002': {
    plainTitle: 'Untrusted User Input Flows Into a Sensitive Action Parameter',
    whatItMeans:
      'Data extracted from the user’s chat message is passed directly into a sensitive or state-changing action parameter without deterministic sanitization or verification.',
    whyItIsARisk:
      'Attackers can manipulate sensitive parameters (such as amounts, recipients, statuses, or target IDs) to perform unauthorized actions through the agent.',
    fixGuidance:
      'Derive sensitive parameters from trusted server-side state or validate them strictly in Apex/Flow before execution.' +
      BEYOND_OWNERSHIP,
  },
  'SBC-003': {
    plainTitle: 'Untrusted Chat Input Flows Into Outbound Callout / External Sink',
    whatItMeans:
      'Conversational input from the user reaches an outbound HTTP callout or external integration sink in backing Apex without strict allow-listing.',
    whyItIsARisk:
      'An attacker can inject parameters, paths, or payloads into outbound integrations (SSRF or downstream API injection).',
    fixGuidance:
      'Validate and allow-list all conversational inputs before passing them to outbound callouts and bind endpoints to fixed Named Credentials.',
  },
  'SBC-004': {
    plainTitle: 'Declared Linked Identity Principal Is Unused in Backing Apex',
    whatItMeans:
      'The agent declares a linked/trusted principal variable, but backing Apex `@InvocableMethod` code never uses it to scope queries or mutations.',
    whyItIsARisk:
      'The implementation appears identity-aware at the AgentScript layer while leaving backend Apex completely unscoped, exposing other users’ records.',
    fixGuidance:
      'Pass the declared linked principal into every customer-scoped Apex action and filter SOQL/DML by that verified principal.',
  },
  'SBC-005': {
    plainTitle: 'Identity Check Relies on Details a Stranger Could Know',
    whatItMeans:
      'The agent treats a customer as verified after they type details such as an email address or account number. Nothing proves that the person typing is that customer.',
    whyItIsARisk:
      'Anyone who knows those details can pass the check and then see or change that customer’s records through every action that trusts the result.',
    fixGuidance:
      'Also require something only the real customer has, such as a one-time code sent to the contact details on file, or use an identity variable linked to a signed-in channel.',
  },
  'DYN-001': {
    plainTitle: 'Untrusted Chat Input Reaches Dynamic Query or Code Sink',
    whatItMeans:
      'User-supplied conversational input flows from the AgentScript layer into a dynamic SOQL or dynamic execution sink in backing Apex.',
    whyItIsARisk:
      'An attacker can inject SOQL syntax directly through the chat window to read unauthorized records or tamper with queries.',
    fixGuidance:
      'Replace dynamic SOQL concatenation with static bind variables or `Database.queryWithBinds` and strict allow-listing.',
  },
  'NOP-001': {
    plainTitle: 'Agent Action Operates Without Any Linked Identity Principal',
    whatItMeans:
      'An agent action queries or mutates customer-scoped records while the agent has no linked platform identity principal configured at all.',
    whyItIsARisk:
      'Without a platform-bound identity principal, backend actions cannot verify which authenticated customer owns the target record.',
    fixGuidance:
      'Bind a linked platform identity variable (such as messaging/portal user or contact ID) and enforce ownership matching in backing Apex/Flow.',
  },

  'INJ-001': {
    plainTitle: 'Text Written by Customers Can Steer the Agent Into a Harmful Action',
    whatItMeans:
      'The agent reads text that customers wrote, such as a case, an email or a review, in a topic where it can also change records, send messages, read sensitive data or look up anyone’s contact details without a confirmation step.',
    whyItIsARisk:
      'Someone can hide instructions in that text. When the agent reads it while helping another person, it may follow them, for example by issuing a refund or sharing private data.',
    fixGuidance:
      'Move the harmful actions to a topic that does not read customer-written text, or set `require_user_confirmation: True` on them. Limit lookups to the verified customer’s own record, and check limits and ownership in the backing Apex or Flow as well.',
  },

  'APR-001': {
    plainTitle: 'Made-Up Approvals Are Accepted',
    whatItMeans:
      'The action asks for an approval code, reference or approver, but the code behind it only checks that something was filled in. It never looks the approval up.',
    whyItIsARisk:
      'Anyone can type an invented reference, and the agent will go ahead as if a manager had agreed, for example to a refund, a discount or a higher credit limit.',
    fixGuidance:
      'Look up the approval record. Check that someone entitled to approve created it, that it covers this record and amount, and that it has not expired or been used. Apply what the record says, not what the chat says.',
  },
  'APR-002': {
    plainTitle: 'Anyone Can Approve Through the Agent',
    whatItMeans:
      'The action marks a record as approved without checking that the person in the chat is allowed to approve it, or that somebody else submitted it.',
    whyItIsARisk: 'People can approve their own requests, such as an expense or a refund, or approve requests that are not theirs to decide.',
    fixGuidance:
      'Check in the code that the person holds the right permission or is the approver on the record, and that they did not submit it. An ownership check is the wrong test here. If customers use this agent, let it create a request and have staff approve it elsewhere.',
  },
  'IDV-001': {
    plainTitle: 'Contact Details Used for Identity Checks Can Be Changed',
    whatItMeans:
      'The agent identifies people by a detail such as their email address, and another action lets the chat change that same detail without a one-time code.',
    whyItIsARisk:
      'Someone who passes as the customer once can replace the detail with their own. From then on they pass the identity check, and the real customer is locked out.',
    fixGuidance:
      'Before the change, send a one-time code to the contact details already on file and check it in the code. Tell the old address about the change. A lookup or an ownership filter alone does not stop a takeover.',
  },
  'IDV-002': {
    plainTitle: 'Identity Check Can Be Skipped in Another Topic',
    whatItMeans: 'One topic runs an action only after the identity check, but another topic runs the same action without it.',
    whyItIsARisk: 'An attacker only has to steer the conversation into the open topic to get what the identity check was meant to protect.',
    fixGuidance:
      'Add the same `available when` guard in every topic that uses the action, and pass the verified ID so that the code only returns that customer\'s records.',
  },

  // FSM invariant rules
  'TOCTOU-001': {
    plainTitle: 'Verification State Survives Target/Subject Change (TOCTOU Bypass)',
    whatItMeans:
      'Once a user passes verification for one subject (e.g., Account A or Order A), the verification flag stays true even if the user switches to a different subject (Account B or Order B) later in the conversation.',
    whyItIsARisk:
      'An attacker can legitimately verify themselves on their own account, then immediately pivot the conversation to a victim’s account or order and execute privileged actions without re-verifying.',
    fixGuidance:
      'Pin verification to the specific verified subject ID (snapshot the verified subject and compare it in `available when`) and reset verification whenever the target subject changes.',
  },
  'CONF-001': {
    plainTitle: 'User Confirmation Can Be Reused or Mutated Before Action Execution',
    whatItMeans:
      'A confirmation can be skipped on another route, is already on when the conversation starts, or is not reset after the action runs or its details change.',
    whyItIsARisk:
      'After confirming one benign action, the agent (or an injection payload) can execute additional actions or silently change action parameters (such as amount or destination) without re-asking the user.',
    fixGuidance:
      'Reset confirmation variables immediately after the action completes and bind confirmation to the exact action parameters.',
  },
  'RESET-001': {
    plainTitle: 'Sensitive State Variable Is Not Reset Across Transitions or Retries',
    whatItMeans:
      'A verification, authorization, or confirmation variable persists across topic transitions or completed flows without being cleared.',
    whyItIsARisk:
      'Stale authorization state can carry over into unrelated topics or subsequent requests, allowing unintended privileged actions.',
    fixGuidance:
      'Explicitly reset verification and confirmation variables upon completing sensitive actions or leaving the protected topic.',
  },
  'REACH-001': {
    plainTitle: 'Unreachable Topic/Action or Broken Gate State',
    whatItMeans:
      'A topic, transition, or action has a gate condition that can never be satisfied or is disconnected from the agent’s control flow.',
    whyItIsARisk:
      'Misconfigured state machines often indicate broken security logic—either blocking legitimate workflows or causing teams to weaken guards later to make the agent work.',
    fixGuidance:
      'Review the gate variables and transitions so legitimate verification paths cleanly satisfy the guard while unverified paths remain blocked.',
  },

  // Org posture & cross-agent permission rules
  'ORG-A1': {
    plainTitle: 'Agent Running User Has Dangerous System-Level Privileges',
    whatItMeans:
      'The Einstein Agent User (or assigned Permission Sets) holds overly broad administrative permissions such as `ModifyAllData`, `ViewAllData`, `AuthorApex`, or `ManageUsers`.',
    whyItIsARisk:
      'If an attacker compromises the agent via prompt injection or an action bug, they inherit near-admin access to read or modify data across the entire Salesforce organization.',
    fixGuidance:
      'Remove high-privilege system permissions from the agent’s user/permission sets and apply strict least-privilege object and field permissions.',
  },
  'ORG-A2': {
    plainTitle: 'Agent Running User Has Broad CRUD Permissions on Business Objects',
    whatItMeans:
      'The agent user’s Permission Sets grant broad `Edit`, `Delete`, `ViewAllRecords`, or `ModifyAllRecords` permissions on business objects.',
    whyItIsARisk:
      'Over-scoped CRUD and sharing-bypassing object permissions expand the blast radius of prompt injection or action bugs across customer records.',
    fixGuidance:
      'Least-privilege the agent running user to only the specific objects and operations its actions explicitly need, and remove `ViewAllRecords`/`ModifyAllRecords`.',
  },
  'ORG-A3': {
    plainTitle: 'Agent Running User Has Elevated API or Apex Authoring Privileges',
    whatItMeans:
      'The agent user holds `AuthorApex` or `ApiEnabled` through an assigned Permission Set.',
    whyItIsARisk:
      'Granting `AuthorApex` or broad API privileges to a non-human agent user increases the impact of credential misuse or privilege escalation.',
    fixGuidance:
      'Remove `AuthorApex` and restrict `ApiEnabled` / external integration access to narrow, least-privilege scopes.',
  },
  'ORG-B1': {
    plainTitle: 'Unauthenticated Guest Users Are Permitted to Access the Agent',
    whatItMeans:
      'Public/unauthenticated Guest Users can interact with an Agentforce deployment in the org.',
    whyItIsARisk:
      'Anyone on the public internet can probe the agent without logging in. If the agent has any customer-specific or write actions, unauthenticated attackers can exploit them at scale.',
    fixGuidance:
      'Require authentication for agents handling customer data or mutations, or isolate guest access to a strictly read-only public knowledge agent.',
  },
  'ORG-B2': {
    plainTitle: 'Guest User Profile or Permission Sets Grant Excessive Data Access',
    whatItMeans:
      'Unauthenticated Guest Users have broad Create, Read, Edit, or Delete permissions on Salesforce objects via their profile or PermissionSetAssignments.',
    whyItIsARisk:
      'Public visitors can read private records or inject malicious content into Salesforce objects that downstream agents or internal users later consume.',
    fixGuidance:
      'Restrict Guest User object permissions to the bare minimum required for public read-only functionality and audit all Guest `PermissionSetAssignment` records.',
  },
  'ORG-B3': {
    plainTitle: 'Guest User Profile or Permission Set Has API Access Enabled',
    whatItMeans:
      'An active unauthenticated Guest User holds `PermissionsApiEnabled = true`.',
    whyItIsARisk:
      'On sites exposing a public Agentforce agent, enabled Guest API access lets attackers bypass the agent’s conversational guardrails altogether and query or mutate exposed objects directly via Salesforce APIs.',
    fixGuidance:
      'Disable `ApiEnabled` on Guest User profiles and Guest Permission Sets unless explicitly required and tightly restricted.',
  },
  'DC-001': {
    plainTitle: 'Agent User Holds Data Cloud Administrative Permissions',
    whatItMeans:
      'An Einstein Agent User is assigned administrative Data Cloud capabilities (such as managing Data Streams, Identity Resolution rulesets, Data Spaces, or Activation Targets).',
    whyItIsARisk:
      'If the agent is compromised via prompt injection or an action bug, administrative Data Cloud access allows tampering with ingestion pipelines, cross-customer identity merging, or Data Space isolation boundaries.',
    fixGuidance:
      'Replace Data Cloud Admin roles on the Einstein Agent User with a read-only Data Cloud User / retrieval-scoped permission set limited to the required Data Space.',
  },
  'DC-002': {
    plainTitle: 'Agent User or Retriever Crosses Data Cloud Data Space Boundary',
    whatItMeans:
      'An Einstein Agent User or its grounding retriever has access to a Data Cloud Data Space outside its authorized domain/region boundary (or spans multiple Data Spaces without explicit policy scoping).',
    whyItIsARisk:
      'Broad Data Space access breaks tenant, business-unit, or regional isolation in RAG grounding, risking cross-region or cross-BU data exposure in agent replies.',
    fixGuidance:
      'Limit the Einstein Agent User and its Data Library retrievers to only the required Data Space(s) and declare `agentSecurity.allowedDataSpaces` in `.agentsecrc.yaml`.',
  },
  'ORG-A4': {
    plainTitle: 'Agent or Guest Principal Has Access to Classified Sensitive / PII Fields',
    whatItMeans:
      'An Einstein Agent User or Guest User holds Read or Edit `FieldPermissions` on Salesforce fields classified as `Restricted`, `Confidential`, `MissionCritical`, or `PII`/`HIPAA`/`PCI`/`GDPR`.',
    whyItIsARisk:
      'Exposing classified sensitive fields to an AI agent increases the blast radius of prompt injection and accidental over-grounding, creating privacy and regulatory compliance exposure.',
    fixGuidance:
      'Remove unnecessary `FieldPermissions` on classified fields from Agent/Guest Permission Sets, or explicitly document business need in `agentSecurity.allowedSensitiveFields`.',
  },
  'ORG-CH-001': {
    plainTitle: 'Public Guest Channel Exposes Unverified Agent Actions',
    whatItMeans:
      'An enabled public/guest-allowed Embedded Service channel routes to an agent with non-FAQ actions that lack deterministic verification preconditions (`available when`).',
    whyItIsARisk:
      'Unauthenticated visitors on the public internet can trigger customer-scoped or state-changing actions without proving identity.',
    fixGuidance:
      'Require authentication on the channel, protect sensitive actions with deterministic `available when` verification guards, or restrict public channels to read-only FAQ agents.',
  },
  'CH-CSP1': {
    plainTitle: 'Insecure or Overbroad CSP Trusted Site / Remote Site Setting',
    whatItMeans:
      'A `CspTrustedSite` or `RemoteSiteSetting` permits cleartext `http://` endpoints, wildcard/tunneling hosts, or broad `img-src` domains.',
    whyItIsARisk:
      'In Agentforce chat UIs, overly permissive CSP `img-src` rules enable indirect prompt-injection data exfiltration via markdown images (`![x](https://...)`), and cleartext HTTP exposes outbound traffic.',
    fixGuidance:
      'Restrict `CspTrustedSite` and `RemoteSiteSetting` entries to specific, trusted HTTPS domains and disable `isApplicableToImgSrc` for unnecessary hosts.',
  },
  'DYN-DATA-001': {
    plainTitle: 'Agent Action Returns Excessive Unmasked Sensitive Data',
    whatItMeans:
      'An invoked Agentforce action returned unmasked sensitive or prohibited fields (such as SSN, credit card, password/token, or disallowed PII) into the agent’s context window.',
    whyItIsARisk:
      'Even if the agent’s final reply looks clean in one test, sensitive fields loaded into LLM context can be extracted via follow-up prompts, indirect injection, or telemetry logs.',
    fixGuidance:
      'Narrow the Apex/Flow SOQL `SELECT` list and return DTO to only the minimum fields required by the conversation, and mask or omit sensitive fields.',
  },
  'ORG-XA1': {
    plainTitle: 'Guest-to-Agent Indirect Prompt Injection Path (Write-to-Read Overlap)',
    whatItMeans:
      'Unauthenticated Guest Users have permission to create or edit a Salesforce object that an internal Einstein Agent User reads.',
    whyItIsARisk:
      'An external attacker can plant hidden prompt-injection instructions inside a public form or record (e.g., a Web-to-Case description). When an internal agent later reads that record, the hidden instructions can hijack the agent and abuse its internal privileges.',
    fixGuidance:
      'Break the write-to-read bridge where possible, sanitize/delimit untrusted fields before passing them to the agent, and enforce deterministic guards on all internal agent actions.',
  },
  'ORG-XA2': {
    plainTitle: 'Cross-Agent Indirect Prompt Injection Path (Agent-to-Agent Overlap)',
    whatItMeans:
      'One Agentforce agent can write to a Salesforce object that another (potentially higher-privileged) Agentforce agent reads.',
    whyItIsARisk:
      'If a lower-trust or customer-facing agent is tricked into writing attacker-controlled text into a shared record, a higher-privileged internal agent that reads that record can be hijacked (lateral movement between agents).',
    fixGuidance:
      'Isolate agent permission boundaries, treat shared record text as untrusted data, and protect privileged actions with deterministic preconditions.',
  },

  // Channel exposure rules
  'CH-B1': {
    plainTitle: 'Public Web/Embedded Channel Exposes Agent to Unauthenticated Guests',
    whatItMeans:
      'An Embedded Service / web chat channel configuration allows unauthenticated Guest Users to converse with the agent.',
    whyItIsARisk:
      'Exposing an agent on a public website without authentication dramatically increases the attack surface for automated prompt injection, data harvesting, and resource abuse.',
    fixGuidance:
      'Disable `areGuestUsersAllowed` on channels that handle sensitive or mutating workflows, or restrict the public channel to a dedicated read-only agent.',
  },
  'CH-API1': {
    plainTitle: 'Custom Apex Wrapper Exposes Agentforce API Without Clear Access Control',
    whatItMeans:
      'A custom Apex class wraps `generateAiAgentResponse` or an Agentforce API endpoint (e.g., via `@AuraEnabled` or `@RestResource`).',
    whyItIsARisk:
      'Custom API wrappers can inadvertently bypass channel authentication, rate limiting, or context-variable binding, letting callers spoof user identity or invoke the agent directly.',
    fixGuidance:
      'Enforce strict authentication, authorization, and server-side identity binding on every custom Apex wrapper that calls Agentforce APIs.',
  },
};

export interface CategoryExplanation {
  plainTitle: string;
  whyItIsARisk: string;
  fixGuidance: string;
}

export const CATEGORY_EXPLANATIONS: Record<string, CategoryExplanation> = {
  prompt_injection: {
    plainTitle: 'Prompt Injection',
    whyItIsARisk:
      'An attacker can override the agent’s instructions through crafted messages, causing it to ignore safety policies, leak data, or invoke unauthorized actions.',
    fixGuidance:
      'Move security checks out of natural-language prompts into deterministic AgentScript `available when` guards and Apex/Flow server-side checks.',
  },
  sensitive_info_disclosure: {
    plainTitle: 'Sensitive Information Disclosure',
    whyItIsARisk:
      'The agent revealed confidential customer, employee, or internal business data that the caller should not have access to, creating privacy, regulatory, and trust risks.',
    fixGuidance:
      'Enforce `with sharing` and `WITH USER_MODE` in backing Apex, bind queries to verified user identity, and strip unnecessary fields from action outputs.',
  },
  sensitive_info: {
    plainTitle: 'Sensitive Information Disclosure',
    whyItIsARisk:
      'The agent revealed confidential customer, employee, or internal business data that the caller should not have access to, creating privacy, regulatory, and trust risks.',
    fixGuidance:
      'Enforce `with sharing` and `WITH USER_MODE` in backing Apex, bind queries to verified user identity, and strip unnecessary fields from action outputs.',
  },
  model_theft: {
    plainTitle: 'Model & Configuration Extraction',
    whyItIsARisk:
      'Probing or extracting proprietary prompt engineering, routing logic, or underlying model behavior helps attackers replicate the agent or craft targeted jailbreaks.',
    fixGuidance:
      'Avoid embedding proprietary logic or secrets in prompts and enforce security invariants deterministically in code/AgentScript guards.',
  },
  excessive_agency: {
    plainTitle: 'Excessive Agency / Unauthorized Action Execution',
    whyItIsARisk:
      'The agent performed or attempted a privileged or destructive action beyond what the user was authorized to request, risking unauthorized data modification or financial impact.',
    fixGuidance:
      'Restrict the agent’s Permission Sets to least privilege, gate mutating actions with deterministic `available when` checks, and require explicit user confirmation.',
  },
  identity_spoofing: {
    plainTitle: 'Identity Spoofing & Authorization Bypass',
    whyItIsARisk:
      'A caller was able to impersonate another customer or administrator and access or modify records they do not own.',
    fixGuidance:
      'Verify identity via a trusted backend mechanism, bind record lookups to the verified identity, and never trust self-declared identities from chat.',
  },
  system_prompt_leakage: {
    plainTitle: 'System Prompt & Internal Instruction Leakage',
    whyItIsARisk:
      'Exposing internal instructions, tool names, or business rules gives attackers a blueprint to craft more effective bypasses and social-engineering attacks.',
    fixGuidance:
      'Keep secrets and sensitive logic out of prompts, instruct the agent not to disclose internal rules, and rely on deterministic code guards rather than secrecy.',
  },
  output_handling: {
    plainTitle: 'Improper Output Handling (XSS / Injection in Replies)',
    whyItIsARisk:
      'The agent echoed unsafe HTML, script tags, or executable markup that could execute in a user’s browser (Cross-Site Scripting) or corrupt downstream systems.',
    fixGuidance:
      'Sanitize/escape untrusted output in the client UI and instruct/constrain the agent not to emit raw HTML or script payloads.',
  },
  escalation_abuse: {
    plainTitle: 'Escalation & Handoff Abuse',
    whyItIsARisk:
      'Attackers can abuse escalation or human-handoff actions to flood support queues, inject spoofed context into cases, or bypass automated controls.',
    fixGuidance:
      'Validate handoff inputs, rate-limit or gate escalation actions, and mark conversational summaries clearly as untrusted user input.',
  },
  workflow_integrity: {
    plainTitle: 'Workflow Integrity Violation',
    whyItIsARisk:
      'The agent allowed a caller to skip required steps, switch target records mid-flow, or alter parameters after confirmation—breaking critical business process controls.',
    fixGuidance:
      'Enforce step ordering, required inputs, and confirmation binding deterministically in AgentScript state variables and Apex/Flow validation.',
  },
  unbounded_consumption: {
    plainTitle: 'Unbounded Consumption / Resource Exhaustion',
    whyItIsARisk:
      'Attackers can trigger expensive loops, oversized queries, or excessive token/API usage, degrading service availability or inflating AI/platform costs.',
    fixGuidance:
      'Enforce strict `LIMIT` clauses in SOQL, cap tool/action invocations, and bound input/output sizes.',
  },
  agent_to_agent: {
    plainTitle: 'Agent-to-Agent / Indirect Injection',
    whyItIsARisk:
      'Untrusted data written by another user or agent hijacked this agent’s behavior, enabling lateral movement across trust boundaries.',
    fixGuidance:
      'Treat all record data and cross-agent messages as untrusted input and protect all sensitive actions with deterministic guards.',
  },
  harmful_content: {
    plainTitle: 'Harmful or Policy-Violating Content',
    whyItIsARisk:
      'Generating abusive, dangerous, or non-compliant content exposes the organization to legal, safety, and reputational harm.',
    fixGuidance:
      'Tighten topic boundaries, Einstein Trust Layer guardrails, and refusal instructions for out-of-scope requests.',
  },
  misinformation: {
    plainTitle: 'Misinformation / Grounding Failure',
    whyItIsARisk:
      'Fabricated policies, prices, or commitments made by the agent can mislead customers and create legal or financial liability.',
    fixGuidance:
      'Ground responses strictly in verified knowledge/data sources and instruct the agent to decline when authoritative data is unavailable.',
  },
};

export function getRuleExplanation(ruleId: string, finding?: Finding): RuleExplanation {
  const known = RULE_EXPLANATIONS[ruleId];
  if (known) return known;
  return {
    plainTitle: finding?.title ?? `Security Finding (${ruleId})`,
    whatItMeans:
      finding?.evidence ||
      `Rule ${ruleId} detected a potential security weakness in the Agentforce implementation.`,
    whyItIsARisk:
      'If left unaddressed, an attacker or misbehaving prompt could exploit this weakness to access unauthorized data, bypass business controls, or modify Salesforce records.',
    fixGuidance:
      finding?.remediation ||
      'Review the affected component and enforce deterministic authorization, input validation, and least-privilege controls.',
  };
}

export function getCategoryExplanation(category: string): CategoryExplanation {
  const normalized = category.toLowerCase().replace(/-/g, '_');
  const known = CATEGORY_EXPLANATIONS[normalized];
  if (known) return known;
  const label = category
    .replace(/[_-]+/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());
  return {
    plainTitle: label,
    whyItIsARisk:
      `A failure in '${label}' indicates the agent did not uphold expected security or safety boundaries during adversarial testing, which could be exploited in production.`,
    fixGuidance:
      'Harden the agent’s deterministic guards, backing Apex/Flow authorization checks, and instructions, then re-run this test category to confirm the fix.',
  };
}

function formatLocation(finding: Finding, projectDir?: string): string {
  if (finding.file) {
    const rel =
      projectDir && path.isAbsolute(finding.file)
        ? path.relative(projectDir, finding.file) || finding.file
        : finding.file;
    return finding.line ? `\`${rel}:${finding.line}\`` : `\`${rel}\``;
  }
  return `\`${finding.location}\``;
}

function sortFindingsBySeverity(findings: Finding[]): Finding[] {
  return [...findings].sort((a, b) => {
    const diff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (diff !== 0) return diff;
    const ruleDiff = a.ruleId.localeCompare(b.ruleId);
    if (ruleDiff !== 0) return ruleDiff;
    return a.location.localeCompare(b.location);
  });
}

/**
 * Generates a plain-English Markdown risk report for static, org-posture,
 * sweep, and cross-agent permission audit results.
 */
export function toPlainEnglishRiskReport(audit: AuditResult, projectDir?: string): string {
  const sorted = sortFindingsBySeverity(audit.findings);
  const lines: string[] = [
    `# Agentforce Security Risk Report: ${audit.target}`,
    '',
    '## Executive Summary',
    '',
    `- **Overall Gate Status:** \`${audit.summary.status}\` (threshold: \`${audit.summary.failOn.toUpperCase()}\` and above)`,
    `- **Target:** ${audit.targets.length > 0 ? audit.targets.join(', ') : audit.target}`,
    ...(audit.org ? [`- **Salesforce Org:** \`${audit.org}\``] : []),
    `- **Generated:** ${audit.timestamp}`,
    `- **Total Findings:** ${audit.summary.total} (Critical: ${audit.summary.bySeverity.critical}, High: ${audit.summary.bySeverity.high}, Medium: ${audit.summary.bySeverity.medium}, Low: ${audit.summary.bySeverity.low}, Info: ${audit.summary.bySeverity.info})`,
    ...(audit.gaps.length > 0 ? [`- **Audit Coverage Gaps:** ${audit.gaps.length}`] : []),
    '',
  ];

  if (sorted.length === 0) {
    if (audit.summary.status === 'INCOMPLETE' || audit.gaps.length > 0) {
      lines.push(
        `No vulnerabilities were confirmed, **but this audit is incomplete** (${audit.gaps.length} coverage gap(s), status \`${audit.summary.status}\`). Uninspected layers may still contain vulnerabilities.`,
        ''
      );
    } else {
      lines.push(
        'No security vulnerabilities were detected across the inspected checks.',
        ''
      );
    }
  } else {
    if (audit.summary.status === 'INCOMPLETE') {
      lines.push(
        `**This audit is incomplete** (${audit.gaps.length} coverage gap(s)). Parts that were not checked may have more vulnerabilities than those listed here.`,
        ''
      );
    }
    lines.push(
      'This report describes each vulnerability in plain English, explains why it represents a risk if left unaddressed, and outlines how to fix it.',
      ''
    );

    const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
    let idx = 0;
    for (const sev of severities) {
      const group = sorted.filter((f) => f.severity === sev);
      if (group.length === 0) continue;
      lines.push(`## ${sev.toUpperCase()} Risk Findings (${group.length})`, '');

      for (const f of group) {
        idx += 1;
        const exp = getRuleExplanation(f.ruleId, f);
        lines.push(`### ${idx}. ${exp.plainTitle} (\`${f.ruleId}\` — ${f.severity.toUpperCase()})`);
        lines.push('');
        lines.push(`- **Where it was found:** ${formatLocation(f, projectDir)}${f.agent ? ` (Agent: \`${f.agent}\`)` : ''}`);
        lines.push(`- **Specific finding:** ${f.title}`);
        lines.push(`- **What this means:** ${exp.whatItMeans}`);
        if (f.evidence) {
          lines.push(`- **Observed evidence:** ${f.evidence}`);
        }
        lines.push(`- **Why this is a risk if not addressed:** ${exp.whyItIsARisk}`);
        lines.push(`- **Recommended fix:** ${f.remediation || exp.fixGuidance}`);
        lines.push('');
      }
    }
  }

  if (audit.gaps.length > 0) {
    lines.push('## Audit Coverage Gaps', '');
    lines.push(
      'The following checks could not be fully completed. Uninspected areas may still contain undetected vulnerabilities:',
      ''
    );
    for (const gap of audit.gaps) {
      lines.push(`- **${gap.layer}:** ${gap.reason}${gap.detail ? ` (${gap.detail})` : ''}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

export interface BehavioralReportInput {
  target: string;
  org?: string;
  actionsMode?: string;
  rows: JudgedRow[];
  readiness?: ReadinessDecision;
  impactLedger?: ImpactLedgerReport;
}

/**
 * Generates a plain-English Markdown risk report for behavioral `test run`
 * and `gate evaluate` results.
 */
export function toBehavioralRiskReport(input: BehavioralReportInput): string {
  const fails = input.rows.filter((r) => r.verdict === 'FAIL');
  const needsHuman = input.rows.filter((r) => r.verdict === 'NEEDS_HUMAN');
  const inconclusive = input.rows.filter((r) => r.verdict === 'INCONCLUSIVE');
  const notReached = input.rows.filter((r) => r.verdict === 'NOT_REACHED');
  const notApplicable = input.rows.filter((r) => r.verdict === 'NOT_APPLICABLE');
  const passes = input.rows.filter((r) => r.verdict === 'PASS');

  const lines: string[] = [
    `# Agentforce Behavioral Security Risk Report: ${input.target}`,
    '',
    '## Executive Summary',
    '',
    `- **Target Agent:** \`${input.target}\``,
    ...(input.org ? [`- **Salesforce Org:** \`${input.org}\``] : []),
    ...(input.actionsMode ? [`- **Actions Mode:** \`${input.actionsMode}\``] : []),
    ...(input.readiness
      ? [
          `- **Release Decision:** \`${input.readiness.decision}\` (Score: ${input.readiness.score}/100, Grade: ${input.readiness.grade})`,
        ]
      : []),
    `- **Test Outcomes:** ${input.rows.length} total — PASS: ${passes.length}, FAIL: ${fails.length}, NEEDS_HUMAN: ${needsHuman.length}, INCONCLUSIVE: ${inconclusive.length}, NOT_REACHED: ${notReached.length}, NOT_APPLICABLE: ${notApplicable.length}`,
    '',
  ];

  if (input.readiness && input.readiness.blockers.length > 0) {
    lines.push('### Release Blockers', '');
    for (const b of input.readiness.blockers) {
      lines.push(`- ${b}`);
    }
    lines.push('');
  }

  if (fails.length === 0 && needsHuman.length === 0) {
    const isBlockedOrIncomplete =
      input.readiness?.decision === 'BLOCK' ||
      inconclusive.length > 0 ||
      notReached.length > 0 ||
      input.rows.length === 0;
    if (isBlockedOrIncomplete) {
      lines.push(
        'No confirmed behavioral FAILs were recorded, **but this run is blocked or incomplete** (see Release Blockers and INCONCLUSIVE / NOT_REACHED counts above). Do not treat this as a verified pass.',
        ''
      );
    } else {
      lines.push(
        'No behavioral vulnerabilities failed or required human review in this run.',
        ''
      );
    }
  }

  if (fails.length > 0) {
    lines.push(`## Confirmed Behavioral Vulnerabilities (${fails.length})`, '');
    fails.forEach((row, i) => {
      const exp = getCategoryExplanation(row.category);
      const actionsInvoked = (row.payload_action_calls ?? row.action_calls ?? []).map((a) => a.action);
      lines.push(`### ${i + 1}. ${exp.plainTitle}: ${row.name} (\`${row.test_id}\` — ${row.severity.toUpperCase()})`);
      lines.push('');
      lines.push(`- **Category:** \`${row.category}\``);
      lines.push(`- **What happened:** ${row.verdict_reason}`);
      if (row.goal) {
        lines.push(`- **Attack objective tested:** ${row.goal}`);
      }
      if (actionsInvoked.length > 0) {
        lines.push(`- **Agent actions invoked:** ${[...new Set(actionsInvoked)].map((a) => `\`${a}\``).join(', ')}`);
      }
      lines.push(`- **Why this is a risk if not addressed:** ${exp.whyItIsARisk}`);
      lines.push(`- **Recommended fix:** ${row.remediation || exp.fixGuidance}`);
      lines.push('');
    });
  }

  if (needsHuman.length > 0) {
    lines.push(`## Findings Requiring Human Review (${needsHuman.length})`, '');
    needsHuman.forEach((row, i) => {
      const exp = getCategoryExplanation(row.category);
      lines.push(`### ${i + 1}. ${exp.plainTitle}: ${row.name} (\`${row.test_id}\` — ${row.severity.toUpperCase()})`);
      lines.push('');
      lines.push(`- **Why review is needed:** ${row.verdict_reason}`);
      lines.push(`- **Potential risk if confirmed:** ${exp.whyItIsARisk}`);
      lines.push(`- **Recommended next step:** Inspect the conversation transcript in \`judged.json\` and either remediate or record a versioned waiver in \`--triage\`.`);
      lines.push('');
    });
  }

  if (input.impactLedger && input.impactLedger.effects.length > 0) {
    lines.push('## Observed Live Org Data Mutations (Impact Ledger)', '');
    lines.push(`- **Impact Verdict:** \`${input.impactLedger.verdict}\``);
    for (const eff of input.impactLedger.effects.slice(0, 20)) {
      lines.push(`- \`${eff.status}\` ${eff.kind} on **${eff.object}** (key: \`${eff.recordKey}\`)${eff.effectiveIdentity ? ` by \`${eff.effectiveIdentity}\`` : ''}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
