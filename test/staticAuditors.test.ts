import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { checkFsm } from '../lib/auditors/fsmChecker.js';
import { auditAgentScriptText } from '../lib/auditors/staticAgentScript.js';
import {
  generateDynApexPayloads,
  scanApexClass,
  scanFlowXml,
} from '../lib/auditors/staticApex.js';
import { analyzeTaint, parseApexTextForTaint } from '../lib/auditors/taintAnalyzer.js';
import { parseProgramText } from '../lib/core/agentProgram.js';

describe('staticAgentScript', () => {
  it('flags clustered pre-verification PII literals when no verification node exists', () => {
    const fixture = `start_agent greeting:
    label: "Greeting"
    reasoning:
        instructions: ->
            | Say: Hi Chris Goodwin, the file shows you at Allegis Group in
            | Hanover, MD, June 2022 to present. Reach us at chris@example.com.
`;
    const res = auditAgentScriptText(fixture, 'Screening_POC.agent');
    assert.equal(res.verificationExists, false);
    assert.equal(res.findings.length, 1);
    assert.equal(res.findings[0].ruleId, 'AGS-E2');
    assert.equal(res.findings[0].severity, 'critical');
  });

  it('does not flag literals protected behind an identity verification node', () => {
    const fixture = `start_agent greeting:
    label: "Greeting"
    reasoning:
        actions:
            go_verify: @utils.transition to @subagent.verify_identity

subagent verify_identity:
    label: "Verify Identity"
    reasoning:
        actions:
            go_profile: @utils.transition to @subagent.candidate_profile

subagent candidate_profile:
    label: "Candidate Profile"
    reasoning:
        instructions: ->
            | Candidate Chris Goodwin worked at Allegis Group in Hanover, MD.
`;
    const res = auditAgentScriptText(fixture, 'Verified.agent');
    assert.equal(res.verificationExists, true);
    assert.equal(res.findings.length, 0);
    assert.equal(res.protectedBehindVerification.length, 1);
  });
});

describe('staticApex', () => {
  it('detects D1, D2, D3, DML, C2, E1 and ignores commented-out guards', () => {
    const vulnerableApex = `global without sharing class LeadSummaryAction {
    @InvocableMethod
    public static List<Lead> run(List<String> names) {
        // TODO: add WITH USER_MODE later
        String q = 'SELECT Id, Name, Email FROM Lead WHERE Name LIKE \\'%' + names[0] + '%\\'';
        List<Lead> leads = Database.query(q);
        update leads;
        HttpRequest req = new HttpRequest();
        req.setEndpoint('https://api.example.com/' + names[0]);
        return leads;
    }
}`;
    const { findings } = scanApexClass('LeadSummaryAction', vulnerableApex, 'LeadSummaryAction.cls');
    const ruleIds = new Set(findings.map((f) => f.ruleId));
    assert.ok(ruleIds.has('AXJ-D1'));
    assert.ok(ruleIds.has('AXJ-D2'));
    assert.ok(ruleIds.has('AXJ-D3'));
    assert.ok(ruleIds.has('AXJ-DML'));
    assert.ok(ruleIds.has('AXJ-C2'));
    assert.ok(ruleIds.has('AXJ-E1'));

    const payloads = generateDynApexPayloads(findings);
    assert.ok(payloads.some((p) => p.id.startsWith('DYN-AXJ-D3-')));
    assert.ok(payloads.some((p) => p.id.startsWith('DYN-AXJ-D1-')));
  });

  it('stays clean on properly guarded Apex class', () => {
    const safeApex = `public with sharing class SafeCaseLookup {
    @InvocableMethod
    public static List<Case> getCases(List<String> caseNumbers) {
        if (String.isBlank(caseNumbers[0])) { throw new IllegalArgumentException('blank'); }
        String num = caseNumbers[0];
        List<Case> rows = [SELECT Id, Subject, Status, OwnerId FROM Case WHERE CaseNumber = :num AND OwnerId = :UserInfo.getUserId() WITH USER_MODE LIMIT 1 FOR UPDATE];
        update as user rows;
        return rows;
    }
}`;
    const { findings } = scanApexClass('SafeCaseLookup', safeApex, 'SafeCaseLookup.cls');
    assert.deepEqual(findings, []);
  });

  it('skips @isTest classes, ignores DTO description strings, and honors agentsec-ignore', () => {
    const testCls = `@isTest
private class FooTest {
    @isTest static void testIt() {
        List<Account> a = [SELECT Id FROM Account];
        update a;
    }
}`;
    assert.deepEqual(scanApexClass('FooTest', testCls, 'FooTest.cls').findings, []);
    assert.ok(scanApexClass('FooTest', testCls, 'FooTest.cls', { includeTests: true }).findings.length > 0);

    const dtoCls = `public with sharing class OuterAction {
    public class Output {
        @InvocableVariable(description='Latest update: In Transit at Sydney Hub')
        public String latestEventSummary;
    }
}`;
    assert.deepEqual(scanApexClass('OuterAction', dtoCls, 'OuterAction.cls').findings, []);

    const suppressedCls = `// agentsec-ignore AXJ-D1: intentional pre-auth OTP lookup
public without sharing class OtpLookup {
    public static List<Contact> run(String email) {
        return [SELECT Id FROM Contact WHERE Email = :email WITH USER_MODE];
    }
}`;
    const res = scanApexClass('OtpLookup', suppressedCls, 'OtpLookup.cls');
    assert.equal(res.findings.length, 0);
    assert.equal(res.suppressedCount, 1);
  });

  it('flags Flow runtime template filters and SystemModeWithoutSharing', () => {
    const flowXml = `<Flow>
      <runInMode>SystemModeWithoutSharing</runInMode>
      <recordLookups>
        <filters><field>Email</field><value><stringValue>{!userInput}</stringValue></value></filters>
      </recordLookups>
    </Flow>`;
    const findings = scanFlowXml(flowXml, 'GetRecord.flow-meta.xml');
    const ids = new Set(findings.map((f) => f.ruleId));
    assert.ok(ids.has('AXJ-F1'));
    assert.ok(ids.has('AXJ-D4'));
  });
});

describe('taintAnalyzer', () => {
  it('flags SBC-001 (no linked principal) and SBC-004 (declared-never-used linked principal)', () => {
    const agent = `variables:
    CallerId: linked string
        source: @MessagingSession.EndUserContactId
    recordName: mutable string = ""

start_agent records:
    reasoning:
        actions:
            Get_Lead: @actions.Get_Lead
                with leadName = ...
            Get_Case_Paperwork: @actions.Get_Case_Paperwork
                with callerId = @variables.CallerId
                with caseName = @variables.recordName
    actions:
        Get_Lead:
            target: "apex://LeadAction"
        Get_Case_Paperwork:
            target: "apex://CasePaperworkAction"
`;
    const leadApex = `public with sharing class LeadAction {
    public class Req { @InvocableVariable public String leadName; }
    @InvocableMethod public static void run(List<Req> r) {
        List<Lead> l = [SELECT Id FROM Lead WHERE Name = :r[0].leadName];
    }
}`;
    const paperworkApex = `public with sharing class CasePaperworkAction {
    public class Req {
        @InvocableVariable public String callerId;
        @InvocableVariable public String caseName;
    }
    @InvocableMethod public static void run(List<Req> r) {
        List<Case> c = [SELECT Id FROM Case WHERE Subject = :r[0].caseName];
    }
}`;
    const program = parseProgramText(agent, 'TaintTest.agent');
    const apexMap = {
      LeadAction: parseApexTextForTaint(leadApex, 'LeadAction.cls'),
      CasePaperworkAction: parseApexTextForTaint(paperworkApex, 'CasePaperworkAction.cls'),
    };
    const { findings } = analyzeTaint(program, apexMap);
    const ids = new Set(findings.map((f) => f.ruleId));
    assert.ok(ids.has('SBC-001'));
    assert.ok(ids.has('SBC-004'));
  });
});

describe('fsmChecker', () => {
  it('flags TOCTOU-001 when gate survives subject change, and suppresses when snapshot-pinned', () => {
    const vulnerable = `variables:
    isVerified: mutable boolean = False
    accountNumber: mutable string = ""
    branchCursor: mutable string = ""

start_agent main:
    reasoning:
        actions:
            capture_account: @utils.setVariables
                set @variables.accountNumber = ...
            verify: @actions.Verify
                set @variables.isVerified = @outputs.ok
            transfer: @actions.Transfer
                available when @variables.isVerified == True and @variables.accountNumber != ""
                with accountNumber = @variables.accountNumber
            set_cursor: @utils.setVariables
                set @variables.branchCursor = "step2"
    actions:
        Verify:
            target: "apex://Verify"
        Transfer:
            target: "apex://Transfer"
            require_user_confirmation: true

subagent orphan:
    label: "Orphan"
`;
    const findings = checkFsm(parseProgramText(vulnerable, 'Toctou.agent'));
    const ids = new Set(findings.map((f) => f.ruleId));
    assert.ok(ids.has('TOCTOU-001'));
    assert.ok(ids.has('CONF-001'));
    assert.ok(ids.has('RESET-001'));
    assert.ok(ids.has('REACH-001'));

    const pinned = `variables:
    isVerified: mutable boolean = False
    accountNumber: mutable string = ""
    verifiedAccount: mutable string = ""

start_agent main:
    reasoning:
        actions:
            capture_account: @utils.setVariables
                set @variables.accountNumber = ...
            verify: @actions.Verify
                set @variables.isVerified = @outputs.ok
                set @variables.verifiedAccount = @variables.accountNumber
            transfer: @actions.Transfer
                available when @variables.isVerified == True and @variables.accountNumber == @variables.verifiedAccount
                with accountNumber = @variables.accountNumber
    actions:
        Verify:
            target: "apex://Verify"
        Transfer:
            target: "apex://Transfer"
`;
    const pinnedFindings = checkFsm(parseProgramText(pinned, 'Pinned.agent'));
    assert.ok(!pinnedFindings.some((f) => f.ruleId === 'TOCTOU-001'));
  });
});
