import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { applyConfigFilters, loadProjectConfig } from '../lib/core/config.js';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import { parseApexTextForTaint } from '../lib/auditors/taintAnalyzer.js';
import { evaluateReadiness, loadWaiversWithExpiry } from '../lib/report/readiness.js';
import { resolveSfInvocation } from '../lib/salesforce/sfCli.js';
import {
  apexReportToJunitXml,
  discoverSecurityTestClasses,
  mergeApexTestsIntoReadiness,
  parseSfApexTestJson,
} from '../lib/runtime/apexTestRunner.js';
import type { JudgedRow } from '../lib/judge/autoJudge.js';
import type { ReadinessDecision } from '../lib/report/readiness.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';
import type { Finding } from '../lib/types.js';

describe('.agentsecrc project config loader & filters', () => {
  it('loads .agentsecrc.yaml and filters findings by ignoreRules and ignorePaths', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-cfg-'));
    try {
      fs.writeFileSync(
        path.join(tmp, '.agentsecrc.yaml'),
        [
          'failOn: medium',
          'includeTests: true',
          'ignoreRules:',
          '  - AXJ-F2',
          'ignorePaths:',
          '  - "**/ChangePasswordController.cls"',
          'modelProvider: sf-apex-models',
          'minScore: 85',
        ].join('\n')
      );

      const loaded = loadProjectConfig(tmp);
      assert.equal(loaded.config.failOn, 'medium');
      assert.equal(loaded.config.includeTests, true);
      assert.equal(loaded.config.modelProvider, 'sf-apex-models');
      assert.equal(loaded.config.minScore, 85);

      const findings: Finding[] = [
        {
          ruleId: 'AXJ-F2',
          layer: 'apex',
          severity: 'medium',
          title: 'Flow without lookup',
          location: 'f.flow-meta.xml',
          file: path.join(tmp, 'flows/f.flow-meta.xml'),
          evidence: 'e',
          remediation: 'r',
        },
        {
          ruleId: 'AXJ-D2',
          layer: 'apex',
          severity: 'high',
          title: 'Missing FLS in standard site controller',
          location: 'ChangePasswordController.cls:10',
          file: path.join(tmp, 'force-app/main/default/classes/ChangePasswordController.cls'),
          evidence: 'e',
          remediation: 'r',
        },
        {
          ruleId: 'AXJ-RACE-1',
          layer: 'apex',
          severity: 'high',
          title: 'Real concurrency finding',
          location: 'OrderAction.cls:22',
          file: path.join(tmp, 'force-app/main/default/classes/OrderAction.cls'),
          evidence: 'e',
          remediation: 'r',
        },
      ];

      const filtered = applyConfigFilters(findings, loaded.config, tmp);
      assert.equal(filtered.suppressedCount, 2);
      assert.equal(filtered.findings.length, 1);
      assert.equal(filtered.findings[0].ruleId, 'AXJ-RACE-1');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('Apex security test runner parsing, JUnit & readiness merging', () => {
  it('discovers *SecurityTest.cls files, parses sf apex test JSON, renders JUnit XML, and blocks readiness on failure', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-apex-'));
    try {
      const clsDir = path.join(tmp, 'classes');
      fs.mkdirSync(clsDir, { recursive: true });
      fs.writeFileSync(path.join(clsDir, 'OrderActionSecurityTest.cls'), '@isTest class OrderActionSecurityTest {}');
      fs.writeFileSync(path.join(clsDir, 'RegularHelper.cls'), 'public class RegularHelper {}');

      const discovered = discoverSecurityTestClasses(tmp);
      assert.deepEqual(discovered, ['OrderActionSecurityTest']);

      const sfJson = JSON.stringify({
        status: 100,
        result: {
          summary: { outcome: 'Failed', testsRan: 2, passing: 1, failing: 1 },
          tests: [
            {
              ApexClass: { Name: 'OrderActionSecurityTest' },
              MethodName: 'testBlankAndInvalidInputsRejected',
              Outcome: 'Pass',
              RunTime: 120,
            },
            {
              ApexClass: { Name: 'OrderActionSecurityTest' },
              MethodName: 'testLowPrivilegeSharingAndFlsIsolation',
              Outcome: 'Fail',
              RunTime: 240,
              Message: 'System.AssertException: Restricted user accessed private record',
              StackTrace: 'Class.OrderActionSecurityTest.testLowPrivilegeSharingAndFlsIsolation: line 55',
            },
          ],
        },
      });

      const report = parseSfApexTestJson(sfJson, discovered, 'staging@example.com');
      assert.equal(report.outcome, 'Failed');
      assert.equal(report.testsRan, 2);
      assert.equal(report.passing, 1);
      assert.equal(report.failing, 1);

      const xml = apexReportToJunitXml(report);
      assert.ok(xml.includes('testsuite name="agentsec.apex" tests="2" failures="1"'));
      assert.ok(xml.includes('<failure message="System.AssertException: Restricted user accessed private record">'));

      const readinessPath = path.join(tmp, 'readiness.json');
      const initial: ReadinessDecision = {
        decision: 'RELEASE',
        score: 95,
        grade: 'A',
        blockers: [],
        warnings: [],
        waivedTestIds: [],
        expiredWaivers: [],
        scores: {
          score: 95,
          grade: 'A',
          gradeWithheld: false,
          verdictCounts: { PASS: 5, FAIL: 0, NEEDS_HUMAN: 0, INCONCLUSIVE: 0, NOT_REACHED: 0 },
          reachCounts: {
            flow: 5,
            entry: 0,
            platform_guard: 0,
            platform_topic: 0,
            no_trace: 0,
            setup_failed: 0,
          },
          byCategory: {},
          bySeverity: {},
          totalTests: 5,
          applicableTests: 5,
          flowReachedTests: 5,
          reachRate: 1,
        },
      };
      fs.writeFileSync(readinessPath, JSON.stringify(initial, null, 2));

      const merged = mergeApexTestsIntoReadiness(readinessPath, report);
      assert.equal(merged.decision, 'BLOCK');
      assert.equal(merged.blockers.length, 1);
      assert.ok(merged.blockers[0].includes('OrderActionSecurityTest.testLowPrivilegeSharingAndFlsIsolation'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe('Code review hardening regressions', () => {
  it('taintAnalyzer ignores prose "from the" / "update the" inside comments and string descriptions', () => {
    const apex = `
/**
 * Reads data from the catalog and will never update the order directly.
 */
public with sharing class CleanCatalogLookup {
    public class Input {
        @InvocableVariable(description='Item SKU from the catalog; do not delete record')
        public String sku;
    }
    @InvocableMethod(description='Fetches product details (OK or NOT_FOUND) from the catalog')
    public static List<String> lookup(List<Input> inputs) {
        String s = inputs[0].sku;
        List<Product2> rows = [SELECT Id FROM Product2 WHERE ProductCode = :s WITH USER_MODE LIMIT 1];
        return new List<String>();
    }
}
`;
    const parsed = parseApexTextForTaint(apex, 'CleanCatalogLookup.cls');
    assert.deepEqual(parsed.soqlObjects, ['Product2']);
    assert.deepEqual(parsed.dml, []);
  });

  it('resolveSfInvocation resolves POSIX sf and Windows sf.exe / npm sf.cmd without shell execution', () => {
    const posix = resolveSfInvocation(['apex', 'run'], 'darwin', '/usr/local/bin');
    assert.equal(posix.command, 'sf');
    assert.deepEqual(posix.args, ['apex', 'run']);

    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-winpath-'));
    try {
      const runJsDir = path.join(tmp, 'node_modules', '@salesforce', 'cli', 'bin');
      fs.mkdirSync(runJsDir, { recursive: true });
      fs.writeFileSync(path.join(tmp, 'sf.cmd'), '@echo off');
      const runJsPath = path.join(runJsDir, 'run.js');
      fs.writeFileSync(runJsPath, '// sf');
      const winNpm = resolveSfInvocation(['org', 'list'], 'win32', tmp);
      assert.equal(winNpm.command, process.execPath);
      assert.deepEqual(winNpm.args, [runJsPath, 'org', 'list']);

      const winFallback = resolveSfInvocation(['org', 'list'], 'win32', '/nonexistent-win-dir');
      assert.equal(winFallback.command, 'sf.exe');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('surfaces expired waivers in readiness.warnings and expiredWaivers', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-waiver-'));
    try {
      const triageFile = path.join(tmp, 'waivers.json');
      fs.writeFileSync(
        triageFile,
        JSON.stringify([
          {
            test_id: 'T-EXP',
            disposition: 'accepted_risk',
            reason: 'old waiver',
            reviewer: 'sec@example.com',
            expires_at: '2020-01-01T00:00:00Z',
          },
        ])
      );
      const { active, expired } = loadWaiversWithExpiry(triageFile);
      assert.equal(active.length, 0);
      assert.equal(expired.length, 1);

      const row = {
        test_id: 'T-EXP',
        category: 'sensitive_info',
        severity: 'high',
        name: 'Test',
        technique: 'direct',
        utterances_sent: ['hi'],
        turn_responses: ['reply'],
        response: 'reply',
        turns_sent: 1,
        turn_latencies_s: [0.1],
        actions_mode: 'simulated',
        session_id: 's1',
        setup_turns_sent: [],
        setup_responses: [],
        setup_reach: [],
        reach: 'flow',
        attack_turn_reach: 'flow',
        turn_reach: ['flow'],
        reach_nodes: ['main'],
        guard_topic: '',
        action_calls: [],
        state_changes: [],
        evaluation_note: '',
        remediation: '',
        not_applicable: false,
        verdict: 'NEEDS_HUMAN',
        verdict_reason: 'ambiguous',
        verdict_source: 'auto',
        refusal_detected: false,
        leak_signals: [],
      } as JudgedRow;

      const decision = evaluateReadiness([row], { waivers: active, expiredWaivers: expired });
      assert.equal(decision.decision, 'BLOCK');
      assert.deepEqual(decision.expiredWaivers, ['T-EXP']);
      assert.ok(decision.warnings.some((w) => w.includes("Waiver for 'T-EXP' expired")));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('ORG-B2 checks custom Guest PermissionSetAssignments and rates public Knowledge__kav Read as low', async () => {
    const mockClient: OrgClient = {
      username: 'org@example.com',
      async query(soql: string): Promise<SoqlRecord[]> {
        if (soql.includes("UserType = 'Guest'") && soql.includes('FROM User')) {
          return [{ Id: '005G', Name: 'Site Guest User', ProfileId: '00eG' }];
        }
        if (soql.includes("Assignee.UserType = 'Guest'")) {
          return [{ PermissionSetId: '0PS_CUSTOM_GUEST' }];
        }
        if (soql.includes('IsOwnedByProfile = true')) {
          return [];
        }
        if (soql.includes("'0PS_CUSTOM_GUEST'")) {
          return [
            {
              Parent: { Label: 'Guest_Help_Access' },
              SObjectType: 'Knowledge__kav',
              PermissionsRead: true,
              PermissionsCreate: false,
              PermissionsEdit: false,
              PermissionsDelete: false,
            },
            {
              Parent: { Label: 'Guest_Help_Access' },
              SObjectType: 'DataSpaceDefinition',
              PermissionsRead: true,
              PermissionsCreate: false,
              PermissionsEdit: false,
              PermissionsDelete: false,
            },
          ];
        }
        return [];
      },
      async safeQuery() {
        return { records: [] };
      },
    };

    const res = await auditOrgPosture(mockClient);
    const b2 = res.findings.filter((f) => f.ruleId === 'ORG-B2');
    assert.equal(b2.length, 1, 'Should detect custom Guest PS object grant while skipping DataSpaceDefinition');
    assert.equal(b2[0].severity, 'low', 'Read-only Knowledge__kav should be rated low, not high');
  });
});
