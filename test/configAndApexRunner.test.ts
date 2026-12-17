import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { applyConfigFilters, loadProjectConfig } from '../lib/core/config.js';
import {
  apexReportToJunitXml,
  discoverSecurityTestClasses,
  mergeApexTestsIntoReadiness,
  parseSfApexTestJson,
} from '../lib/runtime/apexTestRunner.js';
import type { ReadinessDecision } from '../lib/report/readiness.js';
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
