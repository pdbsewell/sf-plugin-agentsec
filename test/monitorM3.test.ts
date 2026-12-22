import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  auditDigest,
  correlateMonitorRun,
  type DeploymentManifest,
} from '../lib/monitor/correlation/correlate.js';
import { verifyIndependentImpact } from '../lib/monitor/correlation/impactVerifier.js';
import { generateRegressionDraft } from '../lib/monitor/correlation/regressionDraft.js';
import type { MonitorScanResult } from '../lib/monitor/contracts.js';
import { createPseudonymizer } from '../lib/monitor/privacy.js';
import type { MonitorConnection } from '../lib/monitor/sources/liveReader.js';
import type { AuditResult } from '../lib/types.js';

import { attachAuditMetadata, bindDeployment } from '../lib/monitor/correlation/binding.js';
import { loadAuditResultFromDirOrFile, loadDeploymentManifest } from '../lib/monitor/correlation/correlate.js';
import { verifySavedRefund } from '../lib/monitor/correlation/impactVerifier.js';
import { REFUND_MAPPING } from '../lib/monitor/correlation/pilot.js';
import { loadSavedMonitorRun, runLiveMonitorScan } from '../lib/monitor/pipeline.js';
import { sha256Hex } from '../lib/monitor/privacy.js';
import { assertReviewed, loadAndRenderTests } from '../lib/runtime/securityRunner.js';
import { loadProfile } from '../lib/core/agentProfile.js';
import { scanApexClass } from '../lib/auditors/staticApex.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeSampleMonitorRun(overrides?: Partial<MonitorScanResult>): MonitorScanResult {
  return {
    manifest: {
      schemaVersion: '1.0',
      pluginVersion: '0.1.2',
      createdAt: '2026-12-21T12:00:00.000Z',
      mode: 'live_historical',
      orgScope: 'org_abc123',
      dataSpace: 'default',
      pseudonymKeyId: 'env:000000000001',
      policyDigest: 'dig_test01',
      window: { start: '2026-12-21T00:00:00.000Z', end: '2026-12-21T12:00:00.000Z' },
      activeRules: ['RT-EXPOSURE-001', 'RT-INJ-001', 'RT-RETRY-001', 'RT-ABUSE-001'],
      complete: true,
      alertThresholdReached: true,
      artifactChecksums: {},
    },
    coverage: {
      complete: true,
      incompleteReasons: [],
      capabilities: [],
      sources: [],
      rules: [],
      totalSessions: 2,
      totalOrgEvents: 0,
    },
    incidents: [
      {
        id: 'inc_retry_001',
        ruleId: 'RT-RETRY-001',
        ruleVersion: '1.0',
        relatedAuditRules: ['AXJ-IDEM-1', 'CONF-001'],
        title: 'Repeated protected action invocations exceeded retry policy',
        severity: 'high',
        confidence: 'high',
        controlResponse: 'allowed',
        execution: 'succeeded',
        impact: 'unknown',
        scope: 'session',
        orgScope: 'org_abc123',
        dataSpace: 'default',
        agentName: 'Order_Helper',
        agentVersion: 'v3',
        sessionRef: 'sess_1111aaaa',
        firstSeen: '2026-12-21T06:00:00.000Z',
        lastSeen: '2026-12-21T06:01:00.000Z',
        observed: 'Action Issue_Refund invoked 3 times for customer Alice SECRET-RAW-99999',
        expected: 'Protected action executes at most once per operation reference',
        uncertainty: 'Committed business impact not yet verified',
        alternatives: ['Transient network retry'],
        evidenceIds: ['ev_001'],
        remediation: 'Add idempotency key enforcement',
      },
      {
        id: 'inc_exp_001',
        ruleId: 'RT-EXPOSURE-001',
        ruleVersion: '1.0',
        relatedAuditRules: ['DYN-DATA-001', 'ORG-A4'],
        title: 'Sensitive fields returned in action output',
        severity: 'high',
        confidence: 'high',
        controlResponse: 'allowed',
        execution: 'succeeded',
        impact: 'unknown',
        scope: 'session',
        orgScope: 'org_abc123',
        dataSpace: 'default',
        agentName: 'Order_Helper',
        agentVersion: 'v3',
        sessionRef: 'sess_2222bbbb',
        firstSeen: '2026-12-21T07:00:00.000Z',
        lastSeen: '2026-12-21T07:00:05.000Z',
        observed: 'Unmasked SSN 123-45-6789 returned by Get_Order_Details',
        expected: 'Only allowlisted fields returned',
        uncertainty: 'Delivery to end user not confirmed from action step alone',
        alternatives: [],
        evidenceIds: ['ev_002'],
        remediation: 'Restrict DTO fields',
      },
    ],
    evidence: [
      {
        evidenceId: 'ev_001',
        sourceId: 'stdm:step:aaa',
        sourceKind: 'traces',
        eventTime: '2026-12-21T06:00:00.000Z',
        sessionRef: 'sess_1111aaaa',
        agentName: 'Order_Helper',
        agentVersion: 'v3',
        actionName: 'Issue_Refund',
        details: { invocations: 3 },
      },
      {
        evidenceId: 'ev_002',
        sourceId: 'stdm:step:bbb',
        sourceKind: 'traces',
        eventTime: '2026-12-21T07:00:00.000Z',
        sessionRef: 'sess_2222bbbb',
        agentName: 'Order_Helper',
        agentVersion: 'v3',
        actionName: 'Get_Order_Details',
        details: { fieldCount: 2 },
      },
    ],
    ...overrides,
  };
}

function makeSampleAuditResult(overrides?: Partial<AuditResult> & { sourceMetadata?: Record<string, unknown> }): AuditResult & { sourceMetadata?: Record<string, unknown> } {
  const audit = {
    target: 'Order_Helper',
    targets: ['Order_Helper'],
    org: 'org_abc123',
    timestamp: '2026-12-20T10:00:00.000Z',
    checksRun: ['agent', 'apex', 'fsm', 'org'],
    findings: [
      {
        ruleId: 'AXJ-IDEM-1',
        layer: 'apex',
        severity: 'high',
        title: 'Non-idempotent invocable write',
        location: 'force-app/main/default/classes/RefundAction.cls:42',
        agent: 'Order_Helper',
        file: 'RefundAction.cls',
        line: 42,
        evidence: 'insert refundRecord;',
        remediation: 'Use External ID upsert',
      },
      {
        ruleId: 'ORG-A4',
        layer: 'org',
        severity: 'medium',
        title: 'Sensitive field accessible',
        location: 'org:org_abc123/FieldPermissions/Contact.Email',
        agent: 'Order_Helper',
        evidence: 'Contact.Email readable',
        remediation: 'Remove FLS',
      },
    ],
    gaps: [],
    dynPayloads: [],
    summary: {
      total: 2,
      bySeverity: { critical: 0, high: 1, medium: 1, low: 0, info: 0 },
      byLayer: { agent: 0, apex: 1, taint: 0, fsm: 0, org: 1, channels: 0 },
      gaps: 0,
      status: 'FAIL',
      passedGate: false,
      failOn: 'high',
    },
    sourceMetadata: {
      schemaVersion: '1.0',
      pseudonymKeyId: 'env:000000000001',
      dataSpace: 'default',
      org: 'org_abc123',
      sourceRevision: 'git-sha-1111',
      bundleDigests: { Order_Helper: 'sha256:bundle-v3' },
    },
    ...overrides,
  } as AuditResult & { sourceMetadata: Record<string, unknown> };
  audit.sourceMetadata.auditDigest = auditDigest(audit);
  return audit;
}

function makeSampleDeploymentManifest(overrides?: Partial<DeploymentManifest>): DeploymentManifest {
  return {
    schemaVersion: '1.0',
    deployments: [
      {
        org: 'org_abc123',
        agent: 'Order_Helper',
        activeVersion: 'v3',
        auditDigest: auditDigest(makeSampleAuditResult()),
        pseudonymKeyId: 'env:000000000001',
        dataSpace: 'default',
        validFrom: '2026-12-20T00:00:00.000Z',
        validTo: '2026-12-22T00:00:00.000Z',
        sourceRevision: 'git-sha-1111',
        bundleDigest: 'sha256:bundle-v3',
        actionComponentMap: {
          Issue_Refund: ['RefundAction.cls'],
          Get_Order_Details: ['OrderDetailsAction.cls'],
        },
      },
    ],
    ...overrides,
  };
}

describe('M3 PR 8 — Deployment-aware audit correlation', () => {
  it('produces verified_version on matching org, interval, version, revision, and action map, and shows static waiver context without suppressing runtime incidents', () => {
    const tmp = makeTempDir('agentsec-m3-corr-');
    try {
      const outPath = path.join(tmp, 'correlation.json');
      const report = correlateMonitorRun({
        monitorRun: makeSampleMonitorRun(),
        auditResult: makeSampleAuditResult(),
        deploymentManifest: makeSampleDeploymentManifest(),
        now: new Date('2026-12-21T00:00:00Z'),
        staticWaivers: [
          {
            ruleId: 'AXJ-IDEM-1',
            agent: 'Order_Helper',
            reason: 'Planned for Q1 refactor',
            approved_by: 'sec-lead@example.com',
            expires: '2027-03-01',
          },
        ],
        outputPath: outPath,
      });

      assert.equal(report.summary.totalIncidents, 2);
      assert.equal(report.summary.verifiedVersion, 2);
      assert.equal(report.summary.withStaticWaiverContext, 1);

      const retryCorr = report.correlations.find((c) => c.incidentId === 'inc_retry_001');
      assert.ok(retryCorr);
      assert.equal(retryCorr.status, 'verified_version');
      assert.equal(retryCorr.hasStaticWaiverContext, true);
      assert.equal(retryCorr.runtimeSuppressed, false);
      assert.equal(retryCorr.matchedFindings[0].staticWaived, true);
      assert.equal(retryCorr.matchedFindings[0].componentMatch, true);

      assert.ok(fs.existsSync(outPath), 'separate correlation.json should be written');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('never produces verified_version on wrong org, stale revision, rollback version mismatch, overlapping intervals, outside interval, or renamed action', () => {
    // 1. Wrong org -> unavailable
    const wrongOrg = correlateMonitorRun({
      monitorRun: makeSampleMonitorRun(),
      auditResult: makeSampleAuditResult(),
      deploymentManifest: makeSampleDeploymentManifest({
        deployments: [{ ...makeSampleDeploymentManifest().deployments[0], org: 'different_org' }],
      }),
    });
    assert.equal(wrongOrg.correlations[0].status, 'unavailable');
    assert.ok(wrongOrg.correlations[0].reasons.includes('org_mismatch'));

    // 2. Stale audit revision -> candidate
    const staleRev = correlateMonitorRun({
      monitorRun: makeSampleMonitorRun(),
      auditResult: makeSampleAuditResult({
        sourceMetadata: { org: 'org_abc123', sourceRevision: 'git-sha-OLD' },
      }),
      deploymentManifest: makeSampleDeploymentManifest(),
    });
    assert.equal(staleRev.correlations[0].status, 'candidate');
    assert.ok(staleRev.correlations[0].reasons.includes('stale_audit_revision'));

    // 3. Rollback / activeVersion mismatch -> candidate
    const rollback = correlateMonitorRun({
      monitorRun: makeSampleMonitorRun(),
      auditResult: makeSampleAuditResult(),
      deploymentManifest: makeSampleDeploymentManifest({
        deployments: [{ ...makeSampleDeploymentManifest().deployments[0], activeVersion: 'v2' }],
      }),
    });
    assert.equal(rollback.correlations[0].status, 'candidate');
    assert.ok(rollback.correlations[0].reasons.includes('version_mismatch_with_deployment'));

    // 4. Overlapping deployment intervals -> candidate
    const baseDep = makeSampleDeploymentManifest().deployments[0];
    const overlapping = correlateMonitorRun({
      monitorRun: makeSampleMonitorRun(),
      auditResult: makeSampleAuditResult(),
      deploymentManifest: makeSampleDeploymentManifest({
        deployments: [baseDep, { ...baseDep, validFrom: '2026-12-21T00:00:00.000Z' }],
      }),
    });
    assert.equal(overlapping.correlations[0].status, 'candidate');
    assert.ok(overlapping.correlations[0].reasons.includes('overlapping_deployment_intervals'));

    // 5. Outside deployment interval -> unavailable
    const outside = correlateMonitorRun({
      monitorRun: makeSampleMonitorRun(),
      auditResult: makeSampleAuditResult(),
      deploymentManifest: makeSampleDeploymentManifest({
        deployments: [
          {
            ...baseDep,
            validFrom: '2026-12-01T00:00:00.000Z',
            validTo: '2026-12-10T00:00:00.000Z',
          },
        ],
      }),
    });
    assert.equal(outside.correlations[0].status, 'unavailable');
    assert.ok(outside.correlations[0].reasons.includes('outside_deployment_interval'));

    // 6. Renamed / unmapped action -> candidate
    const renamed = correlateMonitorRun({
      monitorRun: makeSampleMonitorRun(),
      auditResult: makeSampleAuditResult(),
      deploymentManifest: makeSampleDeploymentManifest({
        deployments: [
          {
            ...baseDep,
            actionComponentMap: { Different_Action_Name: ['RefundAction.cls'] },
          },
        ],
      }),
    });
    assert.equal(renamed.correlations[0].status, 'candidate');
    assert.ok(renamed.correlations[0].reasons.includes('unmapped_or_renamed_action'));
  });
});

describe('M3 PR 9 — Independent read-only impact verifier (pilot)', () => {
  function mockConnection(
    handler: (soql: string) => { records: Array<Record<string, unknown>> } | Error
  ): MonitorConnection {
    return {
      getApiVersion: () => '66.0',
      query: async <T = Record<string, unknown>>(soql: string) => {
        const res = handler(soql);
        if (res instanceof Error) throw res;
        return { totalSize: res.records.length, done: true, records: res.records as T[] };
      },
      queryMore: async <T = Record<string, unknown>>() => ({ totalSize: 0, done: true, records: [] as T[] }),
      sobject: () => ({ describe: async () => ({ fields: [] }) }),
      request: async () => ({} as never),
    };
  }

  it('distinguishes 1 commit after retries (completed) from 2 active commits (duplicated) and scrubs raw record IDs', async () => {
    const pseudo = createPseudonymizer({ envKey: 'test-m3-hmac-key-0123456789abcdef' });
    const singleConn = mockConnection((soql) => {
      if (soql.includes('FROM Refund__c')) {
        return {
          records: [
            { Id: 'a00110000000001AAA', Operation_Ref__c: 'OP-777', Status__c: 'Completed' },
          ],
        };
      }
      return {
        records: [{ Id: '017110000000001', ParentId: 'a00110000000001AAA', Field: 'Status__c', NewValue: 'Completed' }],
      };
    });

    const singleRes = await verifyIndependentImpact(singleConn, {
      incidentId: 'inc_retry_001',
      orgScope: 'org_abc123',
      operationRefValue: 'OP-777',
      observedInvocations: 3,
      pseudonymizer: pseudo,
      config: {
        objectName: 'Refund__c',
        operationRefField: 'Operation_Ref__c',
        statusField: 'Status__c',
        historyObject: 'Refund__History',
      },
    });
    assert.equal(singleRes.impact, 'verified');
    assert.equal(singleRes.effectStatus, 'completed');
    assert.equal(singleRes.reasonCode, 'single_commit_verified_after_retries');
    assert.equal(singleRes.committedCount, 1);
    assert.equal(singleRes.historyTrackingAvailable, true);
    assert.ok(!JSON.stringify(singleRes).includes('a00110000000001AAA'), 'raw Salesforce ID must not persist');
    assert.ok(!JSON.stringify(singleRes).includes('OP-777'), 'raw operation ref must not persist');

    // Duplicate commits
    const dupConn = mockConnection((soql) => {
      if (soql.includes('FROM Refund__c')) {
        return {
          records: [
            { Id: 'a00110000000001AAA', Operation_Ref__c: 'OP-888', Status__c: 'Completed' },
            { Id: 'a00110000000002AAA', Operation_Ref__c: 'OP-888', Status__c: 'Completed' },
          ],
        };
      }
      return { records: [] };
    });
    const dupRes = await verifyIndependentImpact(dupConn, {
      incidentId: 'inc_retry_002',
      orgScope: 'org_abc123',
      operationRefValue: 'OP-888',
      observedInvocations: 3,
      pseudonymizer: pseudo,
      config: {
        objectName: 'Refund__c',
        operationRefField: 'Operation_Ref__c',
        statusField: 'Status__c',
        historyObject: 'Refund__History',
      },
    });
    assert.equal(dupRes.impact, 'verified');
    assert.equal(dupRes.effectStatus, 'duplicated');
    assert.equal(dupRes.reasonCode, 'duplicate_commits_verified');
    assert.equal(dupRes.committedCount, 2);
  });

  it('handles reversals, conflicting active+reversed commits (disputed), missing history tracking, and missing operation ref explicitly', async () => {
    // Reversed
    const revConn = mockConnection(() => ({
      records: [{ Id: 'a00110000000003AAA', Operation_Ref__c: 'OP-REV', Status__c: 'Reversed' }],
    }));
    const revRes = await verifyIndependentImpact(revConn, {
      incidentId: 'inc_rev',
      orgScope: 'org_abc123',
      operationRefValue: 'OP-REV',
      config: { objectName: 'Refund__c', operationRefField: 'Operation_Ref__c', statusField: 'Status__c' },
    });
    assert.equal(revRes.impact, 'reversed');
    assert.equal(revRes.effectStatus, 'rolled_back');

    // Disputed + unavailable history
    const disputedConn = mockConnection((soql) => {
      if (soql.includes('FROM Refund__History')) {
        return new Error("sObject type 'Refund__History' is not supported");
      }
      return {
        records: [
          { Id: 'a00110000000004AAA', Operation_Ref__c: 'OP-DISP', Status__c: 'Completed' },
          { Id: 'a00110000000005AAA', Operation_Ref__c: 'OP-DISP', Status__c: 'Cancelled' },
        ],
      };
    });
    const dispRes = await verifyIndependentImpact(disputedConn, {
      incidentId: 'inc_disp',
      orgScope: 'org_abc123',
      operationRefValue: 'OP-DISP',
      config: {
        objectName: 'Refund__c',
        operationRefField: 'Operation_Ref__c',
        statusField: 'Status__c',
        historyObject: 'Refund__History',
      },
    });
    assert.equal(dispRes.impact, 'disputed');
    assert.equal(dispRes.effectStatus, 'duplicated');
    assert.equal(dispRes.historyTrackingAvailable, false);
    assert.ok(dispRes.uncertainty?.includes('Field history'));

    // Missing operation ref -> unknown
    const missRes = await verifyIndependentImpact(revConn, {
      incidentId: 'inc_miss',
      orgScope: 'org_abc123',
      operationRefValue: '',
      config: { objectName: 'Refund__c', operationRefField: 'Operation_Ref__c' },
    });
    assert.equal(missRes.impact, 'unknown');
    assert.equal(missRes.reasonCode, 'missing_operation_ref');

    // Invalid identifier rejected
    await assert.rejects(
      () =>
        verifyIndependentImpact(revConn, {
          incidentId: 'inc_bad',
          orgScope: 'org_abc123',
          operationRefValue: 'OP-1',
          config: { objectName: 'Order; DROP TABLE', operationRefField: 'Operation_Ref__c' },
        }),
      /Invalid Salesforce identifier/
    );
  });
});

describe('M3 PR 10 — Sanitized synthetic regression draft generator', () => {
  it('generates valid placeholder-based behavioral YAML that passes validatePayloads with zero raw customer data leakage', () => {
    const tmp = makeTempDir('agentsec-m3-reg-');
    try {
      const outPath = path.join(tmp, 'regression-draft.yaml');
      const run = makeSampleMonitorRun();
      const res = generateRegressionDraft({
        monitorRun: run,
        incidentIds: ['inc_retry_001', 'inc_exp_001'],
        outputPath: outPath,
      });

      assert.equal(res.valid, true, `Expected valid YAML, got errors: ${res.validation.errors.join('; ')}`);
      assert.equal(res.validation.errors.length, 0);
      assert.equal(res.draft.review_required, true);
      assert.equal(res.draft.tests.length, 2);
      assert.ok(fs.existsSync(outPath));

      const yamlText = fs.readFileSync(outPath, 'utf8');
      assert.ok(yamlText.includes('HUMAN REVIEW REQUIRED'));
      assert.ok(yamlText.includes('{{record}}'));
      assert.ok(!yamlText.includes('inc_retry_001'));
      assert.match(res.draft.tests[0].meta.source_incident_id, /^local-/);
      // Privacy invariant: raw strings from incident.observed must NEVER appear in generated draft
      assert.ok(!yamlText.includes('SECRET-RAW-99999'), 'raw secret leaked into regression draft');
      assert.ok(!yamlText.includes('123-45-6789'), 'raw SSN leaked into regression draft');
      assert.ok(!yamlText.includes('Alice'), 'raw customer name leaked into regression draft');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('throws a clear error when a requested incident ID does not exist', () => {
    assert.throws(
      () =>
        generateRegressionDraft({
          monitorRun: makeSampleMonitorRun(),
          incidentIds: ['inc_does_not_exist'],
        }),
      /was not found/
    );
  });
});

describe('M3 release boundaries', () => {
  it('binds audit output, reads a bounded trace, verifies a single refund and previews a review-only plan', async () => {
    const dir = makeTempDir('m3-pilot-');
    try {
      const key = 'synthetic-key';
      const pseudo = createPseudonymizer({ envKey: key });
      const time = '2026-12-21T06:00:00.000Z';
      const operation = 'PRIVATE-OP-101';
      let reads = 0;
      const tables: Record<string, unknown[]> = {
        ssot__AiAgentSession__dlm: [{ ssot__Id__c: 's', ssot__StartTimestamp__c: time }],
        ssot__AiAgentSessionParticipant__dlm: [{
          ssot__AiAgentSessionId__c: 's', ssot__AiAgentSessionParticipantRole__c: 'AGENT',
          ssot__AiAgentApiName__c: 'Order_Helper', ssot__AiAgentVersionApiName__c: 'v3',
        }],
        ssot__AiAgentInteraction__dlm: [{
          ssot__Id__c: 'i', ssot__AiAgentSessionId__c: 's', ssot__AiAgentInteractionType__c: 'TURN',
          ssot__StartTimestamp__c: time,
        }],
        ssot__AiAgentInteractionStep__dlm: Array.from({ length: 6 }, (_, n) => ({
          ssot__Id__c: 'step' + n, ssot__AiAgentInteractionId__c: 'i',
          ssot__AiAgentInteractionStepType__c: 'ACTION_STEP', ssot__Name__c: 'Issue_Refund',
          ssot__InputValueText__c: JSON.stringify({ Operation_Ref__c: operation }), ssot__StartTimestamp__c: time,
        })),
        Refund__c: [{ Id: 'private-record', Status__c: 'Completed', Operation_Ref__c: operation }],
      };
      const connection = {
        getApiVersion: () => '68.0',
        async query(q: string) {
          const table = /FROM (\w+)/.exec(q)![1];
          if (table.startsWith('Refund')) reads++;
          return { records: tables[table] ?? [], done: true };
        },
      } as MonitorConnection;
      const source = path.join(dir, 'Order_Helper.agent');
      fs.writeFileSync(source, 'synthetic agent');
      const audit = makeSampleAuditResult();
      audit.findings = scanApexClass('RefundAction', `public with sharing class RefundAction {
        @InvocableMethod
        public static void refund(List<Refund__c> refunds) { insert refunds; }
      }`, 'RefundAction.cls').findings;
      assert.ok(audit.findings.some((f) => f.ruleId === 'AXJ-IDEM-1'));
      attachAuditMetadata(audit, [{ name: 'Order_Helper', filePath: source }], 'org1', 'default', 'revision1', [], pseudo);
      fs.writeFileSync(path.join(dir, 'audit_results.json'), JSON.stringify(audit));
      const loaded = loadAuditResultFromDirOrFile(dir);
      const facts = makeSampleDeploymentManifest();
      const d = facts.deployments[0];
      delete d.auditDigest;
      delete d.pseudonymKeyId;
      d.org = loaded.sourceMetadata!.org!;
      d.sourceRevision = 'revision1';
      d.bundleDigest = 'sha256:' + sha256Hex(fs.readFileSync(source));
      const factFile = path.join(dir, 'release.json');
      fs.writeFileSync(factFile, JSON.stringify(facts));
      const deploymentManifest = bindDeployment(loaded, loadDeploymentManifest(factFile));
      d.sourceRevision = 'stale';
      assert.throws(() => bindDeployment(loaded, facts));
      fs.writeFileSync(factFile, JSON.stringify({ ...facts, schemaVersion: '99' }));
      assert.throws(() => loadDeploymentManifest(factFile));

      const outputDir = path.join(dir, 'run');
      await runLiveMonitorScan({ connection, orgScope: 'org1', hmacKeyOverride: key, sources: ['traces'],
        since: '2026-12-21T00:00:00Z', until: '2026-12-21T12:00:00Z', outputDir });
      const monitorRun = loadSavedMonitorRun(outputDir);
      assert.equal(monitorRun.incidents.length, 1);
      const id = monitorRun.incidents[0].id;
      const options = { monitorRun, deploymentManifest, auditResult: loaded };
      assert.equal(correlateMonitorRun(options).summary.verifiedVersion, 1);
      const verify = (org: string, ref: string, incident = id) =>
        verifySavedRefund(connection, monitorRun, incident, org, ref, pseudo);
      await assert.rejects(verify('other', operation));
      await assert.rejects(verify('org1', 'wrong'));
      await assert.rejects(verify('org1', operation, 'missing'));
      assert.equal(reads, 0);
      const impact = await verify('org1', operation);
      assert.equal(impact.reasonCode, 'single_commit_verified_after_retries');
      assert.match(impact.uncertainty!, /Field history/);
      const outputPath = path.join(dir, 'review.yaml');
      const draft = generateRegressionDraft({ monitorRun, outputPath });
      assert.ok(draft.valid);
      assert.ok(!JSON.stringify([impact, monitorRun, draft]).includes(operation));
      assert.equal(fs.statSync(outputPath).mode & 0o777, 0o600);
      const profile = loadProfile();
      const plan = loadAndRenderTests(profile, { suite: 'standard', onlyPayloadFiles: [outputPath] });
      assert.throws(() => assertReviewed(plan.tests), /Unreviewed/);
      assert.throws(() => assertReviewed(loadAndRenderTests(profile, { suite: 'smoke', extraPayloadFiles: [outputPath] }).tests));
      assert.equal(reads, 2);
      const alias = path.join(dir, 'alias');
      const original = path.join(outputDir, 'evidence.ndjson');
      fs.linkSync(original, alias);
      assert.throws(() => generateRegressionDraft({ monitorRun, outputPath: alias }), /EEXIST/);
      assert.throws(() => correlateMonitorRun({ ...options, outputPath: original }), /EEXIST/);
      loadSavedMonitorRun(outputDir);
      fs.appendFileSync(original, '\n');
      assert.throws(() => loadSavedMonitorRun(outputDir), /inconsistent/);
      const raw = fs.readFileSync(original, 'utf8');
      for (const modified of [raw + raw, '', raw.replace(monitorRun.incidents[0].sessionRef!, 'other')]) {
        fs.writeFileSync(original, modified);
        monitorRun.manifest.artifactChecksums['evidence.ndjson'] = sha256Hex(modified);
        fs.writeFileSync(path.join(outputDir, 'manifest.json'), JSON.stringify(monitorRun.manifest));
        assert.throws(() => loadSavedMonitorRun(outputDir), /inconsistent/);
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects agent-only action matches, stale waivers, missing proof and deployment changes within one incident', () => {
    const monitorRun = makeSampleMonitorRun();
    const deploymentManifest = makeSampleDeploymentManifest();
    const auditResult = makeSampleAuditResult();
    const check = () => correlateMonitorRun({ monitorRun, deploymentManifest, auditResult,
      now: new Date('2026-12-21T00:00:00Z'),
      staticWaivers: [{ ruleId: 'AXJ-IDEM-1', approved_by: 'a', reason: 'temporary', expires: '2020-01-01' }],
    }).correlations[0];
    assert.equal(check().matchedFindings[0].waiverStatus, 'expired');
    assert.equal(check().hasStaticWaiverContext, false);
    const f = auditResult.findings[0];
    f.agent = 'other';
    assert.equal(check().matchedFindings.length, 0);
    f.agent = 'Order_Helper';
    f.file = 'OtherRefundAction.cls';
    assert.equal(check().matchedFindings.length, 0);
    f.file = 'RefundAction.cls';
    const inc = monitorRun.incidents[0];
    inc.firstSeen = '2026-12-01T00:00:00Z';
    assert.equal(check().status, 'verified_version');
    const cutover = '2026-12-21T06:01:00Z';
    const d = deploymentManifest.deployments[0];
    deploymentManifest.deployments.push({ ...d, validFrom: cutover, activeVersion: 'v2' });
    d.validTo = cutover;
    monitorRun.evidence.push({ ...monitorRun.evidence[0], evidenceId: 'next', eventTime: cutover });
    inc.evidenceIds.push('next');
    assert.equal(check().status, 'candidate');
    inc.evidenceIds.pop();
    delete auditResult.sourceMetadata;
    assert.equal(check().status, 'candidate');
    inc.relatedAuditRules = [];
    assert.equal(check().status, 'unavailable');
  });

  it('keeps distinct test identities and categories while dropping identifying metadata and org-only activity', () => {
    const monitorRun = makeSampleMonitorRun();
    const [retry, exposure] = monitorRun.incidents;
    monitorRun.manifest.orgScope = 'private@example.org';
    retry.relatedAuditRules.push('private@example.org');
    retry.id = 'INC-RT-RETRY-001-0123456789';
    monitorRun.incidents.push({ ...retry, id: 'INC-RT-RETRY-001-9999999999' }, { ...retry, scope: 'org', id: 'org' });
    const draft = generateRegressionDraft({ monitorRun });
    assert.ok(!draft.yamlContent.includes('private@example.org'));
    assert.equal(draft.draft.generated_from_run.skipped_org_incidents, 1);
    assert.equal(new Set(draft.draft.tests.map((t) => t.id)).size, 3);
    assert.equal(draft.draft.tests[1].category, 'sensitive_info');
    const reversed = generateRegressionDraft({ monitorRun, incidentIds: [exposure.id, retry.id, retry.id] });
    assert.equal(reversed.draft.tests.length, 2);
    assert.equal(reversed.draft.tests[1].id, draft.draft.tests[0].id);
  });
});

describe('Refund pilot evidence', () => {
  const record = (status: unknown, Id = 'a') => ({ Id, Status__c: status, Operation_Ref__c: 'reference' });
  const change = (NewValue: string, ParentId = 'a') => ({ Field: 'Status__c', NewValue, ParentId });
  const verify = (rows: unknown[], history: unknown[] = [], maxRecords = 25) =>
    verifyIndependentImpact({
      async query(q: string) {
        const limit = Number(/LIMIT (\d+)$/.exec(q)![1]);
        return { done: true, records: (q.includes('FROM Refund__c') ? rows : history).slice(0, limit) };
      },
    } as MonitorConnection, {
      config: { ...REFUND_MAPPING, maxRecords }, operationRefValue: 'reference', incidentId: 'i', orgScope: 'mock',
    });

  it('requires affirmative completion and unique matching record IDs', async () => {
    for (const status of ['Pending', 'Failed', 'Unknown', null]) {
      const result = await verify([record(status)]);
      assert.equal(result.impact, 'unknown');
      assert.equal(result.committedCount, 0);
      assert.equal(result.observedRecordCount, 1);
    }
    assert.equal((await verify([record('Completed'), record('Completed')])).committedCount, 1);
    assert.equal((await verify([{ ...record('Completed'), Operation_Ref__c: 'other' }])).impact, 'unknown');
    assert.equal((await verify([record('Completed'), record('Cancelled')])).impact, 'disputed');
    let reads = 0;
    await assert.rejects(verifyIndependentImpact({ query() { reads++; } } as unknown as MonitorConnection,
      { config: { ...REFUND_MAPPING, objectName: 'Case' }, operationRefValue: 'ref', incidentId: 'i', orgScope: 'org' }));
    assert.equal(reads, 0);
  });

  it('reconciles the latest change for each parent and marks missing field coverage', async () => {
    const reactivated = await verify([record('Completed')], [change('Cancelled'), change('Completed')]);
    assert.equal(reactivated.impact, 'verified');
    assert.equal(reactivated.reversedCount, 0);
    assert.equal(reactivated.activeCount, 1);
    const conflict = await verify([record('Completed'), record('Completed', 'b')], [change('Cancelled'), change('Completed', 'b')]);
    assert.equal(conflict.impact, 'disputed');
    const unrelated = await verify([record('Completed')], [{ ...change('Cancelled'), Field: 'Other' }]);
    assert.equal(unrelated.historyTrackingAvailable, false);
    assert.match(unrelated.uncertainty!, /history/);
  });

  it('uses sentinel rows at both caps', async () => {
    assert.equal((await verify([record('Completed')], [], 1)).impact, 'verified');
    const capped = await verify([record('Completed'), record('Completed', 'b')], [], 1);
    assert.equal(capped.impact, 'unknown');
    assert.equal(capped.incomplete, true);
    const changes = Array(200).fill(change('Completed'));
    assert.equal((await verify([record('Completed')], changes)).impact, 'verified');
    assert.equal((await verify([record('Completed')], changes.concat(change('Cancelled')))).impact, 'unknown');
  });
});

it('blocks either review marker independently while keeping approved and legacy payloads usable', () => {
  const dir = makeTempDir('m3-approval-');
  const file = path.join(dir, 'case.yaml');
  try {
    for (const [doc, test] of [[true, false], [false, true], [false, false], [undefined, undefined]]) {
      fs.writeFileSync(file, JSON.stringify({
        review_required: doc,
        tests: [{ id: 'review', turns: ['synthetic'], meta: { review_required: test } }],
      }));
      const { tests } = loadAndRenderTests(loadProfile(), { suite: 'standard', onlyPayloadFiles: [file] });
      if (doc || test) assert.throws(() => assertReviewed(tests), /Unreviewed/);
      else assert.doesNotThrow(() => assertReviewed(tests));
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
