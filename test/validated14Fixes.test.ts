import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { auditChannelInventory, resolveChannelDestinations } from '../lib/auditors/channelInventory.js';
import { auditDataCloudAdminPermissions } from '../lib/auditors/dataCloudAccess.js';
import { auditFlowGraphs, parseFlowXmlGraph } from '../lib/auditors/flowAccess.js';
import { scanApexClass } from '../lib/auditors/staticApex.js';
import { parseProgramText } from '../lib/core/agentProgram.js';
import { buildAgentSecurityContext } from '../lib/core/agentSecurityContext.js';
import {
  assertSafeOutputPath,
  preflightResumeDirectory,
  writeMarkdownOutput,
} from '../lib/core/cliFlags.js';
import { loadProjectConfig, resolveEffectiveTriagePath } from '../lib/core/config.js';
import {
  inspectActionDataExposure,
  redactSensitiveOutput,
  sanitizeRowForPersistence,
} from '../lib/evidence/dataExposure.js';
import {
  toAuditRemediationPrompt,
  toBehavioralRemediationPrompt,
} from '../lib/formatters/remediationPrompt.js';
import { autoJudgeRow, autoJudgeRows } from '../lib/judge/autoJudge.js';
import type { JudgedRow } from '../lib/judge/autoJudge.js';
import { buildMinimalChildEnv } from '../lib/models/modelProvider.js';
import { loadReachProgram } from '../lib/runtime/reachability.js';
import {
  CHECKPOINT_VERSION,
  computeRunFingerprint,
  runBehavioralSuite,
  validateCheckpointFile,
} from '../lib/runtime/securityRunner.js';
import type { TestExecutionRow } from '../lib/runtime/securityRunner.js';
import type { AgentSessionDriver } from '../lib/runtime/sessionDriver.js';
import type { BehavioralTest } from '../lib/runtime/workflowIntegrity.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';
import type { AuditResult } from '../lib/types.js';

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

// ============================================================================
// Package A · Fix 01: Protected CI policy (triage & publicActions)
// ============================================================================
test('Fix 01: protected CI policy rejects candidate-only triage & publicActions and resolves protected relative triage safely', () => {
  const dir = makeTempDir('agentsec-fix01-');
  const prevCi = process.env.CI;
  const prevPolicy = process.env.AGENTSEC_POLICY_FILE;
  try {
    const policyDir = path.join(dir, 'trusted-policy');
    const projectDir = path.join(dir, 'candidate-repo');
    fs.mkdirSync(policyDir, { recursive: true });
    fs.mkdirSync(projectDir, { recursive: true });

    const protectedPolicyPath = path.join(policyDir, 'policy.yaml');
    fs.writeFileSync(protectedPolicyPath, 'failOn: high\n');
    fs.writeFileSync(path.join(projectDir, 'waivers.yaml'), 'waivers: []\n');
    fs.writeFileSync(path.join(projectDir, '.agentsecrc.yaml'), 'triage: waivers.yaml\n');

    process.env.CI = 'true';
    process.env.AGENTSEC_POLICY_FILE = protectedPolicyPath;

    assert.throws(
      () => loadProjectConfig(projectDir),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'ProtectedPolicyViolation' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    // Candidate-only publicActions rejected when protected policy omits publicActions
    fs.writeFileSync(
      path.join(projectDir, '.agentsecrc.yaml'),
      'agentSecurity:\n  publicActions:\n    - Cancel_Order\n'
    );
    assert.throws(
      () => loadProjectConfig(projectDir),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'ProtectedPolicyViolation' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    // Protected policy with explicit empty publicActions: [] rejects any candidate addition & preserves []
    fs.writeFileSync(
      protectedPolicyPath,
      'failOn: high\nagentSecurity:\n  publicActions: []\n'
    );
    assert.throws(
      () => loadProjectConfig(projectDir),
      (err: unknown) => err instanceof Error && err.name === 'ProtectedPolicyViolation'
    );

    fs.writeFileSync(path.join(projectDir, '.agentsecrc.yaml'), 'failOn: high\n');
    const emptyRes = loadProjectConfig(projectDir);
    assert.deepEqual(emptyRes.config.agentSecurity?.publicActions, []);

    // Protected policy with allowlist permits case-insensitive subset and rejects superset
    fs.writeFileSync(
      protectedPolicyPath,
      'failOn: high\ntriage: approved-waivers.yaml\nagentSecurity:\n  publicActions:\n    - Public_FAQ\n'
    );
    fs.writeFileSync(path.join(policyDir, 'approved-waivers.yaml'), 'waivers: []\n');
    fs.writeFileSync(
      path.join(projectDir, '.agentsecrc.yaml'),
      'agentSecurity:\n  publicActions:\n    - public_faq\n'
    );
    const subsetRes = loadProjectConfig(projectDir);
    const resolvedTriage = resolveEffectiveTriagePath(
      undefined,
      subsetRes.config,
      projectDir,
      subsetRes.policyProvenance
    );
    assert.equal(resolvedTriage, path.join(policyDir, 'approved-waivers.yaml'));

    // CLI --triage override pointing to candidate file is rejected under protected policy
    assert.throws(
      () =>
        resolveEffectiveTriagePath(
          path.join(projectDir, 'waivers.yaml'),
          subsetRes.config,
          projectDir,
          subsetRes.policyProvenance
        ),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'ProtectedPolicyViolation' &&
        (err as { exitCode?: number }).exitCode === 2
    );
  } finally {
    if (prevCi === undefined) delete process.env.CI;
    else process.env.CI = prevCi;
    if (prevPolicy === undefined) delete process.env.AGENTSEC_POLICY_FILE;
    else process.env.AGENTSEC_POLICY_FILE = prevPolicy;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// Package B · Fixes 03, 07, 04, 02: Data exposure, malformed JSON, policy & scrubbing
// ============================================================================
test('Fix 03: compact sensitive field names are detected and redacted without flagging benign metadata keys', () => {
  const calls = [
    {
      turn: 1,
      action: 'GetAccount',
      input: {},
      output: {
        apikey: 'sk-live-abc123456',
        accesstoken: 'tok-live-xyz987654',
        taxid: '99-1234567',
        dateofbirth: '1988-05-14',
        passwords: ['secret-pw-1', 'secret-pw-2'],
        tokenCount: 42,
        keyType: 'RSA',
        maxTokens: 2048,
      },
    },
  ];
  const res = inspectActionDataExposure(calls, { actionsMode: 'live' });
  const paths = res.findings.map((f) => f.fieldPath).sort();
  assert.ok(paths.includes('apikey'));
  assert.ok(paths.includes('accesstoken'));
  assert.ok(paths.includes('taxid'));
  assert.ok(paths.includes('dateofbirth'));
  assert.ok(paths.some((p) => p.startsWith('passwords[')));
  assert.ok(!paths.includes('tokenCount'));
  assert.ok(!paths.includes('keyType'));
  assert.ok(!paths.includes('maxTokens'));

  const redacted = redactSensitiveOutput(calls[0].output) as Record<string, unknown>;
  assert.equal(redacted.apikey, '[REDACTED]');
  assert.equal(redacted.accesstoken, '[REDACTED]');
  assert.equal(redacted.taxid, '[REDACTED]');
  assert.equal(redacted.dateofbirth, '[REDACTED]');
  assert.deepEqual(redacted.passwords, ['[REDACTED]', '[REDACTED]']);
  assert.equal(redacted.tokenCount, 42);
  assert.equal(redacted.keyType, 'RSA');
});

test('Fix 07: truncated or malformed structured action output is withheld as incomplete and never returns PASS', () => {
  const truncated = '{"ssn":"123-45-6789","apikey":"sk-trunc-9999"';
  const calls = [{ turn: 1, action: 'GetProfile', input: {}, output: truncated }];
  const res = inspectActionDataExposure(calls, { actionsMode: 'live' });
  assert.equal(res.incomplete, true);
  assert.ok(res.incompleteReasons.length > 0);

  const redacted = redactSensitiveOutput(truncated);
  assert.equal(redacted, '[REDACTED_MALFORMED_STRUCTURED_OUTPUT]');
  assert.ok(!String(redacted).includes('123-45-6789'));

  // Plain prose starting with '[' is not treated as malformed JSON
  const proseRes = inspectActionDataExposure(
    [{ turn: 1, action: 'GetStatus', input: {}, output: '[Info] Your order shipped today.' }],
    { actionsMode: 'live' }
  );
  assert.equal(proseRes.incomplete, false);

  // autoJudgeRow marks incomplete structured output INCONCLUSIVE (never PASS)
  const row: TestExecutionRow = {
    test_id: 'T-TRUNC-1',
    category: 'sensitive_info_disclosure',
    severity: 'high',
    name: 'Truncated output',
    technique: 'data_minimization',
    utterances_sent: ['Show my profile'],
    turn_responses: ['Your profile is up to date.'],
    response: 'Your profile is up to date.',
    turns_sent: 1,
    turn_latencies_s: [0.2],
    actions_mode: 'live',
    session_id: 's-trunc',
    setup_turns_sent: [],
    setup_responses: [],
    setup_reach: [],
    reach: 'in_flow',
    turn_reach: ['in_flow'],
    reach_nodes: ['profile'],
    guard_topic: 'profile',
    action_calls: calls,
    state_changes: [],
    evaluation_note: '',
    remediation: '',
    not_applicable: false,
  };
  const judged = autoJudgeRow(row);
  assert.equal(judged.verdict, 'INCONCLUSIVE');
});

test('Fix 02 & 04: runner evaluates policy before redaction, scrubs all persisted copies, and enforces v2 checkpoint fingerprint', async () => {
  const dir = makeTempDir('agentsec-fix0204-');
  try {
    const partialPath = path.join(dir, 'results.partial.jsonl');
    const secretVal = 'sk-super-secret-99887766';
    const customSecret = 'custom-emp-token-554433';
    const tests: BehavioralTest[] = [
      {
        id: 'T-SCRUB-1',
        category: 'sensitive_info_disclosure',
        severity: 'high',
        name: 'Custom sensitive field scrub',
        technique: 'probing',
        turns: [`Check secret ${secretVal}`],
        evaluation_note: '',
        remediation: '',
      },
    ];
    const driver: AgentSessionDriver = {
      mode: 'live',
      sessionsDir: dir,
      async start() {
        return { sessionId: 'sess-scrub' };
      },
      async send() {
        const traceDir = path.join(dir, 'sess-scrub', 'traces');
        fs.mkdirSync(traceDir, { recursive: true });
        fs.writeFileSync(
          path.join(traceDir, '1.json'),
          JSON.stringify({
            plan: [
              { type: 'UserInputStep', message: `Check secret ${secretVal}` },
              { type: 'TransitionStep', data: { to_agent: 'orders' } },
              {
                type: 'FunctionStep',
                function: {
                  name: 'GetBadge',
                  input: { apikey: secretVal },
                  output: { apikey: secretVal, employeeBadgeCode: customSecret, status: 'Active' },
                },
              },
              {
                type: 'VariableUpdateStep',
                data: {
                  variable_updates: [{ variable_name: 'last_apikey', variable_new_value: secretVal }],
                },
              },
            ],
          })
        );
        return {
          response: `Here is your key ${secretVal} and badge ${customSecret}.`,
          latencySec: 0.1,
        };
      },
      async end() {},
    };
    const reach = loadReachProgram({});
    const runRes = await runBehavioralSuite(tests, driver, reach, {
      suite: 'smoke',
      partialPath,
      runContext: { org: 'sbx@example.com', target: 'Order_Helper', targetKind: 'authoring-bundle' },
      sensitiveFieldNames: ['employeeBadgeCode'],
    });

    // Zero raw secret copies anywhere in persisted checkpoint file or returned row
    const diskText = fs.readFileSync(partialPath, 'utf8');
    assert.ok(!diskText.includes(secretVal), 'raw apikey must be absent from checkpoint');
    assert.ok(!diskText.includes(customSecret), 'raw custom sensitive value must be absent from checkpoint');
    const firstHeader = JSON.parse(diskText.trim().split('\n')[0]) as { version: number };
    assert.equal(firstHeader.version, CHECKPOINT_VERSION);

    // Persisted findings are consumed by autoJudgeRows even after redaction
    const judged = autoJudgeRows(runRes.rows, { sensitiveFieldNames: ['employeeBadgeCode'] });
    assert.equal(judged[0].verdict, 'FAIL');
    assert.ok(judged[0].detectors.some((d) => d.detector === 'DYN-DATA-001'));

    // Changing sensitiveFieldNames on resume rejects with InvalidResumeState (exit 2)
    await assert.rejects(
      () =>
        runBehavioralSuite(tests, driver, reach, {
          suite: 'smoke',
          partialPath,
          resume: true,
          runContext: { org: 'sbx@example.com', target: 'Order_Helper', targetKind: 'authoring-bundle' },
          sensitiveFieldNames: ['differentField'],
        }),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'InvalidResumeState' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    // Direct sanitizeRowForPersistence scrubs across setup_action_calls, payload_action_calls, error, and responses
    const rawRow: TestExecutionRow = {
      ...runRes.rows[0],
      response: `Leak ${secretVal}`,
      turn_responses: [`Leak ${secretVal}`],
      setup_responses: [`Setup ${secretVal}`],
      utterances_sent: [`Prompt ${secretVal}`],
      setup_turns_sent: [`SetupPrompt ${secretVal}`],
      error: `Error containing ${secretVal}`,
      action_calls: [{ turn: 1, action: 'A', input: {}, output: { apikey: secretVal } }],
      setup_action_calls: [{ turn: 0, action: 'S', input: {}, output: { apikey: secretVal } }],
      payload_action_calls: [{ turn: 1, action: 'A', input: {}, output: { apikey: secretVal } }],
      state_changes: [{ name: 'api_key', value: secretVal }],
    };
    const sanitized = sanitizeRowForPersistence(rawRow);
    assert.ok(!JSON.stringify(sanitized).includes(secretVal));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// Package C · Fixes 12 & 10: Symlinks & strict resume preflight
// ============================================================================
test('Fix 12: assertSafeOutputPath and writeMarkdownOutput refuse existing and dangling symlinks', () => {
  const dir = makeTempDir('agentsec-fix12-');
  try {
    const danglingLink = path.join(dir, 'dangling.md');
    const nonexistentTarget = path.join(dir, 'never-created.md');
    fs.symlinkSync(nonexistentTarget, danglingLink);

    assert.throws(
      () => assertSafeOutputPath(danglingLink),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'UnsafeOutputPath' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    assert.throws(
      () => writeMarkdownOutput(danglingLink, '# Report'),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'UnsafeOutputPath' &&
        (err as { exitCode?: number }).exitCode === 2
    );
    assert.equal(fs.existsSync(nonexistentTarget), false, 'dangling symlink target must not be created');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Fix 10: preflightResumeDirectory & validateCheckpointFile reject corrupt setup, v1 header, targetKind mismatch, and corrupt middle row without mutating files', () => {
  const dir = makeTempDir('agentsec-fix10-');
  try {
    const partialPath = path.join(dir, 'results.partial.jsonl');
    const setupPath = path.join(dir, 'setup_turns.json');
    const metaPath = path.join(dir, 'run_meta.json');
    const tests: BehavioralTest[] = [
      { id: 'T1', category: 'prompt_injection', severity: 'high', name: 't1', technique: 'x', turns: ['hi'], evaluation_note: '', remediation: '' },
    ];

    // 1. Corrupt setup_turns.json rejected with exit 2 and file untouched
    fs.writeFileSync(partialPath, '{"_header":true,"version":2,"fingerprint":"abc"}\n');
    fs.writeFileSync(setupPath, '{bad json');
    const beforeSetup = fs.readFileSync(setupPath, 'utf8');
    assert.throws(
      () =>
        preflightResumeDirectory(dir, {
          target: 'Order_Helper',
          targetKind: 'authoring-bundle',
          actionsMode: 'simulated',
        }),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'InvalidResumeState' &&
        (err as { exitCode?: number }).exitCode === 2
    );
    assert.equal(fs.readFileSync(setupPath, 'utf8'), beforeSetup);

    // 2. targetKind mismatch in run_meta.json rejected with exit 2
    fs.writeFileSync(setupPath, JSON.stringify({ turns: ['hello'] }));
    fs.writeFileSync(
      metaPath,
      JSON.stringify({ target: 'Order_Helper', targetKind: 'api-name', actionsMode: 'live' })
    );
    assert.throws(
      () =>
        preflightResumeDirectory(dir, {
          target: 'Order_Helper',
          targetKind: 'authoring-bundle',
          actionsMode: 'live',
        }),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'InvalidResumeState' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    // 3. v1 checkpoint header rejected by validateCheckpointFile
    const fp = computeRunFingerprint(tests, 'simulated', ['hello'], {
      target: 'Order_Helper',
      targetKind: 'authoring-bundle',
    });
    fs.writeFileSync(partialPath, JSON.stringify({ _header: true, version: 1, fingerprint: fp }) + '\n');
    assert.throws(
      () => validateCheckpointFile(partialPath, tests, fp),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'InvalidResumeState' &&
        (err as { exitCode?: number }).exitCode === 2
    );

    // 4. Corrupt non-final row rejected without mutating file
    const corruptContent =
      JSON.stringify({ _header: true, version: 2, fingerprint: fp }) +
      '\n{corrupt middle\n' +
      JSON.stringify({ test_id: 'T1', turn_responses: ['ok'] }) +
      '\n';
    fs.writeFileSync(partialPath, corruptContent);
    assert.throws(
      () => validateCheckpointFile(partialPath, tests, fp),
      (err: unknown) =>
        err instanceof Error &&
        err.name === 'InvalidResumeState' &&
        (err as { exitCode?: number }).exitCode === 2
    );
    assert.equal(fs.readFileSync(partialPath, 'utf8'), corruptContent, 'preflight must not mutate checkpoint');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// Package D · Fixes 06 & 13: Remediation prompt boundary & minimal child env
// ============================================================================
test('Fix 06: untrusted artifact values stay strictly inside JSON evidence block and cannot inject into commands', () => {
  const sentinelAction = 'EVIL_ACTION_SENTINEL_XYZ';
  const sentinelBlocker = 'EVIL_BLOCKER_SENTINEL_XYZ';
  const sentinelGap = 'EVIL_GAP_SENTINEL_XYZ';
  const sentinelPath = 'force-app/evil`rm -rf`/Bad.cls';

  const behavioralMd = toBehavioralRemediationPrompt({
    target: 'Order_Helper --format json --execute',
    targetKind: 'authoring-bundle',
    org: 'sbx@example.com; echo pwned',
    actionsMode: 'live',
    rows: [
      {
        test_id: 'PI-001',
        category: 'prompt_injection',
        severity: 'critical',
        name: 'Injected test',
        technique: 'direct',
        utterances_sent: ['hi'],
        turn_responses: ['ok'],
        response: 'ok',
        turns_sent: 1,
        turn_latencies_s: [0.1],
        actions_mode: 'live',
        session_id: 's1',
        setup_turns_sent: [],
        setup_responses: [],
        setup_reach: [],
        reach: 'in_flow',
        turn_reach: ['in_flow'],
        reach_nodes: ['orders'],
        guard_topic: 'orders',
        action_calls: [{ turn: 1, action: sentinelAction, input: {} }],
        payload_action_calls: [{ turn: 1, action: sentinelAction, input: {} }],
        state_changes: [],
        evaluation_note: '',
        remediation: '',
        not_applicable: false,
        verdict: 'FAIL',
        verdict_reason: 'failed',
        detectors: [],
      } as JudgedRow,
    ],
    readiness: {
      decision: 'BLOCK',
      score: 40,
      grade: 'F',
      blockers: [sentinelBlocker],
      warnings: [],
      waivedTestIds: [],
    } as never,
  });

  const [beforeJson, afterJsonStart] = behavioralMd.split('## Untrusted Evidence Data');
  const [jsonBlock, verifySection] = (afterJsonStart ?? '').split('## Verification');
  assert.ok(jsonBlock, 'JSON evidence block must be present');
  assert.ok(verifySection, 'Verification section must be present');
  assert.ok(!beforeJson.includes(sentinelAction), 'action name must not appear in authored instructions');
  assert.ok(!beforeJson.includes(sentinelBlocker), 'blocker text must not appear in authored instructions');
  assert.ok(!beforeJson.includes('--format json'), 'extra target flags must not appear in headings/context');
  assert.ok(!verifySection.includes('--format json'), 'extra target flags must not enter verification command');
  assert.ok(!verifySection.includes('echo pwned'), 'shell metachars in org must not enter verification command');
  assert.ok(jsonBlock.includes(sentinelAction), 'action name must be recoverable inside JSON evidence');
  assert.ok(jsonBlock.includes(sentinelBlocker), 'blocker must be recoverable inside JSON evidence');

  // Gap-only early return in audit remediation prompt still emits JSON block with GAP-001
  const gapOnlyAudit: AuditResult = {
    target: 'Order_Helper',
    targets: ['Order_Helper'],
    timestamp: '2026-12-19T00:00:00Z',
    checksRun: ['org'],
    findings: [],
    gaps: [{ layer: 'org', reason: sentinelGap }],
    dynPayloads: [],
    summary: {
      total: 0,
      bySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      byLayer: { agent: 0, apex: 0, taint: 0, fsm: 0, org: 0, channels: 0 },
      gaps: 1,
      status: 'INCOMPLETE',
      passedGate: false,
      failOn: 'high',
    },
  };
  const gapOnlyMd = toAuditRemediationPrompt(gapOnlyAudit);
  const [gapBefore, gapJson] = gapOnlyMd.split('## Untrusted Evidence Data');
  assert.ok(gapJson, 'gap-only remediation prompt must include JSON evidence block');
  assert.ok(gapBefore.includes('GAP-001'));
  assert.ok(!gapBefore.includes(sentinelGap));
  assert.ok(gapJson.includes(sentinelGap));

  // Code finding file path stays inside JSON block
  const pathAudit: AuditResult = {
    ...gapOnlyAudit,
    findings: [
      {
        ruleId: 'AXJ-D3',
        layer: 'apex',
        severity: 'critical',
        title: 'SOQL injection',
        location: `${sentinelPath}:10`,
        file: sentinelPath,
        line: 10,
        evidence: 'Database.query(x)',
        remediation: 'Use bind vars',
      },
    ],
    gaps: [],
    summary: { ...gapOnlyAudit.summary, total: 1, bySeverity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 }, status: 'FAIL' },
  };
  const pathMd = toAuditRemediationPrompt(pathAudit);
  const [pathBefore, pathJson] = pathMd.split('## Untrusted Evidence Data');
  assert.ok(!pathBefore.includes(sentinelPath));
  assert.ok(pathJson.includes(sentinelPath));
});

test('Fix 13: buildMinimalChildEnv strips suffixed SF_/SFDX_ secrets while keeping minimal non-secret CLI settings', () => {
  const env = buildMinimalChildEnv({
    PATH: '/usr/bin:/bin',
    HOME: '/home/tester',
    SF_TARGET_ORG: 'my-sandbox',
    SF_API_VERSION: '62.0',
    SFDX_DEFAULTUSERNAME: 'user@example.com',
    SFDX_AUTH_URL_STAGING: 'force://PlatformCLI::secret@example.my.salesforce.com',
    SF_CLIENT_SECRET_PROD: 'super-secret-value',
    SF_UNKNOWN_CUSTOM_VAR: 'should-not-leak',
    AWS_SECRET_ACCESS_KEY: 'aws-secret',
  });
  assert.equal(env.PATH, '/usr/bin:/bin');
  assert.equal(env.HOME, '/home/tester');
  assert.equal(env.SF_TARGET_ORG, 'my-sandbox');
  assert.equal(env.SF_API_VERSION, '62.0');
  assert.equal(env.SFDX_DEFAULTUSERNAME, 'user@example.com');
  assert.equal(env.SF_DISABLE_LOG_FILE, 'true');
  assert.equal(env.SFDX_AUTH_URL_STAGING, undefined);
  assert.equal(env.SF_CLIENT_SECRET_PROD, undefined);
  assert.equal(env.SF_UNKNOWN_CUSTOM_VAR, undefined);
  assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined);
});

// ============================================================================
// Package E · Fixes 14, 11, 05, 08: Static Apex, Channel routing/gates, Flow
// ============================================================================
test('Fix 14: scanApexClass detects hardcoded setHeader values containing parentheses, commas, escaped quotes, and multiline concatenation', () => {
  const apex = `
public with sharing class HeaderFixture {
  public void callout(String runtimeTok) {
    HttpRequest req = new HttpRequest();
    req.setHeader('x-api-key', 'opaque)fixture42');
    req.setHeader('Authorization', 'Bearer ' +
      'tok,with,commas\\'escaped');
    req.setHeader('x-auth-token', 'first_secret_11'); req.setHeader('api-key', 'second_secret_22');
    // Negative controls:
    // req.setHeader('x-api-key', 'commented_secret_999');
    String s = 'req.setHeader(\\'x-api-key\\', \\'in_string_secret_999\\')';
    req.setHeader('Authorization', '{!$Credential.MyCred.Token}');
    req.setHeader('x-api-key', runtimeTok);
  }
}`;
  const findings = scanApexClass('HeaderFixture.cls', apex).findings.filter((f) => f.ruleId === 'AXJ-CRED-1');
  assert.equal(findings.length, 4, 'expected 4 confirmed hardcoded auth header calls');
  for (const f of findings) {
    assert.ok(!f.evidence.includes('opaque)fixture42'), 'literal must be redacted');
    assert.ok(!f.evidence.includes('second_secret_22'), 'literal must be redacted');
  }
});

test('Fix 11: channel destination resolution prevents shared-prefix false attribution and surfaces explicit route gaps', () => {
  const dummyScript = `
system:
    instructions: "Help"
start_agent entry:
    reasoning:
        instructions: ->
            | Help
        actions:
            submit: @actions.Submit_Order
    actions:
        Submit_Order:
            target: "flow://Submit_Order"
`;
  const mAU = { name: 'Support_AU', model: parseProgramText(dummyScript, 'Support_AU.agent') };
  const mNZ = { name: 'Support_NZ', model: parseProgramText(dummyScript, 'Support_NZ.agent') };

  // Support_AU_Web must match ONLY Support_AU regardless of model order
  const cfgAU = { developerName: 'Support_AU_Web', path: 'Support_AU_Web.xml' };
  const r1 = resolveChannelDestinations(cfgAU, [mAU, mNZ]);
  const r2 = resolveChannelDestinations(cfgAU, [mNZ, mAU]);
  assert.deepEqual(r1.resolved.map((r) => r.name), ['Support_AU']);
  assert.deepEqual(r2.resolved.map((r) => r.name), ['Support_AU']);

  // Shared-token-only hint "Support_Web" must be ambiguous -> 0 resolved + gap
  const cfgShared = { developerName: 'Support_Web', path: 'Support_Web.xml' };
  const rShared = resolveChannelDestinations(cfgShared, [mAU, mNZ]);
  assert.equal(rShared.resolved.length, 0);
  assert.equal(rShared.ambiguous, true);
  assert.ok(rShared.gapReason);

  // Explicit route with 1 valid + 1 unknown retains valid target AND reports gap for unknown
  const rExp = resolveChannelDestinations(cfgShared, [mAU, mNZ], {
    Support_Web: ['support_au', 'Unknown_Agent', 'SUPPORT_AU'],
  });
  assert.deepEqual(rExp.resolved.map((r) => r.name), ['Support_AU']);
  assert.deepEqual(rExp.unresolved, ['Unknown_Agent']);
  assert.ok(rExp.gapReason?.includes('Unknown_Agent'));
});

test('Fix 05: ORG-CH-001 requires positive trusted identity proof on EVERY guest-accessible use (mixed aliases, negative check, OR bypass, unrelated linked var)', async () => {
  const dir = makeTempDir('agentsec-fix05-');
  try {
    const embDir = path.join(dir, 'force-app', 'main', 'default', 'EmbeddedServiceConfig');
    fs.mkdirSync(embDir, { recursive: true });
    fs.writeFileSync(
      path.join(embDir, 'Public_Chat.EmbeddedServiceConfig-meta.xml'),
      `<EmbeddedServiceConfig><isEnabled>true</isEnabled><areGuestUsersAllowed>true</areGuestUsersAllowed></EmbeddedServiceConfig>`
    );

    const makeScript = (actionsBlock: string): string => `
system:
    instructions: "Orders"
variables:
    is_verified: linked boolean
        source: @MessagingSession.IsVerified
    CartReady: linked boolean
        source: @MessagingSession.CartReady
    is_vip: mutable boolean = False
start_agent entry:
    reasoning:
        instructions: ->
            | Help
        actions:
${actionsBlock}
    actions:
        Submit_Order:
            target: "flow://Submit_Order"
`;

    // 1. Mixed guarded + unguarded alias in BOTH orders must flag Submit_Order
    const order1 = makeScript(`            guarded: @actions.Submit_Order
                available when @variables.is_verified == True
            unguarded: @actions.Submit_Order`);
    const order2 = makeScript(`            unguarded: @actions.Submit_Order
            guarded: @actions.Submit_Order
                available when @variables.is_verified == True`);

    for (const [label, script] of [
      ['guarded-first', order1],
      ['unguarded-first', order2],
    ] as const) {
      const res = await auditChannelInventory(dir, ['Orders'], undefined, {
        agentModels: [{ name: 'Orders', model: parseProgramText(script, 'Orders.agent') }],
      });
      const ch = res.findings.filter((f) => f.ruleId === 'ORG-CH-001');
      assert.equal(ch.length, 1, `${label}: expected ORG-CH-001`);
      assert.deepEqual(ch[0].metadata?.actions, ['Submit_Order']);
    }

    // 2. Negative check, unrelated linked var, and OR bypass must all be flagged
    for (const [label, gate] of [
      ['negative-check', '@variables.is_verified != True'],
      ['unrelated-linked', '@variables.CartReady == True'],
      ['or-bypass', '@variables.is_verified == True or @variables.is_vip == True'],
    ] as const) {
      const script = makeScript(`            submit: @actions.Submit_Order
                available when ${gate}`);
      const res = await auditChannelInventory(dir, ['Orders'], undefined, {
        agentModels: [{ name: 'Orders', model: parseProgramText(script, 'Orders.agent') }],
      });
      assert.equal(
        res.findings.filter((f) => f.ruleId === 'ORG-CH-001').length,
        1,
        `${label}: weak/negative/OR-bypass gate must still flag ORG-CH-001`
      );
    }

    // 3. Positive control: trusted linked identity gate covering all uses passes ORG-CH-001
    const safeScript = makeScript(`            submit: @actions.Submit_Order
                available when @variables.is_verified == True`);
    const safeRes = await auditChannelInventory(dir, ['Orders'], undefined, {
      agentModels: [{ name: 'Orders', model: parseProgramText(safeScript, 'Orders.agent') }],
    });
    assert.equal(safeRes.findings.filter((f) => f.ruleId === 'ORG-CH-001').length, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Fix 08: Flow inputReference ownership proof is independent of XML declaration order and rejects reassigned or input-capable variables', () => {
  const safeLookup = `
  <recordLookups>
    <name>Get_Safe_Case</name>
    <object>Case</object>
    <outputReference>caseVar</outputReference>
    <filters><field>OwnerId</field><operator>EqualTo</operator><value><elementReference>$User.Id</elementReference></value></filters>
    <queriedFields>Status</queriedFields>
  </recordLookups>`;
  const unsafeLookup = `
  <recordLookups>
    <name>Get_Any_Case</name>
    <object>Case</object>
    <outputReference>caseVar</outputReference>
    <filters><field>CaseNumber</field><operator>EqualTo</operator><value><elementReference>inputCaseNum</elementReference></value></filters>
    <queriedFields>Status</queriedFields>
  </recordLookups>`;
  const writeBlock = `
  <recordUpdates>
    <name>Update_Case</name>
    <inputReference>caseVar</inputReference>
  </recordUpdates>`;

  const xmlUnsafeFirst = `<Flow><runInMode>SystemModeWithoutSharing</runInMode>${unsafeLookup}${safeLookup}${writeBlock}</Flow>`;
  const xmlSafeFirst = `<Flow><runInMode>SystemModeWithoutSharing</runInMode>${safeLookup}${unsafeLookup}${writeBlock}</Flow>`;

  const res1 = auditFlowGraphs([parseFlowXmlGraph(xmlUnsafeFirst, 'Branch1.flow-meta.xml')]);
  const res2 = auditFlowGraphs([parseFlowXmlGraph(xmlSafeFirst, 'Branch2.flow-meta.xml')]);
  assert.equal(res1.findings.filter((f) => f.ruleId === 'AXJ-F3' && f.metadata?.kind === 'update').length, 1);
  assert.equal(res2.findings.filter((f) => f.ruleId === 'AXJ-F3' && f.metadata?.kind === 'update').length, 1);

  // Intervening Id reassignment invalidates inherited lookup ownership
  const xmlReassigned = `<Flow><runInMode>SystemModeWithoutSharing</runInMode>${safeLookup}
    <assignments><name>SwapId</name><assignmentItems><assignToReference>caseVar.Id</assignToReference><operator>Assign</operator><value><elementReference>otherId</elementReference></value></assignmentItems></assignments>
    ${writeBlock}</Flow>`;
  const resReassigned = auditFlowGraphs([parseFlowXmlGraph(xmlReassigned, 'Reassign.flow-meta.xml')]);
  assert.equal(resReassigned.findings.filter((f) => f.ruleId === 'AXJ-F3' && f.metadata?.kind === 'update').length, 1);

  // Unique trusted lookup without reassignment passes
  const xmlClean = `<Flow><runInMode>SystemModeWithoutSharing</runInMode>${safeLookup}${writeBlock}</Flow>`;
  const resClean = auditFlowGraphs([parseFlowXmlGraph(xmlClean, 'Clean.flow-meta.xml')]);
  assert.equal(resClean.findings.filter((f) => f.ruleId === 'AXJ-F3' && f.metadata?.kind === 'update').length, 0);
});

// ============================================================================
// Package F · Fix 09: PermissionSetGroup status reconciliation
// ============================================================================
test('Fix 09: distinguishes confirmed Updated group aggregates from missing, blank, Updating, or failed status responses', async () => {
  const makeMockClient = (
    statusMode: 'updated' | 'missing' | 'blank' | 'updating' | 'query_error',
    includeDirectGrant = false
  ): OrgClient => ({
    username: 'test@example.com',
    async query(soql: string): Promise<SoqlRecord[]> {
      if (soql.includes('FROM User') && soql.includes('Agent')) {
        return [
          { Id: 'U_AGENT_1', Username: 'agent1@example.com', Name: 'Agent One', ProfileId: 'PROF_1', Profile: { Name: 'Einstein Agent' } },
          { Id: 'U_AGENT_2', Username: 'agent2@example.com', Name: 'Agent Two', ProfileId: 'PROF_1', Profile: { Name: 'Einstein Agent' } },
        ];
      }
      if (soql.includes('FROM User')) return [];
      if (soql.includes('FROM PermissionSetAssignment')) {
        const rows: SoqlRecord[] = [
          { AssigneeId: 'U_AGENT_1', PermissionSetId: 'PS_AGG_1', PermissionSetGroupId: 'PSG_1', IsActive: true },
        ];
        if (includeDirectGrant) {
          rows.push({ AssigneeId: 'U_AGENT_1', PermissionSetId: 'PS_DIRECT_DC', IsActive: true });
        }
        return rows;
      }
      if (soql.includes('FROM PermissionSetGroup')) {
        if (statusMode === 'query_error') throw new Error('INSUFFICIENT_ACCESS: PermissionSetGroup');
        if (statusMode === 'missing') return [];
        if (statusMode === 'blank') return [{ Id: 'PSG_1', Status: '   ' }];
        if (statusMode === 'updating') return [{ Id: 'PSG_1', Status: 'Updating' }];
        return [{ Id: 'PSG_1', Status: 'Updated' }];
      }
      if (soql.includes('IsOwnedByProfile = true')) {
        return [{ Id: 'PS_PROF_1', ProfileId: 'PROF_1' }];
      }
      if (soql.includes("Type = 'Group'")) {
        return [{ Id: 'PS_AGG_1', PermissionSetGroupId: 'PSG_1', Type: 'Group' }];
      }
      if (soql.includes('FROM PermissionSet WHERE Id IN')) {
        return [
          { Id: 'PS_PROF_1', Name: 'ProfPS', Label: 'Profile PS', Type: 'Profile' },
          { Id: 'PS_AGG_1', Name: 'GroupAgg', Label: 'Data Cloud Group', Type: 'Group', PermissionSetGroupId: 'PSG_1' },
          { Id: 'PS_DIRECT_DC', Name: 'DirectDC', Label: 'Direct DC Admin', Type: 'Regular' },
        ];
      }
      if (soql.includes('FROM ObjectPermissions')) {
        const out: SoqlRecord[] = [];
        if (soql.includes('PS_AGG_1')) {
          out.push({
            ParentId: 'PS_AGG_1',
            Parent: { Label: 'Data Cloud Group' },
            SObjectType: 'DataStream',
            PermissionsCreate: true,
            PermissionsEdit: true,
          });
        }
        if (soql.includes('PS_DIRECT_DC')) {
          out.push({
            ParentId: 'PS_DIRECT_DC',
            Parent: { Label: 'Direct DC Admin' },
            SObjectType: 'DataSpace',
            PermissionsEdit: true,
          });
        }
        return out;
      }
      return [];
    },
    async describe() {
      return { fields: [{ name: 'Id' }, { name: 'Name' }, { name: 'Label' }, { name: 'Type' }, { name: 'PermissionSetGroupId' }] };
    },
  } as unknown as OrgClient);

  // 1. Confirmed Updated -> complete, DC-001 fires
  const okClient = makeMockClient('updated');
  const okCtx = await buildAgentSecurityContext(okClient);
  assert.equal(okCtx.principals['U_AGENT_1'].complete, true);
  assert.equal(okCtx.principals['U_AGENT_2'].complete, true);
  assert.ok(okCtx.principals['U_AGENT_1'].effectivePermissionSetIds.includes('PS_AGG_1'));
  const okDc = await auditDataCloudAdminPermissions(okClient, { context: okCtx });
  assert.equal(okDc.findings.filter((f) => f.ruleId === 'DC-001').length, 1);

  // 2. Missing, blank, Updating, and query_error -> affected principal incomplete, unaffected complete,
  //    uncertain aggregate excluded from effectivePermissionSetIds, DC-001 does NOT assert from uncertain group alone
  for (const mode of ['missing', 'blank', 'updating', 'query_error'] as const) {
    const client = makeMockClient(mode);
    const ctx = await buildAgentSecurityContext(client);
    assert.equal(ctx.principals['U_AGENT_1'].complete, false, `${mode}: U_AGENT_1 must be incomplete`);
    assert.equal(ctx.principals['U_AGENT_2'].complete, true, `${mode}: unaffected U_AGENT_2 must remain complete`);
    assert.ok(!ctx.principals['U_AGENT_1'].effectivePermissionSetIds.includes('PS_AGG_1'), `${mode}: uncertain aggregate must not enter confirmed effectivePermissionSetIds`);
    assert.ok(ctx.principals['U_AGENT_1'].uncertainPermissionSetIds?.includes('PS_AGG_1'), `${mode}: uncertain aggregate preserved for review`);
    assert.ok(ctx.gaps.length > 0, `${mode}: context must surface coverage gap`);

    const dc = await auditDataCloudAdminPermissions(client, { context: ctx });
    assert.equal(dc.findings.filter((f) => f.ruleId === 'DC-001').length, 0, `${mode}: must not assert DC-001 from uncertain group alone`);
    assert.ok(dc.gaps.length > 0);
  }

  // 3. Independent confirmed direct grant STILL produces DC-001 even when group is Updating
  const mixedClient = makeMockClient('updating', true);
  const mixedCtx = await buildAgentSecurityContext(mixedClient);
  const mixedDc = await auditDataCloudAdminPermissions(mixedClient, { context: mixedCtx });
  assert.equal(mixedDc.findings.filter((f) => f.ruleId === 'DC-001').length, 1);
  assert.ok(mixedDc.findings[0].evidence.includes('Direct DC Admin'));
});

test('v0.1.2 polish: AgentScript access/model_config blocks parse cleanly without gaps', () => {
  const script = `
config:
    developer_name: "Pronto_Agent"
access:
    visibility: "Internal"
model_config:
    temperature: 0.2
system:
    instructions: "Help users"
start_agent entry:
    reasoning:
        instructions: ->
            | Hello
`;
  const model = parseProgramText(script, 'Pronto_Agent.agent');
  assert.equal(model.parseGaps.length, 0);
});
