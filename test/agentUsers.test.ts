import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import { auditCrossAgentPermissions } from '../lib/auditors/crossAgentPermissions.js';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import AgentsecAudit from '../lib/commands/agentsec/audit.js';
import AgentsecSweep from '../lib/commands/agentsec/sweep.js';
import { findAgentUsers } from '../lib/core/agentUsers.js';
import { buildAgentSecurityContext } from '../lib/core/agentSecurityContext.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';

interface FakeOrg {
  byProfile?: SoqlRecord[] | Error;
  bots?: SoqlRecord[] | Error;
  byId?: SoqlRecord[];
  hideProfileNames?: boolean;
  access?: SoqlRecord[] | Error;
  sample?: SoqlRecord[] | Error;
  versions?: SoqlRecord[] | Error;
  assignments?: SoqlRecord[] | Error;
  /** Permission sets whose object permissions can't be read. */
  unreadableObjectPerms?: string[];
}

function orgWith(org: FakeOrg): OrgClient & { queries: string[] } {
  const queries: string[] = [];
  const rows = (value: SoqlRecord[] | Error | undefined): SoqlRecord[] => {
    if (value instanceof Error) throw value;
    return value ?? [];
  };
  return {
    queries,
    username: 'readonly@sandbox.example.com',
    async query(soql: string) {
      queries.push(soql);
      if (soql.includes("Profile.Name = 'Einstein Agent User'")) return org.hideProfileNames ? [] : rows(org.byProfile);
      if (soql.includes('FROM BotDefinition')) return rows(org.bots);
      if (soql.includes('FROM BotVersion')) return rows(org.versions);
      if (soql.includes("UserType = 'Standard'")) {
        if (org.sample) return rows(org.sample);
        return [{ Id: '005ADMIN', Profile: org.hideProfileNames ? null : { Name: 'System Administrator' } }];
      }
      if (soql.includes('FROM UserPermissionAccess')) return rows(org.access ?? [{ PermissionsViewSetup: true, PermissionsViewAllUsers: true }]);
      if (soql.includes('FROM User WHERE Id IN')) return rows(org.byId).filter((u) => soql.includes(String(u.Id)));
      if (soql.includes('FROM PermissionSetAssignment') && soql.includes('AssigneeId IN')) return rows(org.assignments);
      if (soql.includes('FROM ObjectPermissions') && soql.includes('Parent.IsCustom') && org.unreadableObjectPerms?.some((id) => soql.includes(id))) {
        throw new Error(`timeout reading ${soql}`);
      }
      return [];
    },
    async toolingQuery() { return []; },
    async describeFields() { return new Set(['AssigneeId', 'PermissionSetId', 'PermissionsModifyAllData']); },
    async safeQuery() { return { records: [] }; },
  };
}

const AGENT = { Id: '005A1', Username: 'agent1@sandbox.example.com', Name: 'Agent 1', IsActive: true };
const BOT = { Id: '0XxA1', DeveloperName: 'Order_Helper', AgentType: 'EinsteinServiceAgent', BotUserId: '005A1' };

describe('finding agent users', () => {
  it('finds them through their agents when profile names are hidden, and says what was not checked', async () => {
    const org = orgWith({ hideProfileNames: true, bots: [BOT], byId: [AGENT] });
    const res = await findAgentUsers(org);
    assert.deepEqual(res.users.map((u) => u.Username), ['agent1@sandbox.example.com']);
    assert.equal(res.examined, true);
    assert.equal(res.gaps.length, 1);
    assert.match(res.gaps[0].reason, /only agent users assigned to an agent were checked/);
    assert.match(res.gaps[0].detail ?? '', /View All Profiles/);
  });

  it('checks the permissions of agent users found only through their agents', async () => {
    const org = orgWith({
      hideProfileNames: true,
      bots: [BOT],
      byId: [AGENT],
      assignments: [
        { AssigneeId: '005A1', PermissionSetId: '0PS1', PermissionSet: { Label: 'Too much', PermissionsModifyAllData: true } },
      ],
    });
    const posture = await auditOrgPosture(org);
    assert.ok(posture.findings.some((f) => f.ruleId === 'ORG-A1' && JSON.stringify(f).includes('agent1@sandbox.example.com')));
    const context = await buildAgentSecurityContext(org);
    assert.deepEqual(context.agentPrincipals.map((u) => u.username), ['agent1@sandbox.example.com']);
    assert.equal((await auditCrossAgentPermissions(org)).inspectedAnything, true);
    assert.equal(org.queries.filter((q) => q.includes('FROM BotDefinition')).length, 1, 'org checks share one lookup');
  });

  for (const [name, org, reason] of [
    ['profile names are hidden and agents are unreadable', { hideProfileNames: true, bots: new Error('INVALID_TYPE') }, /could not be identified/],
    ['profile names are hidden and no agent has a user', { hideProfileNames: true }, /could not be identified/],
    ["an agent's user can't be read", { bots: [BOT] }, /'Order_Helper' run as could not be read/],
    ["a service agent shows no user", { bots: [{ ...BOT, BotUserId: null }], versions: [{ BotDefinitionId: '0XxA1', Status: 'Inactive' }, { BotDefinitionId: '0XxA1', Status: 'Active' }] }, /'Order_Helper' has no agent user/],
    ['agent versions are unreadable', { bots: [{ ...BOT, BotUserId: null }], versions: new Error('INVALID_TYPE') }, /has no agent user/],
    ['agent versions come back empty', { bots: [{ ...BOT, BotUserId: null }], versions: [] }, /has no agent user/],
    ['the profile name check comes back empty', { sample: [] }, /profile names are hidden/],
    ["the audit user's permissions come back empty", { access: [] }, /own permissions/],
    ['an agent of an unknown type shows no user', { bots: [{ ...BOT, AgentType: 'SomethingNew', BotUserId: null }], versions: [{ BotDefinitionId: '0XxA1', Status: 'Inactive' }, { BotDefinitionId: '0XxA1', Status: 'Active' }] }, /has no agent user/],
    ['the profile lookup fails', { byProfile: new Error('timeout') }, /running_users/],
    ['agents are unreadable', { bots: new Error('INVALID_TYPE') }, /Agents could not be read/],
    ['the profile name check fails', { sample: new Error('timeout') }, /profile names are hidden/],
    ["the audit user's permissions can't be checked", { access: new Error('INVALID_TYPE') }, /own permissions/],
    ['no permissions are visible for the agent user', { byProfile: [AGENT] }, /No permissions were visible for agent user\(s\) agent1/],
    ['the audit user lacks View All Users', { access: [{ PermissionsViewSetup: true, PermissionsViewAllUsers: false }] }, /lacks View All Users/],
  ] as Array<[string, FakeOrg, RegExp]>) {
    it(`leaves the permissions audit incomplete when ${name}`, async () => {
      const report = await auditCrossAgentPermissions(orgWith(org));
      assert.equal(report.inspectedAnything, false);
      assert.ok(report.gaps.some((g) => reason.test(g.reason)), JSON.stringify(report.gaps));
    });
  }

  it("leaves the permissions audit incomplete when agent users' permission sets can't be read", async () => {
    const report = await auditCrossAgentPermissions(orgWith({ byProfile: [AGENT], assignments: new Error('no access') }));
    assert.equal(report.inspectedAnything, false);
  });

  it('is complete for an org that really has no agent users', async () => {
    const org = orgWith({ bots: [{ DeveloperName: 'Staff_Helper', AgentType: 'AgentforceEmployeeAgent', BotUserId: null }] });
    const report = await auditCrossAgentPermissions(org);
    assert.equal(report.inspectedAnything, true);
    assert.deepEqual(report.gaps, []);
  });

  it('ignores a draft agent that has no user yet', async () => {
    const report = await auditCrossAgentPermissions(orgWith({ bots: [{ ...BOT, BotUserId: null }], versions: [{ BotDefinitionId: '0XxA1', Status: 'Inactive' }] }));
    assert.equal(report.inspectedAnything, true);
    assert.deepEqual(report.gaps, []);
  });

  it('still checks agent users found by profile when agents are unreadable', async () => {
    const res = await findAgentUsers(orgWith({ byProfile: [AGENT], bots: new Error('INVALID_TYPE') }));
    assert.equal(res.users.length, 1);
    assert.equal(res.examined, true);
    assert.equal(res.gaps.length, 1);
  });

  it('skips deactivated agent users', async () => {
    const res = await findAgentUsers(orgWith({ bots: [BOT], byId: [{ ...AGENT, IsActive: false }] }));
    assert.deepEqual(res, { users: [], gaps: [], examined: true });
  });
});

const AGENT2 = { Id: '005A2', Username: 'agent2@sandbox.example.com', Name: 'Agent 2', IsActive: true };
const BOT2 = { ...BOT, Id: '0XxA2', DeveloperName: 'Returns_Helper', BotUserId: '005A2' };
const GRANT = { AssigneeId: '005A1', PermissionSetId: '0PS1', PermissionSet: { Label: 'Limited' } };
const UNSAFE_APEX = `public without sharing class Unsafe {
  @InvocableMethod
  public static List<String> run(List<String> ids) {
    delete [SELECT Id FROM Account WHERE Id IN :ids];
    return ids;
  }
}`;

interface GateRun {
  status: string;
  exitCode: number;
  printed: string;
  stderr: string;
  orgRow?: string;
}

/** Runs the real command against a fake org and a project with one Apex class. */
async function runGate(
  command: 'audit' | 'sweep',
  org: FakeOrg | undefined,
  options: { apex?: string; flags?: Record<string, unknown> } = {}
): Promise<GateRun> {
  const projectDir = fs.mkdtempSync(path.join(os.tmpdir(), 'agentsec-gate-'));
  const classes = path.join(projectDir, 'force-app', 'main', 'default', 'classes');
  fs.mkdirSync(classes, { recursive: true });
  fs.writeFileSync(path.join(classes, 'Sample.cls'), options.apex ?? 'public with sharing class Sample {}');
  const printed: string[] = [];
  const client = org && orgWith(org);
  const targetOrg = client && {
    getUsername: () => client.username,
    getConnection: () => ({
      query: async (soql: string) => ({ records: await client.query(soql), done: true }),
      tooling: { query: async () => ({ records: [], done: true }) },
      describe: async () => ({ fields: [] }),
    }),
  };
  const flags = {
    'target-org': targetOrg,
    'project-dir': projectDir,
    'fail-on': 'high',
    checks: 'all',
    format: 'table',
    ...options.flags,
  };
  const argv = [...(org ? ['-o', 'sandbox'] : []), ...Object.keys(options.flags ?? {}).map((f) => `--${f}`)];
  class OfflineSweep extends AgentsecSweep {
    protected override async parse(): Promise<never> { return { flags } as never; }
    public override log(message = ''): void { printed.push(message); }
    public override styledHeader(): void {}
    public override table(): void {}
  }
  class OfflineAudit extends AgentsecAudit {
    protected override async parse(): Promise<never> { return { flags } as never; }
    public override log(message = ''): void { printed.push(message); }
    public override styledHeader(): void {}
    public override table(): void {}
  }
  const stderr: string[] = [];
  const writeBefore = process.stderr.write;
  const exitCodeBefore = process.exitCode;
  process.stderr.write = ((chunk: string) => { stderr.push(String(chunk)); return true; }) as typeof process.stderr.write;
  process.exitCode = undefined;
  try {
    if (command === 'audit') {
      const result = await new OfflineAudit(argv, {} as never).run();
      return { status: result.summary.status, exitCode: Number(process.exitCode ?? 0), printed: printed.join('\n'), stderr: stderr.join('') };
    }
    const result = await new OfflineSweep(argv, {} as never).run();
    return {
      status: result.audit.summary.status,
      exitCode: Number(process.exitCode ?? 0),
      printed: printed.join('\n'),
      stderr: stderr.join(''),
      orgRow: result.heatmap.find((r) => r.scope.startsWith('org'))?.status,
    };
  } finally {
    process.exitCode = exitCodeBefore;
    process.stderr.write = writeBefore;
    fs.rmSync(projectDir, { recursive: true, force: true });
  }
}

for (const command of ['audit', 'sweep'] as const) {
  describe(`${command} when agent users could not be checked`, () => {
    for (const [name, org] of [
      ["the agent's user can't be read", { hideProfileNames: true, bots: [BOT] }],
      ["the agent user's permissions aren't visible", { byProfile: [AGENT], bots: [BOT] }],
      ["the agent user's permission sets can't be read", { byProfile: [AGENT], assignments: new Error('no access') }],
      ["the agent user's object permissions can't be read", { byProfile: [AGENT], assignments: [GRANT], unreadableObjectPerms: ['0PS1'] }],
    ] as Array<[string, FakeOrg]>) {
      it(`is incomplete and fails when ${name}`, async () => {
        const run = await runGate(command, org);
        assert.equal(run.status, 'INCOMPLETE');
        assert.equal(run.exitCode, 1);
        assert.match(run.printed, /could not check any agent user's permissions/);
        assert.match(run.printed, /Audit gaps:/);
        if (command === 'sweep') assert.equal(run.orgRow, 'INCOMPLETE');
      });
    }

    it('still reports FAIL when findings already fail the gate', async () => {
      const run = await runGate(command, { hideProfileNames: true, bots: [BOT] }, { apex: UNSAFE_APEX });
      assert.equal(run.status, 'FAIL');
      assert.equal(run.exitCode, 1);
      assert.match(run.printed, /could not check any agent user's permissions/);
    });

    for (const [name, org] of [
      ["another agent's user can't be read", { byProfile: [AGENT], bots: [BOT, BOT2], assignments: [GRANT] }],
      [
        "an earlier agent user's object permissions can't be read",
        {
          byProfile: [AGENT2, AGENT],
          assignments: [GRANT, { AssigneeId: '005A2', PermissionSetId: '0PS2', PermissionSet: { Label: 'Hidden' } }],
          unreadableObjectPerms: ['0PS2'],
        },
      ],
    ] as Array<[string, FakeOrg]>) {
      it(`only warns when one agent user was checked but ${name}`, async () => {
        const run = await runGate(command, org);
        assert.equal(run.status, 'PASS');
        assert.equal(run.exitCode, 0);
        assert.match(run.printed, /access was not checked/);
        assert.doesNotMatch(run.printed, /could not check any agent user/);
        const strict = await runGate(command, org, { flags: { 'fail-on-gaps': true } });
        assert.equal(strict.status, 'FAIL');
        assert.equal(strict.exitCode, 1);
      });
    }

    it('passes for an org that really has no agent users', async () => {
      const run = await runGate(command, {});
      assert.equal(run.status, 'PASS');
      assert.equal(run.exitCode, 0);
    });

    it('passes a scan of source code alone', async () => {
      const run = await runGate(command, undefined);
      assert.equal(run.status, 'PASS');
      assert.equal(run.exitCode, 0);
    });
  });
}

for (const [command, name, flags] of [
  ['audit', '--format sarif', { format: 'sarif' }],
  ['audit', '--format json', { format: 'json' }],
  ['audit', '--json', { json: true }],
  ['sweep', '--json', { json: true }],
] as Array<['audit' | 'sweep', string, Record<string, unknown>]>) {
  it(`${command} ${name} gives the reason on stderr and keeps stdout machine-readable`, async () => {
    for (const org of [
      { hideProfileNames: true, bots: [BOT] },
      { byProfile: [AGENT], bots: [BOT] },
      { byProfile: [AGENT], assignments: [GRANT], unreadableObjectPerms: ['0PS1'] },
      { byProfile: [AGENT], assignments: new Error("bad ID 0PS1 for agent1@sandbox.example.com") },
    ] as FakeOrg[]) {
      const run = await runGate(command, org, { flags });
      assert.equal(run.exitCode, 1);
      if (run.printed) JSON.parse(run.printed);
      // The whole of stderr is fixed text, so no username, ID, agent name or Salesforce error can be in it.
      assert.match(
        run.stderr,
        /^\[agentsec\] The org check could not check any agent user's permissions, so this run can't pass\. See the audit gaps for the access the audit user needs\. It usually needs View Setup and Configuration, View All Users and View All Profiles\. Org gaps: \d+, listed in the JSON output and in the results JSON that --output-dir writes, but not in SARIF\.\n$/
      );
      assert.doesNotMatch(run.stderr, /@|005A|0PS|Order_Helper/);
    }
    const ok = await runGate(command, { byProfile: [AGENT], assignments: [GRANT] }, { flags });
    assert.equal(ok.exitCode, 0);
    assert.doesNotMatch(ok.stderr, /could not check any agent user/);
  });
}

it('audit passes when the org check was not requested', async () => {
  const run = await runGate('audit', { hideProfileNames: true, bots: [BOT] }, { flags: { checks: 'apex' } });
  assert.equal(run.status, 'PASS');
  assert.equal(run.exitCode, 0);
});

it('permissions stays incomplete when only some agent users could be checked after a failed lookup', async () => {
  const report = await auditCrossAgentPermissions(orgWith({
    byProfile: [AGENT2, AGENT],
    assignments: [GRANT, { AssigneeId: '005A2', PermissionSetId: '0PS2' }],
    unreadableObjectPerms: ['0PS2'],
  }));
  assert.equal(report.inspectedAnything, false);
  assert.equal(report.noAgentUserChecked, false);
  assert.ok(report.gaps.some((g) => /could not be read for agent user\(s\) agent2@/.test(g.reason)));
});
