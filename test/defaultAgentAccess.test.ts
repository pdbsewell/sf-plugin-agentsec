import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';

const DATA_CLOUD_USER = { Label: 'Data Cloud User', Name: 'GenieUserEnhancedSecurity', IsCustom: false };
const AGENT_PROFILE = { Label: '00eA', Name: 'X00eA', IsCustom: false, ProfileId: '00eA' };
const LOGIN_RECORDS = {
  SobjectType: 'UserExternalCredential',
  PermissionsCreate: true,
  PermissionsEdit: true,
  PermissionsDelete: true,
  PermissionsViewAllRecords: true,
};

/** Returns only the PermissionSet fields a query asks for, as Salesforce does. */
function selected(soql: string, prefix: string, source: SoqlRecord): SoqlRecord {
  return Object.fromEntries(Object.entries(source).filter(([field]) => soql.includes(`${prefix}.${field}`)));
}

async function audit(org: { assigned?: SoqlRecord[]; grants?: SoqlRecord[]; profileName?: string | null }) {
  const client: OrgClient = {
    username: 'readonly@sandbox.example.com',
    async query(soql: string) {
      if (soql.includes("Profile.Name = 'Einstein Agent User'")) {
        const name = org.profileName === undefined ? 'Einstein Agent User' : org.profileName;
        return [{ Id: '005A1', Username: 'agent@sandbox.example.com', ProfileId: '00eA', Profile: name ? { Name: name } : null }];
      }
      if (soql.includes('FROM PermissionSetAssignment WHERE AssigneeId IN')) {
        return (org.assigned ?? [{ Label: 'Any' }]).map((ps, i) => ({
          AssigneeId: '005A1',
          PermissionSetId: `0PS${i}`,
          PermissionSet: selected(soql, 'PermissionSet', ps),
        }));
      }
      if (soql.includes('FROM ObjectPermissions')) {
        return (org.grants ?? []).map((g) => ({
          ...g,
          ...(g.Parent ? { Parent: selected(soql, 'Parent', g.Parent as SoqlRecord) } : {}),
        }));
      }
      return [];
    },
    async toolingQuery() { return []; },
    async describeFields() { return new Set(['PermissionsViewSetup']); },
    async safeQuery() { return { records: [] }; },
  };
  const { findings } = await auditOrgPosture(client);
  return findings.filter((f) => f.ruleId.startsWith('ORG-A'));
}

describe("access that comes only from Salesforce's defaults", () => {
  it('is medium, and says where it comes from', async () => {
    const [finding] = await audit({ grants: [{ ...LOGIN_RECORDS, Parent: DATA_CLOUD_USER }] });
    assert.equal(finding.severity, 'medium');
    assert.match(finding.evidence, /Salesforce gives agent users by default/);
    assert.equal(finding.metadata?.salesforceDefault, true);
  });

  it('is medium for a standard object on the standard agent profile', async () => {
    const [finding] = await audit({ grants: [{ ...LOGIN_RECORDS, PermissionsModifyAllRecords: true, Parent: AGENT_PROFILE }] });
    assert.equal(finding.severity, 'medium');
    assert.match(finding.remediation ?? '', /standard Einstein Agent User profile/);
    assert.doesNotMatch(finding.remediation ?? '', /replace the standard permission set/);
  });

  it('is medium for system permissions too', async () => {
    const findings = await audit({
      assigned: [{ ...DATA_CLOUD_USER, PermissionsViewSetup: true, PermissionsAuthorApex: true }],
    });
    assert.deepEqual(findings.map((f) => `${f.ruleId} ${f.severity}`), ['ORG-A1 medium', 'ORG-A3 medium']);
  });

  it('does not lower the same access when the org granted it as well', async () => {
    const findings = await audit({
      grants: [
        { ...LOGIN_RECORDS, Parent: DATA_CLOUD_USER },
        { ...LOGIN_RECORDS, Parent: { Label: 'Ours', Name: 'Ours', IsCustom: true } },
      ],
    });
    assert.deepEqual(findings.map((f) => f.severity), ['medium', 'high']);
  });
});

describe('access that keeps its full rating', () => {
  const cases: Array<[string, SoqlRecord, string | null | undefined, string?]> = [
    ["the org's own permission set", { Label: 'Ours', Name: 'Ours', IsCustom: true }, undefined],
    ["an org's permission set with a Salesforce name", { ...DATA_CLOUD_USER, IsCustom: true }, undefined],
    ['a permission set whose origin is unknown', { Label: 'Data Cloud User', Name: 'GenieUserEnhancedSecurity' }, undefined],
    ['a Salesforce permission set that agents do not get by default', { Label: 'Admin', Name: 'CDPAdmin', IsCustom: false }, undefined],
    ['a standard profile that is not the agent one', AGENT_PROFILE, 'System Administrator'],
    ['a profile whose name is hidden', AGENT_PROFILE, null],
    ['a custom object on the standard agent profile', AGENT_PROFILE, undefined, 'Invoice__c'],
  ];
  for (const [name, parent, profileName, object] of cases) {
    it(name, async () => {
      const [finding] = await audit({
        profileName,
        grants: [{ ...LOGIN_RECORDS, ...(object ? { SobjectType: object } : {}), Parent: parent }],
      });
      assert.equal(finding.severity, 'high');
      assert.doesNotMatch(finding.evidence, /by default/);
    });
  }

  for (const object of ['Invoice__c', 'Knowledge__kav', 'Orders__dlm']) {
    for (const parent of [DATA_CLOUD_USER, AGENT_PROFILE]) {
      it(`${object} through ${parent.Label}`, async () => {
        const [finding] = await audit({
          grants: [{ ...LOGIN_RECORDS, SobjectType: object, PermissionsModifyAllRecords: true, Parent: parent }],
        });
        assert.equal(finding.severity, 'critical');
        assert.equal(finding.metadata?.salesforceDefault, undefined);
      });
    }
  }

  it('critical system permissions from a Salesforce admin permission set or an unknown one', async () => {
    const findings = await audit({
      assigned: [
        { Label: 'Admin', Name: 'CDPAdmin', IsCustom: false, PermissionsModifyAllData: true },
        { Label: 'Data Cloud User', Name: 'GenieUserEnhancedSecurity', PermissionsModifyAllData: true },
      ],
    });
    assert.deepEqual(findings.map((f) => f.severity), ['critical', 'critical']);
  });
});
