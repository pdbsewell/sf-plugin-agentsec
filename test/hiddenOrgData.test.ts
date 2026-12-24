import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { auditOrgPosture } from '../lib/auditors/orgPosture.js';
import { auditSensitiveFieldAccess } from '../lib/auditors/sensitiveFieldAccess.js';
import { buildAgentSecurityContext } from '../lib/core/agentSecurityContext.js';
import type { OrgClient, SoqlRecord } from '../lib/salesforce/orgClient.js';

function clientFor(query: (soql: string) => SoqlRecord[]): OrgClient {
  return {
    username: 'readonly@sandbox.example.com',
    async query(soql: string) { return query(soql); },
    async toolingQuery() { return []; },
    async describeFields() { return new Set(['AssigneeId', 'PermissionSetId', 'IsActive', 'Type']); },
    async safeQuery() { return { records: [] }; },
  };
}

const SITES = [
  { MasterLabel: 'Help', SiteType: 'ChatterNetwork' },
  { MasterLabel: 'Partners', SiteType: 'ChatterNetwork' },
];

describe('ORG-B1 when Experience Cloud sites are hidden from the audit user', () => {
  const posture = (networks: () => SoqlRecord[], sites: () => SoqlRecord[]) =>
    auditOrgPosture(
      clientFor((soql) => {
        if (soql.includes('FROM Network')) return networks();
        if (soql.includes('FROM Site')) {
          // ChatterNetworkPicasso companions must not be counted as extra sites.
          assert.match(soql, /SiteType = 'ChatterNetwork'/);
          return sites();
        }
        return [];
      })
    );
  const b1Gaps = (res: Awaited<ReturnType<typeof auditOrgPosture>>) =>
    res.gaps.filter((g) => g.reason.startsWith('ORG-B1'));

  it('records a gap when Network returns nothing but sites exist', async () => {
    const gaps = b1Gaps(await posture(() => [], () => SITES));
    assert.equal(gaps.length, 1);
    assert.match(gaps[0].reason, /2 of 2 Experience Cloud site/);
  });

  it('records a gap when only some sites are visible, and still reports the visible one', async () => {
    const res = await posture(() => [{ Id: '1', Name: 'Help', Status: 'Live' }], () => SITES);
    assert.match(b1Gaps(res)[0].reason, /1 of 2 Experience Cloud site/);
    assert.equal(res.findings.filter((f) => f.ruleId === 'ORG-B1').length, 1);
  });

  it('records no gap when every site is visible or the org has none', async () => {
    const all = await posture(
      () => SITES.map((s, i) => ({ Id: String(i), Name: s.MasterLabel, Status: 'Live' })),
      () => SITES
    );
    assert.deepEqual(b1Gaps(all), []);
    assert.deepEqual(b1Gaps(await posture(() => [], () => [])), []);
  });

  it('records a gap when the site list cannot be read to confirm the result', async () => {
    const res = await posture(() => [], () => { throw new Error('INVALID_TYPE'); });
    assert.ok(b1Gaps(res).some((g) => /could not confirm/.test(g.reason)));
  });

  it('does not add a second gap when Network itself cannot be read', async () => {
    const res = await posture(() => { throw new Error('INVALID_TYPE'); }, () => SITES);
    assert.deepEqual(b1Gaps(res), []);
    assert.ok(res.gaps.some((g) => g.reason === 'SOQL failed (networks)'));
  });
});

describe('ORG-A4 when field definitions are hidden from the audit user', () => {
  const fields = (fieldDefinition: (soql: string) => SoqlRecord[]) => {
    const client = clientFor((soql) => {
      if (soql.includes('FROM FieldDefinition')) return fieldDefinition(soql);
      if (soql.includes("Profile.Name = 'Einstein Agent User'") && soql.includes('FROM User')) {
        return [{ Id: '005A1', Username: 'agent@sandbox.example.com', Name: 'Agent', ProfileId: '00eA1' }];
      }
      if (soql.includes('FROM PermissionSetAssignment')) {
        return [{ AssigneeId: '005A1', PermissionSetId: '0PS1', IsActive: true }];
      }
      if (soql.includes('FROM PermissionSet WHERE Id IN')) {
        return [{ Id: '0PS1', Name: 'PS1', Label: 'Agent PS 1', Type: 'Regular' }];
      }
      if (soql.includes('FROM ObjectPermissions')) {
        return ['Contact', 'Account'].map((o) => ({ ParentId: '0PS1', SobjectType: o, PermissionsRead: true }));
      }
      if (soql.includes('FROM FieldPermissions')) {
        return ['Contact.SSN__c', 'Contact.Phone', 'Account.TaxId__c'].map((f) => ({
          ParentId: '0PS1', SobjectType: f.split('.')[0], Field: f, PermissionsRead: true,
        }));
      }
      return [];
    });
    return buildAgentSecurityContext(client).then((context) => auditSensitiveFieldAccess(client, { context }));
  };
  const reasons = (res: Awaited<ReturnType<typeof fields>>) =>
    res.gaps.map((g) => g.reason).filter((r) => r.startsWith('ORG-A4'));

  it('reports hidden fields separately from unclassified ones', async () => {
    const res = await fields((soql) => (soql.includes("'Contact'") ? [{ QualifiedApiName: 'Phone' }] : []));
    const hidden = res.gaps.find((g) => /not visible to the audit user/.test(g.reason));
    assert.match(hidden?.reason ?? '', /2 accessible field\(s\) on 2 object\(s\)/);
    assert.match(hidden?.detail ?? '', /Account\.TaxId__c, Contact\.SSN__c/);
    const unclassified = res.gaps.find((g) => /no Salesforce Data Classification/.test(g.reason));
    assert.match(unclassified?.reason ?? '', /ORG-A4: 1 accessible/);
    assert.equal(unclassified?.detail, 'Contact.Phone');
  });

  it('does not call fields unclassified when the definition query failed', async () => {
    const res = await fields(() => { throw new Error('denied'); });
    assert.ok(reasons(res).every((r) => /could not read FieldDefinition/.test(r)));
    assert.equal(reasons(res).length, 2);
  });
});
