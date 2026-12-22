import fs from 'node:fs';
import type { AuditResult, Finding } from '../../types.js';
import { createPseudonymizer, sha256Hex } from '../privacy.js';
import { auditDigest, type AuditSourceMetadata, type DeploymentManifest } from './correlate.js';

type ReleaseAudit = AuditResult & { sourceMetadata?: AuditSourceMetadata };

export function attachAuditMetadata(
  audit: ReleaseAudit, bundles: Array<{ name: string; filePath: string }>, orgId: string,
  dataSpace: string, revision: string, suppressed: Finding[], pseudo = createPseudonymizer()
): void {
  if (pseudo.ephemeral || !revision.trim() || !dataSpace.trim() || !orgId || !bundles.length) {
    throw new Error('Release audits require a persistent monitor key, org, data space, revision and agent source.');
  }
  const bundleDigests: Record<string, string> = Object.create(null);
  for (const bundle of bundles) {
    if (Object.hasOwn(bundleDigests, bundle.name)) throw new Error('Ambiguous release bundle name.');
    bundleDigests[bundle.name] = 'sha256:' + sha256Hex(fs.readFileSync(bundle.filePath));
  }
  audit.sourceMetadata = {
    schemaVersion: '1.0', org: pseudo.pseudonymize('org', dataSpace, 'org', orgId),
    pseudonymKeyId: pseudo.keyId, dataSpace, sourceRevision: revision.trim(), bundleDigests,
    suppressed: suppressed.map(({ ruleId, agent, file, location, layer, severity, title }) =>
      ({ ruleId, agent, file, location, layer, severity, title })),
  };
  audit.sourceMetadata.auditDigest = auditDigest(audit);
}

/** Release facts come from the deployment process, independently of the audit. */
export function bindDeployment(audit: ReleaseAudit, facts: DeploymentManifest): DeploymentManifest {
  const m = audit.sourceMetadata;
  if (m?.schemaVersion !== '1.0' || !m.org || !m.pseudonymKeyId?.startsWith('env:') || !m.dataSpace ||
      !m.sourceRevision || m.auditDigest !== auditDigest(audit) || !facts.deployments.length) {
    throw new Error('Missing or inconsistent release audit metadata.');
  }
  return {
    schemaVersion: '1.0',
    deployments: facts.deployments.map((d) => {
      if (d.org !== m.org || d.sourceRevision !== m.sourceRevision || !d.bundleDigest ||
          d.bundleDigest !== m.bundleDigests?.[d.agent] || !d.actionComponentMap ||
          (d.pseudonymKeyId !== undefined && d.pseudonymKeyId !== m.pseudonymKeyId) ||
          (d.dataSpace !== undefined && d.dataSpace !== m.dataSpace) ||
          (d.auditDigest !== undefined && d.auditDigest !== m.auditDigest)) {
        throw new Error('Deployment facts do not match audited org, scope, revision or agent source.');
      }
      return { ...d, auditDigest: m.auditDigest, pseudonymKeyId: m.pseudonymKeyId, dataSpace: m.dataSpace };
    }),
  };
}
