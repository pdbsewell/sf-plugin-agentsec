import fs from 'node:fs';
import { attachAuditMetadata } from '../../monitor/correlation/binding.js';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import yaml from 'js-yaml';
import { auditApprovalChecks } from '../../auditors/approvalChecks.js';
import { auditChannelInventory } from '../../auditors/channelInventory.js';
import { auditCustomerText } from '../../auditors/customerText.js';
import { auditCrossAgentPermissions } from '../../auditors/crossAgentPermissions.js';
import {
  auditDataCloudAdminPermissions,
  auditDataSpaceBoundaries,
  DataCloudAdminCapability,
} from '../../auditors/dataCloudAccess.js';
import { auditFlowAccessInDir } from '../../auditors/flowAccess.js';
import { checkFsm } from '../../auditors/fsmChecker.js';
import { auditOrgPosture } from '../../auditors/orgPosture.js';
import { auditSensitiveFieldAccess } from '../../auditors/sensitiveFieldAccess.js';
import { auditAgentScriptFile } from '../../auditors/staticAgentScript.js';
import { auditApexAndFlowsInDir } from '../../auditors/staticApex.js';
import { analyzeTaint, loadApexForTaint } from '../../auditors/taintAnalyzer.js';
import { findAgentFile, findAllAgentFilesWithSkipped } from '../../core/agentProfile.js';
import { parseProgram, ProgramModel } from '../../core/agentProgram.js';
import { loadTextSources, TextSources } from '../../core/textSources.js';
import { warnNoAgentUserChecked } from '../../core/agentUsers.js';
import { buildAgentSecurityContext } from '../../core/agentSecurityContext.js';
import {
  projectDirFlag,
  remediationPromptFlag,
  riskReportFlag,
  usageError,
  writeMarkdownOutput,
} from '../../core/cliFlags.js';
import { applyConfigFilters, emitConfigWarnings, loadProjectConfig } from '../../core/config.js';
import { toAuditRemediationPrompt } from '../../formatters/remediationPrompt.js';
import { toPlainEnglishRiskReport } from '../../formatters/riskExplanation.js';
import { toSarif } from '../../formatters/sarif.js';
import { SfOrgClient } from '../../salesforce/orgClient.js';
import {
  AuditGap,
  AuditLayer,
  AuditResult,
  DynPayload,
  Finding,
  NO_AGENT_USER_CHECKED_MESSAGE,
  Severity,
  summarizeFindings,
} from '../../types.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.audit');

const ALL_LAYERS: readonly AuditLayer[] = ['agent', 'apex', 'taint', 'fsm', 'org', 'channels'];

function parseLayers(raw: string): AuditLayer[] {
  const parts = raw
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0 || parts.includes('all')) return [...ALL_LAYERS];
  const valid = new Set<string>(ALL_LAYERS);
  const out: AuditLayer[] = [];
  for (const p of parts) {
    if (!valid.has(p)) {
      throw usageError(
        `Unknown audit check layer '${p}'. Valid layers: ${ALL_LAYERS.join(', ')}, all`,
        'InvalidChecksLayer'
      );
    }
    if (!out.includes(p as AuditLayer)) out.push(p as AuditLayer);
  }
  return out;
}

interface ResolvedBundle {
  name: string;
  filePath: string;
  model: ProgramModel;
}

export default class AgentsecAudit extends SfCommand<AuditResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.optionalOrg(),
    'source-revision': Flags.string({ summary: 'Release revision to bind to the audit for monitor correlation.' }),
    dataspace: Flags.string({ summary: 'Monitor data space used for the audit identity.', default: 'default' }),
    'authoring-bundle': Flags.string({
      multiple: true,
      summary: messages.getMessage('flags.authoring-bundle.summary'),
    }),
    'agent-file': Flags.file({
      exists: true,
      multiple: true,
      summary: messages.getMessage('flags.agent-file.summary'),
    }),
    'all-bundles': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.all-bundles.summary'),
    }),
    'all-versions': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.all-versions.summary'),
    }),
    'include-tests': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.include-tests.summary'),
    }),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    'apex-dir': Flags.directory({
      summary: messages.getMessage('flags.apex-dir.summary'),
    }),
    checks: Flags.string({
      default: 'all',
      summary: messages.getMessage('flags.checks.summary'),
    }),
    'fail-on': Flags.option({
      options: ['critical', 'high', 'medium', 'low', 'info'] as const,
      default: 'high',
      summary: messages.getMessage('flags.fail-on.summary'),
    })(),
    'fail-on-gaps': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.fail-on-gaps.summary'),
    }),
    format: Flags.option({
      options: ['table', 'json', 'sarif'] as const,
      default: 'table',
      summary: messages.getMessage('flags.format.summary'),
    })(),
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    'emit-dyn-payloads': Flags.string({
      summary: messages.getMessage('flags.emit-dyn-payloads.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    'remediation-prompt': remediationPromptFlag(
      messages.getMessage('flags.remediation-prompt.summary')
    ),
  };

  public async run(): Promise<AuditResult> {
    const { flags } = await this.parse(AgentsecAudit);
    const projectDir = path.resolve(flags['project-dir']);
    const apexDir = path.resolve(flags['apex-dir'] ?? projectDir);
    const { config: projectCfg, warnings: configWarnings } = loadProjectConfig(projectDir, flags.config);
    emitConfigWarnings(configWarnings, this.jsonEnabled());
    const hasArg = (name: string): boolean =>
      this.argv.some((a) => a === `--${name}` || a.startsWith(`--${name}=`));

    const failOn = (hasArg('fail-on') ? flags['fail-on'] : (projectCfg.failOn ?? flags['fail-on'])) as Severity;
    const failOnGaps = hasArg('fail-on-gaps') ? flags['fail-on-gaps'] : (projectCfg.failOnGaps ?? false);
    const includeTests = hasArg('include-tests') ? flags['include-tests'] : (projectCfg.includeTests ?? false);
    const allVersions = hasArg('all-versions') ? flags['all-versions'] : (projectCfg.allVersions ?? false);
    const requestedLayers = parseLayers(flags.checks);
    const explicitOrgFlag = this.argv.some(
      (a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org=')
    );

    // Interactive TTY progress indicator only — completely silent in CI, --json, or piped SARIF/JSON
    const showProgress =
      !this.jsonEnabled() &&
      flags.format === 'table' &&
      Boolean(process.stderr.isTTY) &&
      !process.env.CI;
    const setProgress = (status: string): void => {
      if (showProgress) this.spinner.status = status;
    };

    const findings: Finding[] = [];
    const suppressed: Finding[] = [];
    const gaps: AuditGap[] = [];
    const dynPayloads: DynPayload[] = [];
    const checksRun: AuditLayer[] = [];

    let bundles: ResolvedBundle[] = [];
    let targetNames: string[] = [];
    let skippedBundles: string[] = [];
    let targetSummary = path.basename(projectDir);
    let orgUsername: string | undefined;
    let orgSource: 'flag' | 'default' | undefined;
    let inlineSuppressedCount = 0;
    let inspectedAnything = false;
    let noAgentUserChecked = false;

    if (showProgress) {
      this.spinner.start('Agentforce Security Audit', 'Discovering agent bundles...');
    }

    try {
      const explicitBundles = flags['authoring-bundle'] ?? [];
      const explicitFiles = flags['agent-file'] ?? [];
      const discoveredPaths = new Set<string>();

      for (const filePath of explicitFiles) {
        discoveredPaths.add(path.resolve(filePath));
      }
      for (const bundle of explicitBundles) {
        const found = findAgentFile(projectDir, bundle);
        if (found) {
          discoveredPaths.add(path.resolve(found));
        } else {
          throw usageError(
            `Authoring bundle '${bundle}' not found under ${projectDir}`,
            'BundleNotFound'
          );
        }
      }
      if (flags['all-bundles'] || (explicitBundles.length === 0 && explicitFiles.length === 0)) {
        const disc = findAllAgentFilesWithSkipped(projectDir, { allVersions });
        for (const filePath of disc.files) {
          discoveredPaths.add(path.resolve(filePath));
        }
        skippedBundles = disc.skipped.map((p) => path.basename(p, '.agent'));
      }

      setProgress(`Parsing ${discoveredPaths.size} agent bundle(s)...`);
      bundles = [...discoveredPaths].sort().map((filePath) => {
        const name = path.basename(filePath, '.agent');
        const model = parseProgram(filePath);
        if (model.parseGaps.length > 0) {
          gaps.push({
            layer: 'agent',
            reason: `[${name}] ${model.parseGaps.length} unparsed AgentScript construct(s)`,
            detail: model.parseGaps
              .slice(0, 5)
              .map((g) => `L${g.line}: ${g.text}`)
              .join('; '),
          });
        }
        return { name, filePath, model };
      });

      targetNames = bundles.map((b) => b.name);
      targetSummary =
        targetNames.length === 0
          ? path.basename(projectDir)
          : targetNames.length === 1
            ? targetNames[0]
            : `${targetNames.length} bundles (${targetNames.join(', ')})`;

      // 1. Static AgentScript literals (per bundle)
      if (requestedLayers.includes('agent')) {
        checksRun.push('agent');
        setProgress(`Auditing AgentScript literals (${bundles.length} bundle(s))...`);
        if (bundles.length > 0) {
          for (const b of bundles) {
            if (Object.keys(b.model.subagents).length > 0 || Object.keys(b.model.actions).length > 0) {
              inspectedAnything = true;
            }
            for (const pg of b.model.parseGaps) {
              gaps.push({
                layer: 'agent',
                reason: `AgentScript parse gap in ${b.name} (line ${pg.line}): ${pg.why}`,
                detail: pg.text,
              });
            }
            const res = auditAgentScriptFile(b.filePath, b.model);
            findings.push(...res.findings.map((f) => ({ ...f, agent: b.name })));
          }
        } else {
          gaps.push({
            layer: 'agent',
            reason: `No .agent files found under ${projectDir} (retrieve AiAuthoringBundle or pass --agent-file)`,
          });
        }
      }

      // 2. Static Apex & Flow scan (once across apexDir)
      if (requestedLayers.includes('apex')) {
        checksRun.push('apex');
        setProgress('Scanning Apex classes & Flows...');
        const res = auditApexAndFlowsInDir(apexDir, { includeTests, onSuppressed: (f) => suppressed.push(f) });
        const flowAccess = auditFlowAccessInDir(apexDir);
        findings.push(...res.findings, ...flowAccess.findings);
        gaps.push(...flowAccess.gaps);
        dynPayloads.push(...res.dynPayloads);
        inlineSuppressedCount += res.suppressedCount;
        if (res.classesScanned > 0 || res.flowsScanned > 0) {
          inspectedAnything = true;
        } else {
          gaps.push({
            layer: 'apex',
            reason: `No .cls or .flow-meta.xml files found under ${apexDir}`,
          });
        }
      }

      // 3. Cross-layer Taint analysis (per bundle, Apex parsed once)
      if (requestedLayers.includes('taint')) {
        checksRun.push('taint');
        setProgress('Running cross-layer taint analysis...');
        if (bundles.length > 0) {
          inspectedAnything = true;
          const apexMap = loadApexForTaint(apexDir);
          const textSources = new TextSources(loadTextSources(apexDir));
          for (const b of bundles) {
            const res = analyzeTaint(b.model, apexMap);
            const text = auditCustomerText(b.model, textSources, res.edges);
            const approvals = auditApprovalChecks(b.model, textSources);
            findings.push(...[...res.findings, ...text.findings, ...approvals.findings].map((f) => ({ ...f, agent: b.name })));
            gaps.push(...res.gaps, ...text.gaps, ...approvals.gaps);
          }
        } else {
          gaps.push({
            layer: 'taint',
            reason: 'Taint analysis requires at least one .agent file',
          });
        }
      }

      // 4. FSM gate-reset / TOCTOU checker (per bundle)
      if (requestedLayers.includes('fsm')) {
        checksRun.push('fsm');
        setProgress('Checking FSM gate-reset & TOCTOU invariants...');
        if (bundles.length > 0) {
          inspectedAnything = true;
          for (const b of bundles) {
            const fsmFindings = checkFsm(b.model);
            findings.push(...fsmFindings.map((f) => ({ ...f, agent: b.name })));
          }
        } else {
          gaps.push({
            layer: 'fsm',
            reason: 'FSM checking requires at least one .agent file',
          });
        }
      }

      // Build OrgClient if an explicit --target-org or configured default org resolved
      const org = flags['target-org'];
      let orgClient: SfOrgClient | undefined;
      if (org) {
        const conn = org.getConnection();
        orgUsername = org.getUsername() ?? 'unknown';
        orgSource = explicitOrgFlag ? 'flag' : 'default';
        orgClient = new SfOrgClient(conn, orgUsername);
        if (orgSource === 'default' && (requestedLayers.includes('org') || requestedLayers.includes('channels'))) {
          process.stderr.write(
            `[agentsec] Using default org '${orgUsername}' (pass -o <org> to choose explicitly, or --checks agent,apex,taint,fsm to run offline).\n`
          );
        }
      }

      // 5. Org posture & cross-agent permission overlap audit (once per org)
      if (requestedLayers.includes('org')) {
        if (orgClient) {
          checksRun.push('org');
          setProgress(`Querying live org posture & permissions (${orgClient.username})...`);
          const secCtx = await buildAgentSecurityContext(orgClient);
          const agentSec = projectCfg.agentSecurity;
          const res = await auditOrgPosture(orgClient);
          const xa = await auditCrossAgentPermissions(orgClient);
          if (xa.inspectedAnything) inspectedAnything = true;
          noAgentUserChecked = xa.noAgentUserChecked;
          const dc = await auditDataCloudAdminPermissions(orgClient, {
            context: secCtx,
            allowedAdminCapabilities: agentSec?.allowedAdminCapabilities as
              | DataCloudAdminCapability[]
              | undefined,
          });
          const ds = await auditDataSpaceBoundaries(orgClient, {
            context: secCtx,
            allowedDataSpaces: agentSec?.allowedDataSpaces,
          });
          const sfa = await auditSensitiveFieldAccess(orgClient, {
            context: secCtx,
            sensitiveClassifications: agentSec?.sensitiveClassifications,
            allowedSensitiveFields: agentSec?.allowedSensitiveFields,
          });
          findings.push(
            ...res.findings,
            ...xa.findings,
            ...dc.findings,
            ...ds.findings,
            ...sfa.findings
          );
          const seenOrgGaps = new Set<string>();
          for (const g of [...res.gaps, ...xa.gaps, ...dc.gaps, ...ds.gaps, ...sfa.gaps]) {
            const gKey = `${g.layer}:${g.reason}:${g.detail ?? ''}`;
            if (!seenOrgGaps.has(gKey)) {
              seenOrgGaps.add(gKey);
              gaps.push(g);
            }
          }
        } else {
          gaps.push({
            layer: 'org',
            reason: 'Org posture audit skipped (no --target-org or default org configured)',
          });
        }
      }

      // 6. Channel inventory audit (local metadata + live SOQL if orgClient present)
      if (requestedLayers.includes('channels')) {
        checksRun.push('channels');
        setProgress('Inspecting channel inventory...');
        const res = await auditChannelInventory(projectDir, targetNames, orgClient, {
          agentModels: bundles.map((b) => ({ name: b.name, model: b.model })),
          publicActions: projectCfg.agentSecurity?.publicActions,
        });
        if (res.channels.length > 0 || res.embeddedConfigs.length > 0 || res.localInvocations.length > 0) {
          inspectedAnything = true;
        }
        findings.push(...res.findings);
        gaps.push(...res.gaps);
      }
    } finally {
      if (showProgress) this.spinner.stop('done');
    }

    // Deduplicate identical audit gaps (e.g. multiple bundles referencing the same missing Apex class)
    const dedupedGaps: AuditGap[] = [];
    const seenGapKeys = new Set<string>();
    for (const g of gaps) {
      const key = `${g.layer}|${g.reason}|${g.detail ?? ''}`;
      if (!seenGapKeys.has(key)) {
        seenGapKeys.add(key);
        dedupedGaps.push(g);
      }
    }

    const filtered = applyConfigFilters(findings, projectCfg, projectDir);
    const activeFindings = filtered.findings;
    const totalSuppressed = filtered.suppressedCount + inlineSuppressedCount;
    const summary = summarizeFindings(activeFindings, dedupedGaps, failOn, {
      failOnGaps,
      inspectedAnything,
      noAgentUserChecked,
      suppressed: totalSuppressed,
    });
    const result: AuditResult = {
      target: targetSummary,
      targets: targetNames,
      ...(skippedBundles.length > 0 ? { skippedBundles } : {}),
      ...(orgUsername ? { org: orgUsername, orgSource } : {}),
      timestamp: new Date().toISOString(),
      checksRun,
      findings: activeFindings,
      gaps: dedupedGaps,
      dynPayloads,
      summary,
    };

    if (flags['source-revision']) {
      if (!explicitOrgFlag || !flags['target-org']) throw usageError('Release audits require an explicit org.', 'MissingReleaseOrg');
      const retained = new Set(activeFindings);
      attachAuditMetadata(result, bundles, flags['target-org'].getOrgId(), flags.dataspace,
        flags['source-revision'], suppressed.concat(findings.filter((f) => !retained.has(f))));
    }

    // Persist artifacts if --output-dir is specified
    if (flags['output-dir']) {
      const outDir = path.resolve(flags['output-dir']);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'audit_results.json'), JSON.stringify(result, null, 2));
      fs.writeFileSync(
        path.join(outDir, 'audit.sarif'),
        JSON.stringify(toSarif(result, projectDir), null, 2)
      );
    }

    // Emit dynamic payloads YAML if requested
    if (flags['emit-dyn-payloads']) {
      const dynPath = path.resolve(flags['emit-dyn-payloads']);
      fs.mkdirSync(path.dirname(dynPath), { recursive: true });
      const doc = {
        schema_version: '1.0',
        category: 'dynamic_static_apex',
        tests: dynPayloads,
      };
      fs.writeFileSync(dynPath, yaml.dump(doc, { lineWidth: 1000, noRefs: true }));
    }

    // Emit opt-in plain-English risk report and/or coding-agent remediation prompt
    const riskReportPath = flags['risk-report']
      ? writeMarkdownOutput(flags['risk-report'], toPlainEnglishRiskReport(result, projectDir))
      : undefined;
    const remediationPromptPath = flags['remediation-prompt']
      ? writeMarkdownOutput(
          flags['remediation-prompt'],
          toAuditRemediationPrompt(result, { projectDir })
        )
      : undefined;

    if (riskReportPath) result.riskReportPath = riskReportPath;
    if (remediationPromptPath) result.remediationPromptPath = remediationPromptPath;

    if (noAgentUserChecked && (this.jsonEnabled() || flags.format !== 'table')) warnNoAgentUserChecked(dedupedGaps);

    // Render output (when not in --json mode)
    if (!this.jsonEnabled()) {
      if (flags.format === 'sarif') {
        this.log(JSON.stringify(toSarif(result, projectDir), null, 2));
      } else if (flags.format === 'json') {
        this.log(JSON.stringify(result, null, 2));
      } else {
        this.styledHeader(`Agentforce Security Audit: ${targetSummary}`);
        if (activeFindings.length === 0) {
          this.log('No findings detected.');
        } else {
          const formatTableLocation = (rawLoc: string): string => {
            if (rawLoc.startsWith('org:')) {
              const slashIdx = rawLoc.indexOf('/');
              const colonIdx = rawLoc.indexOf(':', 4);
              const splitIdx =
                slashIdx > 0 && colonIdx > 0
                  ? Math.min(slashIdx, colonIdx)
                  : Math.max(slashIdx, colonIdx);
              return splitIdx > 0 ? `org/${rawLoc.slice(splitIdx + 1)}` : rawLoc;
            }
            const prefix = projectDir.endsWith(path.sep) ? projectDir : `${projectDir}${path.sep}`;
            let rel = rawLoc.startsWith(prefix) ? rawLoc.slice(prefix.length) : rawLoc;
            const bundleMatch = /(?:^|\/)aiAuthoringBundles\/[^/]+\/([^/]+)$/.exec(rel);
            if (bundleMatch) rel = bundleMatch[1];
            return rel;
          };

          const showAgentCol = bundles.length > 1;
          type TableCol = 'Rule' | 'Severity' | 'Layer' | 'Agent' | 'Location' | 'Finding';
          const columns: TableCol[] = showAgentCol
            ? ['Rule', 'Severity', 'Layer', 'Agent', 'Location', 'Finding']
            : ['Rule', 'Severity', 'Layer', 'Location', 'Finding'];
          this.table({
            data: activeFindings.map((f) => ({
              Rule: f.ruleId,
              Severity: f.severity.toUpperCase(),
              Layer: f.layer,
              ...(showAgentCol ? { Agent: f.agent ?? '-' } : {}),
              Location: formatTableLocation(f.location),
              Finding: f.title,
            })),
            columns,
          });
        }
        this.log('');
        this.log(
          `Summary: ${summary.total} finding(s) ` +
            `(critical=${summary.bySeverity.critical}, high=${summary.bySeverity.high}, ` +
            `medium=${summary.bySeverity.medium}, low=${summary.bySeverity.low}) | ` +
            `bundles=${bundles.length} | gaps=${summary.gaps}` +
            (totalSuppressed > 0 ? ` | suppressed=${totalSuppressed}` : '') +
            ` | gate=${summary.status} (fail-on=${failOn})`
        );
        if (noAgentUserChecked) this.log(NO_AGENT_USER_CHECKED_MESSAGE);
        if (riskReportPath) {
          this.log(`Plain-English risk report written to: ${riskReportPath}`);
        }
        if (remediationPromptPath) {
          this.log(`Coding-agent remediation prompt written to: ${remediationPromptPath}`);
        }
        if (skippedBundles.length > 0) {
          this.log(
            `Skipped ${skippedBundles.length} older versioned bundle(s): ${skippedBundles.slice(0, 6).join(', ')}${
              skippedBundles.length > 6 ? '…' : ''
            } (use --all-versions to include)`
          );
        }
        if (dedupedGaps.length > 0) {
          this.log('Audit gaps:');
          for (const g of dedupedGaps) {
            this.log(`  - [${g.layer}] ${g.reason}${g.detail ? `: ${g.detail}` : ''}`);
          }
        }
      }
    }

    if (!summary.passedGate) {
      process.exitCode = 1;
    }

    return result;
  }
}
