import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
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
import { findAllAgentFilesWithSkipped } from '../../core/agentProfile.js';
import { parseProgram } from '../../core/agentProgram.js';
import { loadTextSources, TextSources } from '../../core/textSources.js';
import { warnNoAgentUserChecked } from '../../core/agentUsers.js';
import { buildAgentSecurityContext } from '../../core/agentSecurityContext.js';
import {
  projectDirFlag,
  remediationPromptFlag,
  riskReportFlag,
  writeMarkdownOutput,
} from '../../core/cliFlags.js';
import { applyConfigFilters, emitConfigWarnings, loadProjectConfig } from '../../core/config.js';
import { formatSafeOrgFlag, toAuditRemediationPrompt } from '../../formatters/remediationPrompt.js';
import { toPlainEnglishRiskReport } from '../../formatters/riskExplanation.js';
import { toSarif } from '../../formatters/sarif.js';
import { SfOrgClient } from '../../salesforce/orgClient.js';
import {
  AuditGap,
  AuditResult,
  Finding,
  NO_AGENT_USER_CHECKED_MESSAGE,
  Severity,
  summarizeFindings,
} from '../../types.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.sweep');

export interface HeatmapRow {
  scope: string;
  critical: number;
  high: number;
  medium: number;
  low: number;
  total: number;
  status: 'PASS' | 'FAIL' | 'INCOMPLETE';
}

export interface SweepResult {
  projectDir: string;
  org?: string;
  timestamp: string;
  heatmap: HeatmapRow[];
  audit: AuditResult;
  riskReportPath?: string;
  remediationPromptPath?: string;
}

export default class AgentsecSweep extends SfCommand<SweepResult> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'target-org': Flags.optionalOrg(),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    'all-versions': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.all-versions.summary'),
    }),
    'include-tests': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.include-tests.summary'),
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
    'output-dir': Flags.string({
      summary: messages.getMessage('flags.output-dir.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    'remediation-prompt': remediationPromptFlag(
      messages.getMessage('flags.remediation-prompt.summary')
    ),
  };

  public async run(): Promise<SweepResult> {
    const { flags } = await this.parse(AgentsecSweep);
    const projectDir = path.resolve(flags['project-dir']);
    const { config: projectCfg, warnings: configWarnings } = loadProjectConfig(projectDir, flags.config);
    emitConfigWarnings(configWarnings, this.jsonEnabled());
    const hasArg = (name: string): boolean =>
      this.argv.some((a) => a === `--${name}` || a.startsWith(`--${name}=`));

    const failOn = (hasArg('fail-on') ? flags['fail-on'] : (projectCfg.failOn ?? flags['fail-on'])) as Severity;
    const failOnGaps = hasArg('fail-on-gaps') ? flags['fail-on-gaps'] : (projectCfg.failOnGaps ?? false);
    const includeTests = hasArg('include-tests') ? flags['include-tests'] : (projectCfg.includeTests ?? false);
    const allVersions = hasArg('all-versions') ? flags['all-versions'] : (projectCfg.allVersions ?? false);
    const org = flags['target-org'];
    const orgUsername = org?.getUsername();
    const explicitOrgFlag = this.argv.some(
      (a) => a === '-o' || a === '--target-org' || a.startsWith('--target-org=')
    );
    const orgSource: 'flag' | 'default' | undefined = org ? (explicitOrgFlag ? 'flag' : 'default') : undefined;
    if (org && orgSource === 'default') {
      process.stderr.write(
        `[agentsec] Using default org '${orgUsername}' (pass -o <org> to choose explicitly).\n`
      );
    }

    const showProgress = !this.jsonEnabled() && Boolean(process.stderr.isTTY) && !process.env.CI;
    const setProgress = (status: string): void => {
      if (showProgress) this.spinner.status = status;
    };

    const findings: Finding[] = [];
    const gaps: AuditGap[] = [];
    const heatmap: HeatmapRow[] = [];
    const targetNames: string[] = [];
    let totalSuppressed = 0;
    let inspectedAnything = false;
    let noAgentUserChecked = false;
    let skippedBundles: string[] = [];

    if (showProgress) {
      this.spinner.start('Agentforce Security Posture Sweep', 'Discovering bundles...');
    }

    try {
      const disc = findAllAgentFilesWithSkipped(projectDir, { allVersions });
      const agentFiles = disc.files;
      skippedBundles = disc.skipped.map((p) => path.basename(p, '.agent'));
      const apexMap = loadApexForTaint(projectDir);
      const textSources = new TextSources(loadTextSources(projectDir));

      // 1. Per-bundle static + taint + FSM audit
      const parsedBundleModels: Array<{ name: string; model: ReturnType<typeof parseProgram> }> = [];
      for (const filePath of agentFiles) {
        const name = path.basename(filePath, '.agent');
        targetNames.push(name);
        setProgress(`Auditing bundle ${name}...`);
        const model = parseProgram(filePath);
        parsedBundleModels.push({ name, model });
        if (Object.keys(model.subagents).length > 0 || Object.keys(model.actions).length > 0) {
          inspectedAnything = true;
        }
        for (const pg of model.parseGaps) {
          gaps.push({
            layer: 'agent',
            reason: `AgentScript parse gap in ${name} (line ${pg.line}): ${pg.why}`,
            detail: pg.text,
          });
        }
        const rawBundleFindings: Finding[] = [];
        rawBundleFindings.push(...auditAgentScriptFile(filePath, model).findings.map((f) => ({ ...f, agent: name })));
        const taintRes = analyzeTaint(model, apexMap);
        const text = auditCustomerText(model, textSources, taintRes.edges);
        const approvals = auditApprovalChecks(model, textSources);
        rawBundleFindings.push(...[...taintRes.findings, ...text.findings, ...approvals.findings].map((f) => ({ ...f, agent: name })));
        gaps.push(...taintRes.gaps, ...text.gaps, ...approvals.gaps);
        rawBundleFindings.push(...checkFsm(model).map((f) => ({ ...f, agent: name })));
        const bFiltered = applyConfigFilters(rawBundleFindings, projectCfg, projectDir);
        const bundleFindings = bFiltered.findings;
        totalSuppressed += bFiltered.suppressedCount;
        findings.push(...bundleFindings);

        const s = summarizeFindings(bundleFindings, [], failOn);
        heatmap.push({
          scope: `agent:${name}`,
          critical: s.bySeverity.critical,
          high: s.bySeverity.high,
          medium: s.bySeverity.medium,
          low: s.bySeverity.low,
          total: s.total,
          status: s.passedGate ? 'PASS' : 'FAIL',
        });
      }

      // 2. Shared Apex & Flow audit
      setProgress('Scanning Apex classes & Flows...');
      const apexRes = auditApexAndFlowsInDir(projectDir, { includeTests });
      const flowAccess = auditFlowAccessInDir(projectDir);
      gaps.push(...flowAccess.gaps);
      if (apexRes.classesScanned > 0 || apexRes.flowsScanned > 0) inspectedAnything = true;
      totalSuppressed += apexRes.suppressedCount;
      const apexFiltered = applyConfigFilters(
        [...apexRes.findings, ...flowAccess.findings],
        projectCfg,
        projectDir
      );
      const apexFindings = apexFiltered.findings;
      totalSuppressed += apexFiltered.suppressedCount;
      findings.push(...apexFindings);
      const apexSum = summarizeFindings(apexFindings, [], failOn);
      heatmap.push({
        scope: `apex+flows (${apexRes.classesScanned} cls, ${apexRes.flowsScanned} flows)`,
        critical: apexSum.bySeverity.critical,
        high: apexSum.bySeverity.high,
        medium: apexSum.bySeverity.medium,
        low: apexSum.bySeverity.low,
        total: apexSum.total,
        status: apexSum.passedGate ? 'PASS' : 'FAIL',
      });

      // 3. Live org posture + cross-agent permission overlap + channels
      let orgClient: SfOrgClient | undefined;
      if (org) {
        orgClient = new SfOrgClient(org.getConnection(), orgUsername ?? 'unknown');
        setProgress(`Querying live org posture & permissions (${orgClient.username})...`);
        const secCtx = await buildAgentSecurityContext(orgClient);
        const agentSec = projectCfg.agentSecurity;
        const orgRes = await auditOrgPosture(orgClient);
        const xaRes = await auditCrossAgentPermissions(orgClient);
        if (xaRes.inspectedAnything) inspectedAnything = true;
        noAgentUserChecked = xaRes.noAgentUserChecked;
        const dcRes = await auditDataCloudAdminPermissions(orgClient, {
          context: secCtx,
          allowedAdminCapabilities: agentSec?.allowedAdminCapabilities as
            | DataCloudAdminCapability[]
            | undefined,
        });
        const dsRes = await auditDataSpaceBoundaries(orgClient, {
          context: secCtx,
          allowedDataSpaces: agentSec?.allowedDataSpaces,
        });
        const sfaRes = await auditSensitiveFieldAccess(orgClient, {
          context: secCtx,
          sensitiveClassifications: agentSec?.sensitiveClassifications,
          allowedSensitiveFields: agentSec?.allowedSensitiveFields,
        });
        const orgFiltered = applyConfigFilters(
          [
            ...orgRes.findings,
            ...xaRes.findings,
            ...dcRes.findings,
            ...dsRes.findings,
            ...sfaRes.findings,
          ],
          projectCfg,
          projectDir
        );
        const orgFindings = orgFiltered.findings;
        totalSuppressed += orgFiltered.suppressedCount;
        findings.push(...orgFindings);
        const seenOrgGaps = new Set<string>();
        for (const g of [...orgRes.gaps, ...xaRes.gaps, ...dcRes.gaps, ...dsRes.gaps, ...sfaRes.gaps]) {
          const gKey = `${g.layer}:${g.reason}:${g.detail ?? ''}`;
          if (!seenOrgGaps.has(gKey)) {
            seenOrgGaps.add(gKey);
            gaps.push(g);
          }
        }
        const orgSum = summarizeFindings(orgFindings, [], failOn);
        heatmap.push({
          scope: `org+permissions (${orgClient.username})`,
          critical: orgSum.bySeverity.critical,
          high: orgSum.bySeverity.high,
          medium: orgSum.bySeverity.medium,
          low: orgSum.bySeverity.low,
          total: orgSum.total,
          status: !orgSum.passedGate ? 'FAIL' : xaRes.inspectedAnything ? 'PASS' : 'INCOMPLETE',
        });
      } else {
        gaps.push({ layer: 'org', reason: 'Live org posture & permission overlap skipped (no --target-org)' });
      }

      setProgress('Auditing channels...');
      const chRes = await auditChannelInventory(projectDir, targetNames, orgClient, {
        agentModels: parsedBundleModels,
        publicActions: projectCfg.agentSecurity?.publicActions,
      });
      const chFiltered = applyConfigFilters(chRes.findings, projectCfg, projectDir);
      const chFindings = chFiltered.findings;
      totalSuppressed += chFiltered.suppressedCount;
      findings.push(...chFindings);
      gaps.push(...chRes.gaps);
      const chSum = summarizeFindings(chFindings, [], failOn);
      heatmap.push({
        scope: 'channels',
        critical: chSum.bySeverity.critical,
        high: chSum.bySeverity.high,
        medium: chSum.bySeverity.medium,
        low: chSum.bySeverity.low,
        total: chSum.total,
        status: chSum.passedGate ? 'PASS' : 'FAIL',
      });
    } finally {
      if (showProgress) this.spinner.stop('done');
    }

    const totalSummary = summarizeFindings(findings, gaps, failOn, {
      failOnGaps,
      inspectedAnything,
      noAgentUserChecked,
      suppressed: totalSuppressed,
    });
    const audit: AuditResult = {
      target: targetNames.length > 0 ? `${targetNames.length} bundle(s)` : path.basename(projectDir),
      targets: targetNames,
      ...(skippedBundles.length > 0 ? { skippedBundles } : {}),
      ...(orgUsername ? { org: orgUsername, orgSource } : {}),
      timestamp: new Date().toISOString(),
      checksRun: ['agent', 'apex', 'taint', 'fsm', ...(org ? (['org'] as const) : []), 'channels'],
      findings,
      gaps,
      dynPayloads: [],
      summary: totalSummary,
    };

    if (flags['output-dir']) {
      const outDir = path.resolve(flags['output-dir']);
      fs.mkdirSync(outDir, { recursive: true });
      fs.writeFileSync(path.join(outDir, 'sweep_results.json'), JSON.stringify({ heatmap, audit }, null, 2));
      fs.writeFileSync(path.join(outDir, 'sweep.sarif'), JSON.stringify(toSarif(audit, projectDir), null, 2));
    }

    const riskReportPath = flags['risk-report']
      ? writeMarkdownOutput(flags['risk-report'], toPlainEnglishRiskReport(audit, projectDir))
      : undefined;
    const remediationPromptPath = flags['remediation-prompt']
      ? writeMarkdownOutput(
          flags['remediation-prompt'],
          toAuditRemediationPrompt(audit, {
            projectDir,
            verifyCommand: `sf agentsec sweep --project-dir .${formatSafeOrgFlag(orgUsername)} --fail-on ${failOn}`,
          })
        )
      : undefined;

    if (noAgentUserChecked && this.jsonEnabled()) warnNoAgentUserChecked(gaps);

    if (!this.jsonEnabled()) {
      this.styledHeader(`Agentforce Security Posture Sweep: ${path.basename(projectDir)}`);
      this.table({
        data: heatmap.map((r) => ({
          Scope: r.scope,
          Critical: r.critical,
          High: r.high,
          Medium: r.medium,
          Low: r.low,
          Total: r.total,
          Gate: r.status,
        })),
        columns: ['Scope', 'Critical', 'High', 'Medium', 'Low', 'Total', 'Gate'],
      });
      this.log('');
      this.log(
        `Overall: ${totalSummary.total} finding(s) ` +
          `(critical=${totalSummary.bySeverity.critical}, high=${totalSummary.bySeverity.high}, ` +
          `medium=${totalSummary.bySeverity.medium}, low=${totalSummary.bySeverity.low}) | ` +
          `gaps=${gaps.length}` +
          (totalSuppressed > 0 ? ` | suppressed=${totalSuppressed}` : '') +
          ` | gate=${totalSummary.status} (fail-on=${failOn})`
      );
      if (noAgentUserChecked) this.log(NO_AGENT_USER_CHECKED_MESSAGE);
      if (gaps.length > 0) {
        this.log('Audit gaps:');
        for (const g of gaps) {
          this.log(`  - [${g.layer}] ${g.reason}${g.detail ? `: ${g.detail}` : ''}`);
        }
      }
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
    }

    if (!totalSummary.passedGate) {
      process.exitCode = 1;
    }

    return {
      projectDir,
      ...(orgUsername ? { org: orgUsername } : {}),
      timestamp: audit.timestamp,
      heatmap,
      audit,
      ...(riskReportPath ? { riskReportPath } : {}),
      ...(remediationPromptPath ? { remediationPromptPath } : {}),
    };
  }
}
