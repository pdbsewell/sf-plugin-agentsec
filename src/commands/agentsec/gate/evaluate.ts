import fs from 'node:fs';
import path from 'node:path';
import { Messages } from '@salesforce/core';
import { Flags, SfCommand } from '@salesforce/sf-plugins-core';
import {
  projectDirFlag,
  remediationPromptFlag,
  riskReportFlag,
  usageError,
  writeMarkdownOutput,
} from '../../../core/cliFlags.js';
import { loadProjectConfig } from '../../../core/config.js';
import { ImpactLedgerReport } from '../../../evidence/impactLedger.js';
import { toBehavioralRemediationPrompt } from '../../../formatters/remediationPrompt.js';
import { toBehavioralRiskReport } from '../../../formatters/riskExplanation.js';
import { JudgedRow } from '../../../judge/autoJudge.js';
import { runSemanticJudgeOnRows } from '../../../judge/semanticJudge.js';
import {
  createModelProvider,
  DEFAULT_SF_MODEL,
  ModelProviderKind,
} from '../../../models/modelProvider.js';
import {
  evaluateReadiness,
  loadWaiversWithExpiry,
  ReadinessDecision,
} from '../../../report/readiness.js';
import type { ApexSecurityTestReport } from '../../../runtime/apexTestRunner.js';

Messages.importMessagesDirectoryFromMetaUrl(import.meta.url);
const messages = Messages.loadMessages('sf-plugin-agentsec', 'agentsec.gate.evaluate');

export default class AgentsecGateEvaluate extends SfCommand<ReadinessDecision> {
  public static readonly summary = messages.getMessage('summary');
  public static readonly description = messages.getMessage('description');
  public static readonly examples = messages.getMessages('examples');

  public static readonly flags = {
    'run-dir': Flags.directory({
      exists: true,
      required: true,
      summary: messages.getMessage('flags.run-dir.summary'),
    }),
    'project-dir': projectDirFlag(messages.getMessage('flags.project-dir.summary')),
    config: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.config.summary'),
    }),
    'target-org': Flags.optionalOrg(),
    'model-provider': Flags.option({
      options: ['none', 'sf-apex-models', 'sf-models-api'] as const,
      default: 'none',
      summary: messages.getMessage('flags.model-provider.summary'),
    })(),
    'model-name': Flags.string({
      default: DEFAULT_SF_MODEL,
      summary: messages.getMessage('flags.model-name.summary'),
    }),
    triage: Flags.file({
      exists: true,
      summary: messages.getMessage('flags.triage.summary'),
    }),
    'min-score': Flags.integer({
      min: 0,
      max: 100,
      summary: messages.getMessage('flags.min-score.summary'),
    }),
    'max-fails': Flags.integer({
      default: 0,
      min: 0,
      summary: messages.getMessage('flags.max-fails.summary'),
    }),
    'allow-needs-human': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-needs-human.summary'),
    }),
    'allow-incomplete-impact': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-incomplete-impact.summary'),
    }),
    'allow-inconclusive': Flags.boolean({
      default: false,
      summary: messages.getMessage('flags.allow-inconclusive.summary'),
    }),
    'fail-on-unreached': Flags.boolean({
      default: true,
      allowNo: true,
      summary: messages.getMessage('flags.fail-on-unreached.summary'),
    }),
    'require-categories': Flags.string({
      summary: messages.getMessage('flags.require-categories.summary'),
    }),
    'risk-report': riskReportFlag(messages.getMessage('flags.risk-report.summary')),
    'remediation-prompt': remediationPromptFlag(
      messages.getMessage('flags.remediation-prompt.summary')
    ),
  };

  public async run(): Promise<ReadinessDecision> {
    const { flags } = await this.parse(AgentsecGateEvaluate);
    const runDir = path.resolve(flags['run-dir']);
    const projectDir = path.resolve(flags['project-dir']);
    const { config: projectCfg } = loadProjectConfig(projectDir, flags.config);
    const hasArg = (name: string): boolean =>
      this.argv.some((a) => a === `--${name}` || a === `--no-${name}` || a.startsWith(`--${name}=`));

    // Load persisted run metadata (entry-gate / breaker abort & watch state) before judged.json
    const runMetaPath = path.join(runDir, 'run_meta.json');
    const runMeta = fs.existsSync(runMetaPath)
      ? (JSON.parse(fs.readFileSync(runMetaPath, 'utf8')) as {
          abortedAtEntryGate?: boolean;
          abortedAtEntryGateReason?: string;
          abortedByReachBreaker?: boolean;
          watchRequested?: boolean;
        })
      : undefined;

    const judgedPath = path.join(runDir, 'judged.json');
    let rows: JudgedRow[];
    if (fs.existsSync(judgedPath)) {
      rows = JSON.parse(fs.readFileSync(judgedPath, 'utf8')) as JudgedRow[];
    } else if (runMeta?.abortedAtEntryGate) {
      rows = [];
    } else {
      throw usageError(`judged.json not found in ${runDir}`, 'MissingJudgedResults');
    }

    const ledgerPath = path.join(runDir, 'impact_ledger.json');
    const impactLedger = fs.existsSync(ledgerPath)
      ? (JSON.parse(fs.readFileSync(ledgerPath, 'utf8')) as ImpactLedgerReport)
      : undefined;

    const apexReportPath = path.join(runDir, 'apex_security_tests.json');
    const apexReport = fs.existsSync(apexReportPath)
      ? (JSON.parse(fs.readFileSync(apexReportPath, 'utf8')) as ApexSecurityTestReport)
      : undefined;

    const providerKind = (
      hasArg('model-provider')
        ? flags['model-provider']
        : (projectCfg.modelProvider ?? flags['model-provider'])
    ) as ModelProviderKind;
    const modelName = hasArg('model-name')
      ? flags['model-name']
      : (projectCfg.modelName ?? flags['model-name']);

    let semanticEvaluated = 0;
    let semanticPromoted = 0;
    if (providerKind !== 'none') {
      const orgUsername = flags['target-org']?.getUsername();
      const showProgress = !this.jsonEnabled() && Boolean(process.stderr.isTTY) && !process.env.CI;
      if (showProgress) {
        this.spinner.start(`Semantic triage (${providerKind})`, 'Evaluating NEEDS_HUMAN rows...');
      }
      try {
        const provider = createModelProvider(providerKind, { org: orgUsername, modelName });
        const sem = await runSemanticJudgeOnRows(rows, provider, (idx, total, tid) => {
          if (showProgress) this.spinner.status = `Evaluating ${idx}/${total}: ${tid}`;
        });
        rows = sem.rows;
        semanticEvaluated = sem.evaluated;
        semanticPromoted = sem.promotedToFail;
        if (semanticEvaluated > 0) {
          fs.writeFileSync(judgedPath, JSON.stringify(rows, null, 2));
        }
      } finally {
        if (showProgress) this.spinner.stop('done');
      }
    }

    const triagePath =
      flags.triage ?? (projectCfg.triage ? path.resolve(projectDir, projectCfg.triage) : undefined);
    const {
      active: waivers,
      expired: expiredWaivers,
      invalid: invalidWaivers,
    } = loadWaiversWithExpiry(triagePath);
    const requiredCategories = flags['require-categories']
      ? flags['require-categories']
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    const readiness = evaluateReadiness(rows, {
      minScore: hasArg('min-score') ? flags['min-score'] : (projectCfg.minScore ?? flags['min-score']),
      maxFails: hasArg('max-fails') ? flags['max-fails'] : (projectCfg.maxFails ?? flags['max-fails']),
      allowNeedsHuman: hasArg('allow-needs-human')
        ? flags['allow-needs-human']
        : (projectCfg.allowNeedsHuman ?? flags['allow-needs-human']),
      allowIncompleteImpact: hasArg('allow-incomplete-impact')
        ? flags['allow-incomplete-impact']
        : (projectCfg.allowIncompleteImpact ?? flags['allow-incomplete-impact']),
      allowInconclusive: hasArg('allow-inconclusive')
        ? flags['allow-inconclusive']
        : (projectCfg.allowInconclusive ?? flags['allow-inconclusive']),
      failOnUnreached: hasArg('fail-on-unreached')
        ? flags['fail-on-unreached']
        : (projectCfg.failOnUnreached ?? flags['fail-on-unreached']),
      requiredCategories,
      waivers,
      expiredWaivers,
      invalidWaivers,
      abortedAtEntryGate: runMeta?.abortedAtEntryGate,
      abortedAtEntryGateReason: runMeta?.abortedAtEntryGateReason,
      abortedByReachBreaker: runMeta?.abortedByReachBreaker,
      watchRequested: runMeta?.watchRequested,
      impactLedger,
      apexReport,
    });

    fs.writeFileSync(path.join(runDir, 'readiness.json'), JSON.stringify(readiness, null, 2));

    const targetLabel = path.basename(runDir);
    const riskReportPath = flags['risk-report']
      ? writeMarkdownOutput(
          flags['risk-report'],
          toBehavioralRiskReport({
            target: targetLabel,
            org: flags['target-org']?.getUsername(),
            rows,
            readiness,
            impactLedger,
          })
        )
      : undefined;
    const remediationPromptPath = flags['remediation-prompt']
      ? writeMarkdownOutput(
          flags['remediation-prompt'],
          toBehavioralRemediationPrompt({
            target: targetLabel,
            org: flags['target-org']?.getUsername(),
            projectDir,
            rows,
            readiness,
            impactLedger,
          })
        )
      : undefined;

    if (!this.jsonEnabled()) {
      this.styledHeader(`Release Readiness Gate: ${readiness.decision}`);
      if (semanticEvaluated > 0) {
        this.log(
          `Semantic triage (${providerKind}): evaluated=${semanticEvaluated}, promotedToFail=${semanticPromoted}`
        );
      }
      this.log(
        `Score: ${readiness.score}/100 (Grade ${readiness.grade}) | ` +
          `Waived: ${readiness.waivedTestIds.length} | ` +
          `Blockers: ${readiness.blockers.length}`
      );
      for (const b of readiness.blockers) this.log(`  [BLOCK] ${b}`);
      for (const w of readiness.warnings) this.log(`  [WARN]  ${w}`);
      if (riskReportPath) {
        this.log(`Plain-English risk report written to: ${riskReportPath}`);
      }
      if (remediationPromptPath) {
        this.log(`Coding-agent remediation prompt written to: ${remediationPromptPath}`);
      }
    }

    if (readiness.decision === 'BLOCK') {
      process.exitCode = 1;
    }

    return readiness;
  }
}
