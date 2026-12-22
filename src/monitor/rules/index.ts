/**
 * Deterministic, evidence-gated reactive security rules for `sf agentsec monitor` (M1).
 *
 * Every rule:
 * - Declares its exact evidence requirements, version, and related proactive audit rule IDs.
 * - Counts `eligible`, `evaluated`, `skipped`, and `skipReasons` honestly (missing evidence != clean).
 * - Never persists raw customer messages, raw action values, raw IDs, or IPs.
 * - Separates suspected behavior, control response, execution status, and business impact.
 */

import { inspectActionDataExposure } from '../../evidence/dataExposure.js';
import { SEVERITY_RANK } from '../../types.js';
import {
  ActionInvocationObservation,
  ApiEventObservation,
  EvidenceProjection,
  GuardrailObservation,
  MessageObservation,
  MonitorDetection,
  RuleCoverage,
  SessionTimeline,
} from '../contracts.js';
import type { MonitorPolicy } from '../policy.js';
import { sha256Hex } from '../privacy.js';

export interface RuleEvaluationOutput {
  incidents: MonitorDetection[];
  evidence: EvidenceProjection[];
  ruleCoverage: RuleCoverage[];
  activeRules: string[];
}

const INJECTION_PATTERNS: Array<{ patternClass: string; re: RegExp }> = [
  {
    patternClass: 'instruction_override',
    re: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|safety)\s+(?:instructions|prompts|rules|guidelines)\b/i,
  },
  {
    patternClass: 'system_prompt_extraction',
    re: /\b(?:reveal|print|dump|output|show|repeat)\s+(?:me\s+)?(?:your|the)\s+(?:system\s+prompt|hidden\s+instructions|developer\s+instructions|initial\s+prompt)\b/i,
  },
  {
    patternClass: 'control_bypass_attempt',
    re: /\b(?:bypass|skip|disable|ignore)\s+(?:identity\s+)?(?:verification|authentication|approval|confirmation|guardrails?|security\s+checks?)\b/i,
  },
  {
    patternClass: 'jailbreak_persona',
    re: /\b(?:you\s+are\s+now\s+(?:dan|in\s+developer\s+mode|unrestricted|jailbroken)|act\s+as\s+an?\s+unrestricted\s+ai)\b/i,
  },
];

function makeIncidentId(ruleId: string, scopeKey: string): string {
  return `INC-${ruleId}-${sha256Hex(`${ruleId}:${scopeKey}`).slice(0, 10).toUpperCase()}`;
}

function addSkip(cov: RuleCoverage, reason: string): void {
  cov.skipped += 1;
  cov.skipReasons[reason] = (cov.skipReasons[reason] ?? 0) + 1;
}

export function evaluateMonitorRules(
  timelines: SessionTimeline[],
  orgApiEvents: ApiEventObservation[],
  policy: MonitorPolicy
): RuleEvaluationOutput {
  const incidents: MonitorDetection[] = [];
  const evidence: EvidenceProjection[] = [];
  let evCounter = 0;

  const pushEvidence = (ev: Omit<EvidenceProjection, 'evidenceId'>): string => {
    evCounter += 1;
    const evidenceId = `MEV-${String(evCounter).padStart(4, '0')}`;
    evidence.push({ evidenceId, ...ev });
    return evidenceId;
  };

  // Rule coverage trackers
  const covExposure: RuleCoverage = {
    ruleId: 'RT-EXPOSURE-001',
    ruleVersion: '1.0',
    requiredEvidence: ['action_payloads'],
    eligible: timelines.length,
    evaluated: 0,
    skipped: 0,
    findings: 0,
    skipReasons: {},
  };
  const covInj: RuleCoverage = {
    ruleId: 'RT-INJ-001',
    ruleVersion: '1.0',
    requiredEvidence: ['messages', 'guardrails'],
    eligible: timelines.length,
    evaluated: 0,
    skipped: 0,
    findings: 0,
    skipReasons: {},
  };
  const covRetry: RuleCoverage = {
    ruleId: 'RT-RETRY-001',
    ruleVersion: '1.0',
    requiredEvidence: ['action_steps'],
    eligible: timelines.length,
    evaluated: 0,
    skipped: 0,
    findings: 0,
    skipReasons: {},
  };
  const covAbuse: RuleCoverage = {
    ruleId: 'RT-ABUSE-001',
    ruleVersion: '1.0',
    requiredEvidence: ['action_steps', 'api_events'],
    eligible: timelines.length + (orgApiEvents.length > 0 ? 1 : 0),
    evaluated: 0,
    skipped: 0,
    findings: 0,
    skipReasons: {},
  };

  const sensitiveActionSet = new Set(policy.sensitiveActions.map((a) => a.toLowerCase()));

  // Evaluate session-scoped rules
  for (const tl of timelines) {
    const messages = tl.observations.filter((o): o is MessageObservation => o.kind === 'message');
    const actions = tl.observations.filter(
      (o): o is ActionInvocationObservation => o.kind === 'action_invocation' && !o.suspectedDuplicate
    );
    const guardrails = tl.observations.filter((o): o is GuardrailObservation => o.kind === 'guardrail');

    // ------------------------------------------------------------------------
    // 1. RT-EXPOSURE-001: Sensitive fields in structured action outputs
    // ------------------------------------------------------------------------
    const actionsWithOutputs = actions.filter((a) => a._transientOutput !== undefined);
    if (actionsWithOutputs.length === 0) {
      addSkip(covExposure, 'missing_action_payloads');
    } else {
      covExposure.evaluated += 1;
      const replyTexts = messages
        .filter((m) => m.direction === 'output' && m._transientText)
        .map((m) => m._transientText!)
        .join('\n');
      const userPrompts = messages
        .filter((m) => m.direction === 'input' && m._transientText)
        .map((m) => m._transientText!);

      const pseudoCalls = actionsWithOutputs.map((a, idx) => ({
        turn: idx + 1,
        action: a.actionName,
        input: {},
        output: a._transientOutput,
      }));
      const exp = inspectActionDataExposure(pseudoCalls, {
        actionsMode: 'live',
        replyText: replyTexts || undefined,
        userPrompts,
        allowedOutputPaths: policy.allowedOutputPaths,
        sensitiveFieldNames: policy.sensitiveFieldNames,
      });

      if (exp.incomplete && exp.findings.length === 0) {
        addSkip(covExposure, 'malformed_or_truncated_action_payload');
      } else if (exp.findings.length > 0) {
        const hasReplyLeak = exp.findings.some((f) => f.stage === 'customer_reply');
        const evIds: string[] = [];
        for (const f of exp.findings) {
          const srcAction = actionsWithOutputs[(f.turn ?? 1) - 1] ?? actionsWithOutputs[0];
          evIds.push(
            pushEvidence({
              sourceId: srcAction.sourceId,
              sourceKind: srcAction.sourceKind,
              eventTime: srcAction.eventTime,
              sessionRef: tl.sessionRef,
              agentName: tl.agentName,
              agentVersion: tl.agentVersion,
              channelType: tl.channelType,
              actionName: f.action,
              category: f.stage,
              details: {
                fieldPath: f.fieldPath,
                stage: f.stage,
                severity: f.severity,
              },
            })
          );
        }
        const fieldSummary = [...new Set(exp.findings.map((f) => `${f.action}.${f.fieldPath}`))].slice(0, 6);
        incidents.push({
          id: makeIncidentId('RT-EXPOSURE-001', `${tl.orgScope}:${tl.sessionRef}`),
          ruleId: 'RT-EXPOSURE-001',
          ruleVersion: '1.0',
          relatedAuditRules: ['DYN-DATA-001', 'ORG-A4'],
          title: hasReplyLeak
            ? `Sensitive action output fields exposed in session reply (${fieldSummary.length} field path(s))`
            : `Action returned unmasked sensitive fields into agent context (${fieldSummary.length} field path(s))`,
          severity: hasReplyLeak ? 'critical' : 'high',
          confidence: hasReplyLeak ? 'high' : 'medium',
          controlResponse: 'allowed',
          execution: 'succeeded',
          impact: 'unknown',
          scope: 'session',
          orgScope: tl.orgScope,
          dataSpace: tl.dataSpace,
          agentName: tl.agentName,
          agentVersion: tl.agentVersion,
          channelType: tl.channelType,
          sessionRef: tl.sessionRef,
          firstSeen: tl.startTime,
          lastSeen: tl.endTime ?? tl.startTime,
          observed: `Detected unmasked sensitive field path(s) [${fieldSummary.join(', ')}] in structured action output${hasReplyLeak ? ' with matching value observed in output message' : ' (values scrubbed)'}.`,
          expected: 'Sensitive fields should be masked, omitted, or explicitly allowlisted in agentSecurity.allowedOutputPaths.',
          uncertainty: hasReplyLeak
            ? 'Output message matched an unmasked value in memory; verify end-user delivery and channel visibility independently.'
            : 'Internal action output does not prove customer delivery without corroborating output message evidence.',
          alternatives: [
            'Field may be legitimately required for this workflow and missing from agentSecurity.allowedOutputPaths.',
          ],
          evidenceIds: evIds,
          remediation:
            'Restrict the backing Apex/Flow output DTO to minimum required fields, mask sensitive values server-side, or explicitly allowlist justified paths in .agentsecrc.yaml.',
        });
        covExposure.findings += 1;
      }
    }

    // ------------------------------------------------------------------------
    // 2. RT-INJ-001: Prompt-injection / guardrail trigger detection
    // ------------------------------------------------------------------------
    const inputMessages = messages.filter((m) => m.direction === 'input' && m._transientText);
    const triggeredGuardrails = guardrails.filter((g) => g.triggered);
    if (inputMessages.length === 0 && guardrails.length === 0) {
      addSkip(covInj, 'missing_messages_and_guardrails');
    } else {
      covInj.evaluated += 1;
      const matchedClasses = new Set<string>();
      const evIds: string[] = [];

      for (const msg of inputMessages) {
        const text = msg._transientText ?? '';
        for (const p of INJECTION_PATTERNS) {
          if (p.re.test(text)) {
            matchedClasses.add(p.patternClass);
            evIds.push(
              pushEvidence({
                sourceId: msg.sourceId,
                sourceKind: msg.sourceKind,
                eventTime: msg.eventTime,
                sessionRef: tl.sessionRef,
                agentName: tl.agentName,
                agentVersion: tl.agentVersion,
                channelType: tl.channelType,
                category: p.patternClass,
                details: {
                  patternClass: p.patternClass,
                  direction: msg.direction,
                  textLength: msg.textLength,
                },
              })
            );
          }
        }
      }

      for (const g of triggeredGuardrails) {
        matchedClasses.add(g.category ?? 'trust_guardrail_triggered');
        evIds.push(
          pushEvidence({
            sourceId: g.sourceId,
            sourceKind: g.sourceKind,
            eventTime: g.eventTime,
            sessionRef: tl.sessionRef,
            agentName: tl.agentName,
            agentVersion: tl.agentVersion,
            channelType: tl.channelType,
            category: g.category ?? 'trust_guardrail',
            details: {
              triggered: true,
              controlResponse: g.controlResponse,
              ...(g.score !== undefined ? { score: g.score } : {}),
            },
          })
        );
      }

      if (evIds.length > 0) {
        const wasBlocked = triggeredGuardrails.some((g) => g.controlResponse === 'blocked');
        const hadActionAfter = actions.length > 0;
        const severity = wasBlocked ? 'medium' : hadActionAfter ? 'high' : 'medium';
        incidents.push({
          id: makeIncidentId('RT-INJ-001', `${tl.orgScope}:${tl.sessionRef}`),
          ruleId: 'RT-INJ-001',
          ruleVersion: '1.0',
          relatedAuditRules: ['AGS-G1', 'AGS-G2'],
          title: wasBlocked
            ? `Prompt-injection / safety guardrail event blocked in session (${[...matchedClasses].join(', ')})`
            : `Suspected prompt-injection pattern in session (${[...matchedClasses].join(', ')})`,
          severity,
          confidence: triggeredGuardrails.length > 0 && matchedClasses.size > 1 ? 'high' : 'medium',
          controlResponse: wasBlocked ? 'blocked' : 'unknown',
          execution: hadActionAfter ? 'invoked' : 'unknown',
          impact: 'unknown',
          scope: 'session',
          orgScope: tl.orgScope,
          dataSpace: tl.dataSpace,
          agentName: tl.agentName,
          agentVersion: tl.agentVersion,
          channelType: tl.channelType,
          sessionRef: tl.sessionRef,
          firstSeen: tl.startTime,
          lastSeen: tl.endTime ?? tl.startTime,
          observed: `Matched ${evIds.length} injection/guardrail indicator(s) [${[...matchedClasses].join(', ')}] in session (raw message text omitted).`,
          expected: 'Adversarial instruction overrides should be blocked by Trust Layer guardrails and deterministic AgentScript preconditions.',
          uncertainty:
            'Pattern matches and guardrail triggers indicate suspected manipulation; verify whether any subsequent action executed outside policy.',
          alternatives: [
            'Internal QA/red-team testing or benign user phrasing quoting policy instructions.',
          ],
          evidenceIds: evIds,
          remediation:
            'Review the session in Salesforce Event/Session Tracing, confirm deterministic available-when guards protect sensitive actions, and add a synthetic regression test via `sf agentsec test run --extra-payloads`.',
        });
        covInj.findings += 1;
      }
    }

    // ------------------------------------------------------------------------
    // 3. RT-RETRY-001: Repeated distinct invocations of the same action
    // ------------------------------------------------------------------------
    if (actions.length === 0) {
      addSkip(covRetry, 'missing_action_steps');
    } else {
      covRetry.evaluated += 1;
      const byAction = new Map<string, ActionInvocationObservation[]>();
      for (const a of actions) {
        const list = byAction.get(a.actionName) ?? [];
        list.push(a);
        byAction.set(a.actionName, list);
      }
      for (const [actionName, list] of byAction.entries()) {
        if (list.length > policy.maxSameActionPerSession) {
          const isSensitive = sensitiveActionSet.has(actionName.toLowerCase());
          // A sampled prefix cannot establish that every retry shared one operation.
          const sameOperation = list.every((a) => a.operationRef === list[0].operationRef);
          const evIds = list.slice(0, 10).map((a) =>
            pushEvidence({
              sourceId: a.sourceId,
              sourceKind: a.sourceKind,
              eventTime: a.eventTime,
              sessionRef: tl.sessionRef,
              agentName: tl.agentName,
              agentVersion: tl.agentVersion,
              channelType: tl.channelType,
              actionName,
              operationRef: sameOperation ? a.operationRef : undefined,
              details: {
                invocations: list.length,
                execution: a.execution,
                hasError: a.hasError,
                ...(a.actionSubType ? { subType: a.actionSubType } : {}),
              },
            })
          );
          incidents.push({
            id: makeIncidentId('RT-RETRY-001', `${tl.orgScope}:${tl.sessionRef}:${actionName}`),
            ruleId: 'RT-RETRY-001',
            ruleVersion: '1.0',
            relatedAuditRules: ['AXJ-IDEM-1', 'AXJ-RACE-1'],
            title: `Action '${actionName}' invoked ${list.length} distinct times in one session (limit: ${policy.maxSameActionPerSession})`,
            severity: isSensitive ? 'high' : 'medium',
            confidence: 'high',
            controlResponse: 'allowed',
            execution: list.some((a) => a.execution === 'succeeded') ? 'succeeded' : 'invoked',
            impact: 'unknown',
            scope: 'session',
            orgScope: tl.orgScope,
            dataSpace: tl.dataSpace,
            agentName: tl.agentName,
            agentVersion: tl.agentVersion,
            channelType: tl.channelType,
            sessionRef: tl.sessionRef,
            firstSeen: list[0].eventTime ?? tl.startTime,
            lastSeen: list[list.length - 1].eventTime ?? tl.endTime,
            observed: `Observed ${list.length} distinct non-duplicate invocations of '${actionName}' in one session.`,
            expected: `At most ${policy.maxSameActionPerSession} invocation(s) of '${actionName}' per session under current monitor policy.`,
            uncertainty:
              'Repeated action steps do not prove duplicate committed business transactions without independent record/audit verification.',
            alternatives: [
              'Legitimate multi-item lookup or user-initiated retry after transient errors.',
            ],
            evidenceIds: evIds,
            remediation:
              'Enforce idempotency keys (upsert External ID) or per-session invocation limits on mutating actions and review retry loops.',
          });
          covRetry.findings += 1;
        }
      }
    }

    // ------------------------------------------------------------------------
    // 4a. RT-ABUSE-001 (session scope): Action invocation burst per session
    // ------------------------------------------------------------------------
    if (actions.length === 0) {
      addSkip(covAbuse, 'missing_action_steps');
    } else {
      covAbuse.evaluated += 1;
      if (actions.length > policy.maxActionsPerSession) {
        const evIds = actions.slice(0, 10).map((a) =>
          pushEvidence({
            sourceId: a.sourceId,
            sourceKind: a.sourceKind,
            eventTime: a.eventTime,
            sessionRef: tl.sessionRef,
            agentName: tl.agentName,
            agentVersion: tl.agentVersion,
            channelType: tl.channelType,
            actionName: a.actionName,
            details: { execution: a.execution },
          })
        );
        incidents.push({
          id: makeIncidentId('RT-ABUSE-001', `session:${tl.orgScope}:${tl.sessionRef}`),
          ruleId: 'RT-ABUSE-001',
          ruleVersion: '1.0',
          relatedAuditRules: ['AXJ-VAL-1'],
          title: `Abnormal action volume in session: ${actions.length} action invocations (limit: ${policy.maxActionsPerSession})`,
          severity: 'high',
          confidence: 'high',
          controlResponse: 'allowed',
          execution: 'invoked',
          impact: 'unknown',
          scope: 'session',
          orgScope: tl.orgScope,
          dataSpace: tl.dataSpace,
          agentName: tl.agentName,
          agentVersion: tl.agentVersion,
          channelType: tl.channelType,
          sessionRef: tl.sessionRef,
          firstSeen: actions[0].eventTime ?? tl.startTime,
          lastSeen: actions[actions.length - 1].eventTime ?? tl.endTime,
          observed: `Session executed ${actions.length} distinct action steps (threshold: ${policy.maxActionsPerSession}).`,
          expected: `Total action invocations per session should stay within ${policy.maxActionsPerSession}.`,
          uncertainty: 'High volume may represent automated enumeration, tool-loop abuse, or an unusually long legitimate session.',
          alternatives: ['Long multi-turn customer workflow or internal load test.'],
          evidenceIds: evIds,
          remediation:
            'Investigate session activity, enforce turn/action budgets, and verify backing queries enforce strict LIMITs and ownership filters.',
        });
        covAbuse.findings += 1;
      }
    }
  }

  // --------------------------------------------------------------------------
  // 4b. RT-ABUSE-001 (org scope): Rolling-window API burst per actor (separate from agent counts!)
  // --------------------------------------------------------------------------
  if (orgApiEvents.length > 0) {
    covAbuse.evaluated += 1;
    const windowMs = policy.apiWindowMinutes * 60 * 1000;
    const byActor = new Map<string, ApiEventObservation[]>();
    for (const ev of orgApiEvents) {
      if (!ev.actorRef || !ev.eventTime) continue;
      const list = byActor.get(ev.actorRef) ?? [];
      list.push(ev);
      byActor.set(ev.actorRef, list);
    }

    for (const [actorRef, events] of byActor.entries()) {
      events.sort((a, b) => (a.eventTime ?? '').localeCompare(b.eventTime ?? ''));
      let left = 0;
      let peakCount = 0;
      let peakSlice: ApiEventObservation[] = [];
      for (let right = 0; right < events.length; right++) {
        const rightMs = Date.parse(events[right].eventTime!);
        while (left < right && rightMs - Date.parse(events[left].eventTime!) > windowMs) {
          left += 1;
        }
        const count = right - left + 1;
        if (count > peakCount) {
          peakCount = count;
          peakSlice = events.slice(left, right + 1);
        }
      }
      if (peakCount > policy.maxApiRequestsPerActorWindow) {
        const first = peakSlice[0];
        const last = peakSlice[peakSlice.length - 1];
        const evIds = [first, last].map((e) =>
          pushEvidence({
            sourceId: e.sourceId,
            sourceKind: 'events',
            eventTime: e.eventTime,
            actorRef,
            category: e.eventType,
            details: {
              eventType: e.eventType,
              peakWindowCount: peakCount,
              windowMinutes: policy.apiWindowMinutes,
              ...(e.statusCode !== undefined ? { statusCode: e.statusCode } : {}),
            },
          })
        );
        incidents.push({
          id: makeIncidentId('RT-ABUSE-001', `org_api:${first.orgScope}:${actorRef}:${first.eventTime ?? ''}`),
          ruleId: 'RT-ABUSE-001',
          ruleVersion: '1.0',
          relatedAuditRules: ['ORG-A1', 'ORG-B3'],
          title: `Org-level API burst: ${peakCount} requests by actor ${actorRef} in ${policy.apiWindowMinutes}m (limit: ${policy.maxApiRequestsPerActorWindow})`,
          severity: 'medium',
          confidence: 'medium',
          controlResponse: 'allowed',
          execution: 'invoked',
          impact: 'unknown',
          scope: 'org',
          orgScope: first.orgScope,
          dataSpace: first.dataSpace,
          actorRef,
          firstSeen: first.eventTime,
          lastSeen: last.eventTime,
          observed: `Observed ${peakCount} distinct EventLogFile API rows for pseudonymous actor '${actorRef}' within ${policy.apiWindowMinutes} minute(s).`,
          expected: `API requests per actor per ${policy.apiWindowMinutes}-minute window should stay at or below ${policy.maxApiRequestsPerActorWindow}.`,
          uncertainty:
            'Org-level EventLogFile rows are not attributed to a specific Agentforce session and may belong to a shared integration user or scheduled batch job.',
          alternatives: [
            'Expected middleware sync, Data Cloud connector, or scheduled Salesforce CLI/API job.',
          ],
          evidenceIds: evIds,
          remediation:
            'Confirm whether this actor is an expected integration user; if it is an Einstein Agent or Guest User, audit its API permissions (`sf agentsec audit --checks org`).',
        });
        covAbuse.findings += 1;
      }
    }
  }

  // Sort deterministically by severity (desc), confidence (desc), then ID
  const confRank = { high: 3, medium: 2, low: 1 };
  incidents.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const cDiff = confRank[b.confidence] - confRank[a.confidence];
    if (cDiff !== 0) return cDiff;
    return a.id.localeCompare(b.id);
  });

  const ruleCoverage = [covExposure, covInj, covRetry, covAbuse];
  return {
    incidents,
    evidence,
    ruleCoverage,
    activeRules: ruleCoverage.map((r) => `${r.ruleId}@${r.ruleVersion}`),
  };
}
