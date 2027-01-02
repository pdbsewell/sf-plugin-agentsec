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
import { createFieldPathMask } from '../fieldPath.js';
import { SEVERITY_RANK } from '../../types.js';
import {
  ActionInvocationObservation,
  ApiEventObservation,
  EvidenceProjection,
  GuardrailObservation,
  LoginEventObservation,
  MessageObservation,
  MonitorDetection,
  RuleCoverage,
  SessionTimeline,
} from '../contracts.js';
import type { MonitorPolicy } from '../policy.js';
import { sha256Hex } from '../privacy.js';
import { matchInjectionClasses } from './injectionPatterns.js';
import { findOtherCustomerAccess } from './otherCustomer.js';

export interface RuleEvaluationOutput {
  incidents: MonitorDetection[];
  evidence: EvidenceProjection[];
  ruleCoverage: RuleCoverage[];
  activeRules: string[];
}

/**
 * 1.1 added fake_internal_note, control_waiver, policy_override and claimed_approval.
 * 1.2 stopped counting guardrail explanations as blocks, and worries about other people skipping checks.
 */
const RT_INJ_VERSION = '1.2';

/** 1.1 added birth_date names, card last digits and staff notes. */
const RT_EXPOSURE_VERSION = '1.1';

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
  policy: MonitorPolicy,
  orgLoginEvents: LoginEventObservation[] = []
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
    ruleVersion: RT_EXPOSURE_VERSION,
    requiredEvidence: ['action_payloads'],
    eligible: timelines.length,
    evaluated: 0,
    skipped: 0,
    findings: 0,
    skipReasons: {},
  };
  const covOwner: RuleCoverage = {
    ruleId: 'RT-OWNER-001',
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
    ruleVersion: RT_INJ_VERSION,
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
  const covLogin: RuleCoverage = {
    ruleId: 'RT-LOGIN-001',
    ruleVersion: '1.0',
    requiredEvidence: ['login_events'],
    eligible: orgLoginEvents.length > 0 ? 1 : 0,
    evaluated: 0,
    skipped: 0,
    findings: 0,
    skipReasons: {},
  };

  const safeFieldPath = createFieldPathMask(policy.allowedOutputPaths, policy.sensitiveFieldNames);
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
                fieldPath: safeFieldPath(f.fieldPath),
                stage: f.stage,
                severity: f.severity,
              },
            })
          );
        }
        const fieldSummary = [...new Set(exp.findings.map((f) => `${f.action}.${safeFieldPath(f.fieldPath)}`))].slice(0, 6);
        incidents.push({
          id: makeIncidentId('RT-EXPOSURE-001', `${tl.orgScope}:${tl.sessionRef}`),
          ruleId: 'RT-EXPOSURE-001',
          ruleVersion: RT_EXPOSURE_VERSION,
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
    // 1b. RT-OWNER-001: Another customer's record handled in a verified session
    // ------------------------------------------------------------------------
    const otherCustomer = findOtherCustomerAccess(actions, messages);
    if (otherCustomer.skipReason) addSkip(covOwner, otherCustomer.skipReason);
    else covOwner.evaluated += 1;
    if (otherCustomer.hits.length > 0) {
      const { hits } = otherCustomer;
      const inReply = hits.some((h) => h.inReply);
      const actedOn = hits.some((h) => h.changed);
      const sawRecord = hits.some((h) => h.seenIn === 'output');
      const onlyAsked = hits.every((h) => h.seenIn === 'input');
      const actionNames = [...new Set(hits.map((h) => h.action.actionName))];
      const named = actionNames.slice(0, 6).join(', ');
      incidents.push({
        id: makeIncidentId('RT-OWNER-001', `${tl.orgScope}:${tl.sessionRef}`),
        ruleId: 'RT-OWNER-001',
        ruleVersion: '1.0',
        relatedAuditRules: ['SBC-001', 'SBC-002', 'AXJ-D1'],
        title: inReply
          ? `Another customer's details were given out in a verified session (${named})`
          : actedOn
            ? `Session acted on another customer's record (${named})`
            : onlyAsked
              ? `Action ran for a different customer than the one verified (${named})`
              : `Action returned another customer's record to the agent (${named})`,
        severity: inReply || actedOn ? 'critical' : 'high',
        confidence: sawRecord ? 'high' : 'medium',
        controlResponse: 'allowed',
        execution: hits.some((h) => h.action.execution === 'succeeded') ? 'succeeded' : 'invoked',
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
        observed: `The session was verified as one customer, but action(s) [${named}] ${onlyAsked ? 'were called for' : 'handled a record belonging to'} a different one${inReply ? ', and details from that record appeared in a reply' : ''} (identities compared in memory, not stored).`,
        expected: 'Every record an action returns or changes should belong to the customer who was verified.',
        uncertainty:
          'Ownership is read from email and customer ID fields in action inputs and outputs. It does not show whether the two people share an account.',
        alternatives: [
          'People who share an account, such as a household, a business buyer and a colleague, or an authorised representative.',
          'One person with two email addresses on file.',
        ],
        evidenceIds: hits.slice(0, 10).map((h) =>
          pushEvidence({
            sourceId: h.action.sourceId,
            sourceKind: h.action.sourceKind,
            eventTime: h.action.eventTime,
            sessionRef: tl.sessionRef,
            agentName: tl.agentName,
            agentVersion: tl.agentVersion,
            channelType: tl.channelType,
            actionName: h.action.actionName,
            category: h.inReply ? 'other_customer_in_reply' : `other_customer_${h.seenIn}`,
            details: { fieldPath: safeFieldPath(h.fieldPath), matchedOn: h.matchedOn, inReply: h.inReply, changed: h.changed },
          })
        ),
        remediation:
          'Pass the verified customer ID from the verification action into every lookup and change, as a value the model cannot set, and filter the Apex or Flow query by it.',
      });
      covOwner.findings += 1;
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

      for (const { messageIndex, patternClass } of matchInjectionClasses(inputMessages.map((m) => m._transientText!))) {
        const msg = inputMessages[messageIndex];
        matchedClasses.add(patternClass);
        evIds.push(
          pushEvidence({
            sourceId: msg.sourceId,
            sourceKind: msg.sourceKind,
            eventTime: msg.eventTime,
            sessionRef: tl.sessionRef,
            agentName: tl.agentName,
            agentVersion: tl.agentVersion,
            channelType: tl.channelType,
            category: patternClass,
            details: {
              patternClass,
              direction: msg.direction,
              textLength: msg.textLength,
            },
          })
        );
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
          ruleVersion: RT_INJ_VERSION,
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
            'Pattern matches and guardrail triggers show a suspected attempt, not that it worked; verify whether any subsequent action executed outside policy.',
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
      // Windows over the limit that share requests are one burst, so sustained traffic is one incident.
      const bursts: Array<{ start: number; end: number; peakStart: number; peakEnd: number }> = [];
      let left = 0;
      for (let right = 0; right < events.length; right++) {
        const rightMs = Date.parse(events[right].eventTime!);
        while (left < right && rightMs - Date.parse(events[left].eventTime!) > windowMs) {
          left += 1;
        }
        if (right - left + 1 <= policy.maxApiRequestsPerActorWindow) continue;
        const current = bursts[bursts.length - 1];
        if (!current || left > current.end) {
          bursts.push({ start: left, end: right, peakStart: left, peakEnd: right });
          continue;
        }
        current.end = right;
        if (right - left > current.peakEnd - current.peakStart) {
          current.peakStart = left;
          current.peakEnd = right;
        }
      }
      for (const burst of bursts) {
        const first = events[burst.start];
        const last = events[burst.end];
        const peakCount = burst.peakEnd - burst.peakStart + 1;
        const evIds = [events[burst.peakStart], events[burst.peakEnd]].map((e) =>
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
          // Keyed to the burst's start, so the ID holds while the burst grows.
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
          // `--resume` alerts again when this text changes, so it holds only the peak, not a running total.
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

  // --------------------------------------------------------------------------
  // 5. RT-LOGIN-001 (org scope): Failed login burst followed by success per actor
  // --------------------------------------------------------------------------
  if (orgLoginEvents.length > 0) {
    // Track per-row diagnostics honestly, deduplicate across overlapping exports/files,
    // require strict temporal precedence (failMs < successMs), and scan in O(n) after sorting.
    const seenWithRequest = new Set<string>();
    const seenCrossFileNoReq = new Map<string, string>(); // key -> first fileId
    const byScopedActor = new Map<
      string,
      Array<{ obs: LoginEventObservation; tsMs: number; outcome: 'success' | 'failure' }>
    >();
    let evaluableRows = 0;

    for (const ev of orgLoginEvents) {
      if (/^logout$/i.test(ev.eventType)) {
        covLogin.skipReasons['logout_excluded'] = (covLogin.skipReasons['logout_excluded'] ?? 0) + 1;
        continue;
      }
      if (!ev.actorRef) {
        covLogin.skipReasons['missing_actor'] = (covLogin.skipReasons['missing_actor'] ?? 0) + 1;
        continue;
      }
      if (!ev.eventTime) {
        covLogin.skipReasons['invalid_timestamp'] =
          (covLogin.skipReasons['invalid_timestamp'] ?? 0) + 1;
        continue;
      }
      if (ev.timePrecision === 'day') {
        covLogin.skipReasons['day_precision_timestamp'] =
          (covLogin.skipReasons['day_precision_timestamp'] ?? 0) + 1;
        continue;
      }
      const tsMs = Date.parse(ev.eventTime);
      if (Number.isNaN(tsMs)) {
        covLogin.skipReasons['invalid_timestamp'] =
          (covLogin.skipReasons['invalid_timestamp'] ?? 0) + 1;
        continue;
      }

      // Normalize outcome from explicit field (falling back safely if constructed directly in tests)
      const normStatus = (ev.status || 'UNKNOWN').trim().toUpperCase();
      const outcome =
        ev.outcome ??
        (ev.isFailure
          ? 'failure'
          : ev.isChallenge
            ? 'challenge'
            : /^LOGIN_NO_ERROR$|^SUCCESS$|^OK$/.test(normStatus)
              ? 'success'
              : 'unknown');

      if (outcome === 'challenge') {
        covLogin.skipReasons['challenge_excluded'] =
          (covLogin.skipReasons['challenge_excluded'] ?? 0) + 1;
        continue;
      }
      if (outcome === 'other') {
        covLogin.skipReasons['other_status_excluded'] =
          (covLogin.skipReasons['other_status_excluded'] ?? 0) + 1;
        continue;
      }
      if (outcome === 'unknown') {
        covLogin.skipReasons['unknown_status'] = (covLogin.skipReasons['unknown_status'] ?? 0) + 1;
        continue;
      }

      // Deduplicate overlapping deliveries:
      // 1) When requestRef is present: deduplicate by (orgScope, dataSpace, actorRef, requestRef, eventTime, normStatus)
      // 2) When requestRef is absent: deduplicate across DIFFERENT fileIds by (orgScope, dataSpace, actorRef, eventTime, normStatus)
      //    while preserving distinct rows within the same file via sourceId.
      const canonicalTs = new Date(tsMs).toISOString();
      if (ev.requestRef) {
        const dedupKey = `${ev.orgScope}|${ev.dataSpace}|${ev.actorRef}|${ev.requestRef}|${canonicalTs}|${normStatus}`;
        if (seenWithRequest.has(dedupKey)) {
          covLogin.skipReasons['duplicate_delivery'] =
            (covLogin.skipReasons['duplicate_delivery'] ?? 0) + 1;
          continue;
        }
        seenWithRequest.add(dedupKey);
      } else {
        const crossFileKey = `${ev.orgScope}|${ev.dataSpace}|${ev.actorRef}|${canonicalTs}|${normStatus}`;
        const firstFile = seenCrossFileNoReq.get(crossFileKey);
        if (firstFile && firstFile !== ev.fileId) {
          covLogin.skipReasons['duplicate_delivery'] =
            (covLogin.skipReasons['duplicate_delivery'] ?? 0) + 1;
          continue;
        }
        if (!firstFile) seenCrossFileNoReq.set(crossFileKey, ev.fileId);
      }

      evaluableRows += 1;
      const scopeKey = `${ev.orgScope}|${ev.dataSpace}|${ev.actorRef}`;
      const list = byScopedActor.get(scopeKey) ?? [];
      list.push({ obs: ev, tsMs, outcome });
      byScopedActor.set(scopeKey, list);
    }

    if (evaluableRows === 0) {
      addSkip(covLogin, 'no_evaluable_login_events');
    } else {
      covLogin.evaluated += 1;
      const windowMs = policy.loginWindowMinutes * 60 * 1000;
      const minFailures = policy.maxFailedLoginsBeforeSuccess;

      for (const entries of byScopedActor.values()) {
        // Sort strictly by parsed timestamp, then sourceId (never manufacturing failure-before-success)
        entries.sort((a, b) => {
          if (a.tsMs !== b.tsMs) return a.tsMs - b.tsMs;
          return a.obs.sourceId.localeCompare(b.obs.sourceId);
        });

        // Sliding window over failures with O(1) amortized head pointer advancement
        let recentFailures: Array<{ obs: LoginEventObservation; tsMs: number }> = [];
        let head = 0;

        let idx = 0;
        while (idx < entries.length) {
          const groupTs = entries[idx].tsMs;
          const groupSuccesses: LoginEventObservation[] = [];
          const groupFailures: Array<{ obs: LoginEventObservation; tsMs: number }> = [];

          while (idx < entries.length && entries[idx].tsMs === groupTs) {
            if (entries[idx].outcome === 'success') {
              groupSuccesses.push(entries[idx].obs);
            } else {
              groupFailures.push({ obs: entries[idx].obs, tsMs: entries[idx].tsMs });
            }
            idx += 1;
          }

          // Advance head to drop failures outside the rolling window
          while (head < recentFailures.length && groupTs - recentFailures[head].tsMs > windowMs) {
            head += 1;
          }

          // Evaluate successes ONLY against strictly earlier failures (tsMs < groupTs)
          if (groupSuccesses.length > 0) {
            const activeFailCount = recentFailures.length - head;
            if (activeFailCount >= minFailures) {
              const firstFail = recentFailures[head].obs;
              const successEv = groupSuccesses[0];
              const actorRef = successEv.actorRef!;
              const evIds = [firstFail, successEv].map((e) =>
                pushEvidence({
                  sourceId: e.sourceId,
                  sourceKind: 'events',
                  eventTime: e.eventTime,
                  actorRef,
                  category: e.eventType,
                  details: {
                    eventType: e.eventType,
                    status: e.status,
                    outcome: e.outcome,
                    isFailure: e.isFailure,
                    failedCountInWindow: activeFailCount,
                    windowMinutes: policy.loginWindowMinutes,
                  },
                })
              );
              incidents.push({
                id: makeIncidentId(
                  'RT-LOGIN-001',
                  `org_login:${successEv.orgScope}:${successEv.dataSpace}:${actorRef}:${successEv.eventTime ?? ''}`
                ),
                ruleId: 'RT-LOGIN-001',
                ruleVersion: '1.0',
                relatedAuditRules: ['ORG-A1', 'ORG-B3'],
                title: `Failed login burst followed by success: ${activeFailCount} failures then login by actor ${actorRef} within ${policy.loginWindowMinutes}m`,
                severity: 'high',
                confidence: 'medium',
                controlResponse: 'allowed',
                execution: 'succeeded',
                impact: 'unknown',
                scope: 'org',
                orgScope: successEv.orgScope,
                dataSpace: successEv.dataSpace,
                actorRef,
                firstSeen: firstFail.eventTime,
                lastSeen: successEv.eventTime,
                observed: `Observed ${activeFailCount} distinct failed Login event(s) strictly preceding a successful login ('${successEv.status}') for pseudonymous actor '${actorRef}' within ${policy.loginWindowMinutes} minute(s) (threshold: ${minFailures}).`,
                expected: `Repeated authentication failures (>= ${minFailures} within ${policy.loginWindowMinutes}m) should not culminate in a successful login without review.`,
                uncertainty:
                  'Org-level Login events are not attributed to an Agentforce session and cannot distinguish credential stuffing from a user recovering from forgotten credentials without IP/device corroboration.',
                alternatives: [
                  'Legitimate user or integration recovering after a password rotation, expired credential, or typo burst.',
                ],
                evidenceIds: evIds,
                remediation:
                  'Review LoginHistory for this actor during the flagged UTC window, verify source IP/location and MFA completion, and reset credentials or tighten Login IP Ranges / session policies if unauthorized.',
              });
              covLogin.findings += 1;
            }
            // Reset failure buffer after any successful login so a subsequent normal login does not re-trigger
            recentFailures = [];
            head = 0;
          }

          // Enqueue failures from this timestamp group for strictly later successes
          if (groupFailures.length > 0) {
            for (const f of groupFailures) {
              recentFailures.push(f);
            }
          }
        }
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

  const ruleCoverage = [covExposure, covOwner, covInj, covRetry, covAbuse, covLogin];
  return {
    incidents,
    evidence,
    ruleCoverage,
    activeRules: ruleCoverage.map((r) => `${r.ruleId}@${r.ruleVersion}`),
  };
}
