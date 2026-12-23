/**
 * Generic session timeline reconstruction & org-event separation (M1).
 *
 * Invariants:
 * - Groups session-scoped observations by `(orgScope, dataSpace, sessionRef)`.
 * - Never attributes unlinked org-level `EventLogFile` events (`api_event`, `login_event`)
 *   to an agent session.
 * - Orders by `eventTime` (and explicit causal `parentId` when present within the session),
 *   counting timestamp ties without causal links as `orderingAmbiguities`.
 * - Enforces `MAX_SESSION_EVENTS` per session and marks `truncated = true` instead of silently dropping.
 */

import {
  ApiEventObservation,
  EvidenceClass,
  LoginEventObservation,
  MessageObservation,
  MonitorObservation,
  SessionTimeline,
} from './contracts.js';
import { MAX_SESSION_EVENTS } from './privacy.js';

export interface ReconstructedTelemetry {
  timelines: SessionTimeline[];
  orgApiEvents: ApiEventObservation[];
  orgLoginEvents: LoginEventObservation[];
  observedWindow?: { start?: string; end?: string };
  truncatedSessions: number;
}

export interface TimelineFilterOptions {
  since?: string;
  until?: string;
  agent?: string;
  ignoreChannels?: string[];
  maxSessionEvents?: number;
  /** Keep a session's activity from before `since`, so a session that spans two resumed scans is judged whole. */
  keepSessionHistory?: boolean;
}

function inWindow(iso: string | undefined, sinceMs?: number, untilMs?: number): boolean {
  if (!sinceMs && !untilMs) return true;
  if (!iso) return true; // Keep untimestamped observations visible rather than silently dropping
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) return true;
  if (sinceMs !== undefined && ms < sinceMs) return false;
  if (untilMs !== undefined && ms >= untilMs) return false;
  return true;
}

/**
 * Returns, per session, the opening interaction when it holds only agent messages. An agent's greeting runs no
 * steps, so it is not a tracing gap. Needs every message in the session to be timestamped and tied to an
 * interaction, and is computed before window filtering so a mid-session turn never looks like the opening one.
 */
function findGreetingInteractions(observations: MonitorObservation[]): Map<string, string> {
  const messagesBySession = new Map<string, MessageObservation[]>();
  for (const o of observations) {
    if (o.kind !== 'message' || !o.sessionRef) continue;
    const list = messagesBySession.get(o.sessionRef) ?? [];
    list.push(o);
    messagesBySession.set(o.sessionRef, list);
  }

  const greetings = new Map<string, string>();
  for (const [sessionRef, messages] of messagesBySession) {
    if (messages.some((m) => !m.eventTime || !m.interactionRef)) continue;
    const first = messages.reduce((a, b) => (b.eventTime! < a.eventTime! ? b : a));
    const opening = messages.filter((m) => m.interactionRef === first.interactionRef);
    const others = messages.filter((m) => m.interactionRef !== first.interactionRef);
    if (
      opening.every((m) => m.direction === 'output') &&
      others.every((m) => m.eventTime! > first.eventTime!)
    ) {
      greetings.set(sessionRef, first.interactionRef!);
    }
  }
  return greetings;
}

export function reconstructTimelines(
  observations: MonitorObservation[],
  turnInteractionsBySession: Map<string, Set<string>>,
  options: TimelineFilterOptions = {}
): ReconstructedTelemetry {
  const sinceMs = options.since ? Date.parse(options.since) : undefined;
  const untilMs = options.until ? Date.parse(options.until) : undefined;
  const agentFilter = options.agent?.trim().toLowerCase();
  const ignoreChannels = new Set((options.ignoreChannels ?? []).map((c) => c.toLowerCase()));
  const maxEvents = options.maxSessionEvents ?? MAX_SESSION_EVENTS;

  const bySessionKey = new Map<string, MonitorObservation[]>();
  const orgApiEvents: ApiEventObservation[] = [];
  const orgLoginEvents: LoginEventObservation[] = [];

  let minTime: string | undefined;
  let maxTime: string | undefined;
  const trackTime = (iso?: string): void => {
    if (!iso) return;
    if (!minTime || iso < minTime) minTime = iso;
    if (!maxTime || iso > maxTime) maxTime = iso;
  };

  for (const obs of observations) {
    const lowerMs = options.keepSessionHistory && obs.sessionRef ? undefined : sinceMs;
    if (!inWindow(obs.eventTime, lowerMs, untilMs)) continue;
    trackTime(obs.eventTime);

    if (obs.kind === 'api_event') {
      orgApiEvents.push(obs);
      continue;
    }
    if (obs.kind === 'login_event') {
      orgLoginEvents.push(obs);
      continue;
    }
    if (!obs.sessionRef) continue;

    const key = `${obs.orgScope}\u0000${obs.dataSpace}\u0000${obs.sessionRef}`;
    const list = bySessionKey.get(key) ?? [];
    list.push(obs);
    bySessionKey.set(key, list);
  }

  const greetings = findGreetingInteractions(observations);
  const timelines: SessionTimeline[] = [];
  let truncatedSessions = 0;

  for (const rawList of bySessionKey.values()) {
    const first = rawList[0];
    const agentName = rawList.find((o) => o.agentName)?.agentName;
    const agentVersion = rawList.find((o) => o.agentVersion)?.agentVersion;
    const channelType = rawList.find((o) => o.channelType)?.channelType;

    if (agentFilter && (!agentName || agentName.toLowerCase() !== agentFilter)) {
      continue;
    }
    if (channelType && ignoreChannels.has(channelType.toLowerCase())) {
      continue;
    }

    // Sort deterministically by eventTime, then sequence, then sourceId
    const sorted = [...rawList].sort((a, b) => {
      if (a.eventTime && b.eventTime && a.eventTime !== b.eventTime) {
        return a.eventTime.localeCompare(b.eventTime);
      }
      if (a.sequence !== undefined && b.sequence !== undefined && a.sequence !== b.sequence) {
        return a.sequence - b.sequence;
      }
      return a.sourceId.localeCompare(b.sourceId);
    });

    // Count timestamp ties without an explicit causal parent link
    let orderingAmbiguities = 0;
    const idSet = new Set(sorted.map((o) => o.sourceId));
    for (let i = 1; i < sorted.length; i++) {
      const prev = sorted[i - 1];
      const curr = sorted[i];
      if (
        prev.eventTime &&
        curr.eventTime &&
        prev.eventTime === curr.eventTime &&
        (!curr.parentId || !idSet.has(curr.parentId))
      ) {
        orderingAmbiguities += 1;
      }
    }

    const truncated = sorted.length > maxEvents;
    if (truncated) truncatedSessions += 1;
    const bounded = truncated ? sorted.slice(0, maxEvents) : sorted;

    const evidenceSet = new Set<EvidenceClass>(['session_metadata']);
    if (agentName) evidenceSet.add('agent_attribution');
    let hasEndMarker = false;
    let startTime: string | undefined;
    let endTime: string | undefined;
    const interactionsWithSteps = new Set<string>();

    for (const o of bounded) {
      if (o.eventTime) {
        if (!startTime || o.eventTime < startTime) startTime = o.eventTime;
        if (!endTime || o.eventTime > endTime) endTime = o.eventTime;
      }
      if (o.kind === 'message') evidenceSet.add('messages');
      else if (o.kind === 'action_invocation') {
        evidenceSet.add('action_steps');
        if (o.hasStructuredOutput || o._transientOutput !== undefined) {
          evidenceSet.add('action_payloads');
        }
        if (o.interactionRef) interactionsWithSteps.add(o.interactionRef);
      } else if (o.kind === 'llm_step') {
        evidenceSet.add('llm_steps');
        if (o.interactionRef) interactionsWithSteps.add(o.interactionRef);
      } else if (o.kind === 'guardrail') {
        evidenceSet.add('guardrails');
        if (o.interactionRef) interactionsWithSteps.add(o.interactionRef);
      } else if (o.kind === 'variable_update') {
        evidenceSet.add('variable_updates');
        if (o.interactionRef) interactionsWithSteps.add(o.interactionRef);
      } else if (o.kind === 'session_end') {
        hasEndMarker = true;
      }
    }

    const turnInts = turnInteractionsBySession.get(first.sessionRef!) ?? new Set<string>();
    let missingStepTurns = 0;
    for (const intRef of turnInts) {
      if (interactionsWithSteps.has(intRef) || greetings.get(first.sessionRef!) === intRef) continue;
      missingStepTurns += 1;
    }

    timelines.push({
      orgScope: first.orgScope,
      dataSpace: first.dataSpace,
      sessionRef: first.sessionRef!,
      agentName,
      agentVersion,
      channelType,
      startTime,
      endTime: hasEndMarker ? endTime : undefined,
      hasEndMarker,
      observations: bounded,
      availableEvidence: [...evidenceSet],
      orderingAmbiguities,
      missingStepTurns,
      truncated,
    });
  }

  timelines.sort((a, b) => (a.startTime ?? '').localeCompare(b.startTime ?? ''));
  orgApiEvents.sort((a, b) => (a.eventTime ?? '').localeCompare(b.eventTime ?? ''));
  orgLoginEvents.sort((a, b) => (a.eventTime ?? '').localeCompare(b.eventTime ?? ''));

  return {
    timelines,
    orgApiEvents,
    orgLoginEvents,
    ...(minTime || maxTime ? { observedWindow: { start: minTime, end: maxTime } } : {}),
    truncatedSessions,
  };
}
