import type { ApiEventObservation, MonitorObservation } from '../contracts.js';

type RowGroups = Map<string, ApiEventObservation[]>;

function addRow(groups: RowGroups, key: string, row: ApiEventObservation): void {
  const list = groups.get(key);
  if (list) list.push(row);
  else groups.set(key, [row]);
}

/**
 * Salesforce logs one API call in several event types (for example `ApiTotalUsage` and `RestApi`), usually with
 * timestamps a few milliseconds apart. For each request, keeps the rows of a single event type and removes the
 * rest in place. Rows that share a REQUEST_ID within one type are separate calls and are kept, except for exact
 * repeats across overlapping files. Requests by different actors are never merged. Returns the rows removed.
 */
export function dropDuplicateApiRows(observations: MonitorObservation[]): number {
  const byRequest = new Map<string, RowGroups>();
  for (const o of observations) {
    if (o.kind !== 'api_event' || !o.requestRef) continue;
    const byActor: RowGroups = byRequest.get(o.requestRef) ?? new Map();
    byRequest.set(o.requestRef, byActor);
    addRow(byActor, o.actorRef ?? '', o);
  }

  const dropped = new Set<MonitorObservation>();
  for (const byActor of byRequest.values()) {
    for (const [actor, rows] of byActor) {
      if (rows.length === 1 && byActor.size === 1) continue;
      const byType: RowGroups = new Map();
      for (const row of dropFileRepeats(rows, dropped)) {
        addRow(byType, row.eventType.toLowerCase(), row);
      }
      // Rows without an actor cannot be counted by the burst rule, so another type's attributed rows win.
      const attributed = [...byActor].filter(([a]) => a !== '').flatMap(([, r]) => r);
      if (actor === '' && attributed.length > 0) {
        const types = new Set(attributed.map((r) => r.eventType.toLowerCase()));
        for (const [type, typeRows] of byType) {
          if (types.has(type)) continue;
          typeRows.forEach((r) => dropped.add(r));
          byType.delete(type);
        }
      }
      // Most rows wins; the name breaks ties so the result never depends on file order.
      const [, ...others] = [...byType].sort(
        ([aType, a], [bType, b]) => b.length - a.length || aType.localeCompare(bType)
      );
      for (const [, typeRows] of others) typeRows.forEach((r) => dropped.add(r));
    }
  }

  if (dropped.size > 0) {
    const kept = observations.filter((o) => !dropped.has(o));
    observations.length = 0;
    for (const o of kept) observations.push(o);
  }
  return dropped.size;
}

/** Keeps one file's copy of rows with the same type and timestamp that appear in more than one file. */
function dropFileRepeats(rows: ApiEventObservation[], dropped: Set<MonitorObservation>): ApiEventObservation[] {
  const groups = new Map<string, RowGroups>();
  for (const row of rows) {
    const key = `${row.eventType.toLowerCase()}|${row.eventTime ?? ''}`;
    const byFile: RowGroups = groups.get(key) ?? new Map();
    groups.set(key, byFile);
    addRow(byFile, row.fileId, row);
  }
  const kept: ApiEventObservation[] = [];
  for (const byFile of groups.values()) {
    const [most, ...others] = [...byFile.values()].sort((a, b) => b.length - a.length);
    for (const row of most) kept.push(row);
    for (const copy of others) copy.forEach((r) => dropped.add(r));
  }
  return kept;
}
