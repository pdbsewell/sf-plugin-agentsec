/**
 * Native Salesforce OrgClient abstraction over @salesforce/core Connection.
 * Replaces subprocess `sf data query` / `sf sobject describe` calls and makes
 * org auditors cleanly unit-testable via dependency injection.
 */

import type { Connection } from '@salesforce/core';

export type SoqlRecord = Record<string, unknown>;

export interface OrgClient {
  readonly username: string;
  query(soql: string): Promise<SoqlRecord[]>;
  toolingQuery(soql: string): Promise<SoqlRecord[]>;
  describeFields(sobject: string, tooling?: boolean): Promise<Set<string>>;
  safeQuery(
    sobject: string,
    candidateFields: string[],
    options?: { where?: string; tooling?: boolean; limit?: number }
  ): Promise<{ records: SoqlRecord[]; error?: string }>;
}

export class SfOrgClient implements OrgClient {
  private readonly describeCache = new Map<string, Set<string>>();

  public constructor(
    private readonly conn: Connection,
    public readonly username: string
  ) {}

  public async query(soql: string): Promise<SoqlRecord[]> {
    const res = await this.conn.query<SoqlRecord>(soql);
    return res.records ?? [];
  }

  public async toolingQuery(soql: string): Promise<SoqlRecord[]> {
    const res = await this.conn.tooling.query<SoqlRecord>(soql);
    return res.records ?? [];
  }

  public async describeFields(sobject: string, tooling = false): Promise<Set<string>> {
    const key = `${tooling ? 'tooling:' : ''}${sobject}`;
    const cached = this.describeCache.get(key);
    if (cached) return cached;
    const desc = tooling
      ? await this.conn.tooling.describe(sobject)
      : await this.conn.describe(sobject);
    const fields = new Set<string>(
      (desc.fields ?? []).map((f) => f.name).filter((n): n is string => Boolean(n))
    );
    this.describeCache.set(key, fields);
    return fields;
  }

  public async safeQuery(
    sobject: string,
    candidateFields: string[],
    options: { where?: string; tooling?: boolean; limit?: number } = {}
  ): Promise<{ records: SoqlRecord[]; error?: string }> {
    const tooling = options.tooling ?? false;
    const limit = options.limit ?? 500;
    try {
      const available = await this.describeFields(sobject, tooling);
      const selected = candidateFields.filter((f) => available.has(f));
      if (selected.length === 0) {
        return {
          records: [],
          error: `query ${sobject}: object unavailable or none of the requested fields exist`,
        };
      }
      let soql = `SELECT ${selected.join(', ')} FROM ${sobject}`;
      if (options.where) soql += ` WHERE ${options.where}`;
      soql += ` LIMIT ${limit}`;
      const records = tooling ? await this.toolingQuery(soql) : await this.query(soql);
      return { records };
    } catch (err) {
      return {
        records: [],
        error: `query ${sobject}: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }
}
