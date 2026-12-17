/**
 * Native Salesforce OrgClient abstraction over @salesforce/core Connection.
 * Replaces subprocess `sf data query` / `sf sobject describe` calls and makes
 * org auditors cleanly unit-testable via dependency injection.
 */

import type { Connection } from '@salesforce/core';

export type SoqlRecord = Record<string, unknown>;

export interface QueryPage {
  records?: SoqlRecord[];
  done?: boolean;
  nextRecordsUrl?: string;
}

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

/**
 * Follows Salesforce query pagination (`done === false` -> `nextRecordsUrl`) to
 * completion so later pages are never silently dropped. Throws if an incomplete
 * page omits `nextRecordsUrl` or if any subsequent page fails.
 */
export async function fetchAllQueryPages(
  firstPage: () => PromiseLike<QueryPage>,
  nextPage: (nextRecordsUrl: string) => PromiseLike<QueryPage>,
  maxPages = 200,
  maxRecords = 50_000
): Promise<SoqlRecord[]> {
  const all: SoqlRecord[] = [];
  const seenUrls = new Set<string>();
  let page = await firstPage();
  let pageCount = 0;

  while (true) {
    pageCount += 1;
    if (Array.isArray(page.records)) {
      if (all.length + page.records.length > maxRecords) {
        throw new Error(`Query result exceeded maximum record budget (${maxRecords})`);
      }
      all.push(...page.records);
    }
    if (page.done !== false) {
      return all;
    }
    const nextUrl = page.nextRecordsUrl;
    if (!nextUrl) {
      throw new Error('Incomplete Salesforce query result: done=false with missing nextRecordsUrl');
    }
    if (seenUrls.has(nextUrl)) {
      throw new Error(`Pagination loop detected on nextRecordsUrl: ${nextUrl}`);
    }
    if (pageCount >= maxPages) {
      throw new Error(`Query pagination exceeded maximum page limit (${maxPages})`);
    }
    seenUrls.add(nextUrl);
    page = await nextPage(nextUrl);
  }
}

export class SfOrgClient implements OrgClient {
  private readonly describeCache = new Map<string, Set<string>>();

  public constructor(
    private readonly conn: Connection,
    public readonly username: string
  ) {}

  public async query(soql: string): Promise<SoqlRecord[]> {
    return fetchAllQueryPages(
      () => this.conn.query<SoqlRecord>(soql),
      (url) => this.conn.queryMore<SoqlRecord>(url)
    );
  }

  public async toolingQuery(soql: string): Promise<SoqlRecord[]> {
    return fetchAllQueryPages(
      () => this.conn.tooling.query<SoqlRecord>(soql),
      (url) => this.conn.tooling.queryMore<SoqlRecord>(url)
    );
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
