import fs from 'node:fs';
import path from 'node:path';
import YAML from 'yaml';
import { KustoClient } from './kusto-client.js';
import type { TableSchema } from './schema-loader.js';

export interface TestExpectation {
  min_rows?: number;
  max_rows?: number;
  contains?: Record<string, any>;
}

export interface HuntTestCase {
  dataset: string;
  expect: TestExpectation;
}

export interface TestResult {
  huntId: string;
  dataset: string;
  passed: boolean;
  actualRows: number;
  errors: string[];
}

/**
 * Shifts synthetic event timestamps so the latest event is 60s before current UTC time.
 * This allows real Kusto `ago()` filters to evaluate genuinely while preserving all
 * relative inter-event deltas, sliding correlation windows, and process creation times.
 */
export function shiftDatasetTimestampsToRecent(
  dataset: Map<string, Record<string, any>[]>,
  nowMs: number = Date.now()
): Map<string, Record<string, any>[]> {
  let maxTs = -Infinity;
  for (const rows of dataset.values()) {
    for (const row of rows) {
      const raw = row.Timestamp ?? row.TimeGenerated;
      if (raw) {
        const ms = Date.parse(String(raw));
        if (!isNaN(ms) && ms > maxTs) maxTs = ms;
      }
    }
  }

  if (maxTs === -Infinity) return dataset;

  // Align latest event to 60s before current UTC time, avoiding 10m/30m/1h/2h bin() boundaries
  // so short threshold bursts are never split across wall-clock bin edges during Kusto CI runs.
  let targetMaxTs = nowMs - 60_000;
  const rem10m = targetMaxTs % (10 * 60_000);
  if (rem10m < 2 * 60_000) {
    targetMaxTs = targetMaxTs - rem10m - 5_000;
  }
  const offsetMs = targetMaxTs - maxTs;
  const shifted = new Map<string, Record<string, any>[]>();
  const timeCols = ['Timestamp', 'TimeGenerated', 'InitiatingProcessCreationTime'];

  for (const [tbl, rows] of dataset.entries()) {
    shifted.set(
      tbl,
      rows.map(row => {
        const copy = { ...row };
        for (const col of timeCols) {
          if (copy[col]) {
            const ms = Date.parse(String(copy[col]));
            if (!isNaN(ms)) {
              copy[col] = new Date(ms + offsetMs).toISOString();
            }
          }
        }
        return copy;
      })
    );
  }

  return shifted;
}

export async function runQueryInKustoEmulator(
  kusto: KustoClient,
  dataset: Map<string, Record<string, any>[]>,
  tableSchemas: Map<string, TableSchema>,
  queryText: string
): Promise<Record<string, any>[]> {
  const preparedDataset = shiftDatasetTimestampsToRecent(dataset);

  for (const tableName of preparedDataset.keys()) {
    if (!tableSchemas.has(tableName)) {
      throw new Error(`Missing table schema for '${tableName}' during Kusto emulator ingestion`);
    }
  }

  // Ensure all 12 Microsoft schema tables exist in Kusto (even when a scenario has 0 rows for a table)
  for (const [tableName, schema] of tableSchemas.entries()) {
    await kusto.dropTableIfExists(tableName);
    await kusto.createTable(tableName, schema.columns);

    const rows = preparedDataset.get(tableName) || [];
    if (rows.length > 0) {
      await kusto.ingestRows(
        tableName,
        schema.columns.map(c => c.name),
        rows
      );
    }
  }

  return kusto.executeQuery(queryText);
}

function matchesExpectedValue(actual: any, expected: any): boolean {
  if (expected === null) {
    return actual === null;
  }
  if (expected === undefined) {
    return actual === undefined;
  }

  // Explicit assertion operators when needed (e.g. { $contains: "..." }, { $gte: 10 })
  if (typeof expected === 'object' && !Array.isArray(expected)) {
    const keys = Object.keys(expected);
    if (keys.some(k => k.startsWith('$'))) {
      if ('$contains' in expected) {
        if (typeof actual !== 'string' || typeof expected.$contains !== 'string') return false;
        return actual.toLowerCase().includes(expected.$contains.toLowerCase());
      }
      if ('$gte' in expected) {
        const num = Number(actual);
        return actual !== null && actual !== undefined && actual !== '' && !isNaN(num) && num >= Number(expected.$gte);
      }
      if ('$includes' in expected) {
        if (!Array.isArray(actual)) return false;
        return actual.some(item => matchesExpectedValue(item, expected.$includes));
      }
    }

    // Dynamic object partial structural matching (verifies expected keys while permitting additional keys)
    if (typeof actual !== 'object' || actual === null || Array.isArray(actual)) return false;
    const expKeys = Object.keys(expected);
    return expKeys.every(k => matchesExpectedValue(actual[k], expected[k]));
  }

  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) return false;
    return expected.every((item, idx) => matchesExpectedValue(actual[idx], item));
  }

  if (actual === null || actual === undefined) {
    return false;
  }

  if (typeof expected === 'number') {
    const num = Number(actual);
    return actual !== '' && !isNaN(num) && num === expected;
  }

  if (typeof expected === 'boolean') {
    if (typeof actual === 'boolean') return actual === expected;
    const s = String(actual).trim().toLowerCase();
    return (expected && s === 'true') || (!expected && s === 'false');
  }

  // Default: normalized exact string equality (case-insensitive, trimmed)
  return String(actual).trim().toLowerCase() === String(expected).trim().toLowerCase();
}

export function evaluateAssertions(
  rows: Record<string, any>[],
  expect: TestExpectation
): { passed: boolean; errors: string[] } {
  const errors: string[] = [];

  if (expect.min_rows !== undefined && rows.length < expect.min_rows) {
    errors.push(`Expected at least ${expect.min_rows} rows, but got ${rows.length}`);
  }

  if (expect.max_rows !== undefined && rows.length > expect.max_rows) {
    errors.push(`Expected at most ${expect.max_rows} rows, but got ${rows.length}`);
  }

  if (expect.contains) {
    const entries = Object.entries(expect.contains);
    const sameRowMatch = rows.some(row =>
      entries.every(([key, expectedVal]) => matchesExpectedValue(row[key], expectedVal))
    );

    if (!sameRowMatch) {
      const expectedDesc = entries.map(([k, v]) => `${k}=${JSON.stringify(v)}`).join(', ');
      errors.push(`No single row matched all expected fields: { ${expectedDesc} }`);
    }
  }

  return {
    passed: errors.length === 0,
    errors
  };
}

