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
  dataset: Map<string, Record<string, any>[]>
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

  // Align latest event to 60s before current UTC time so Kusto ago() filters evaluate accurately
  const offsetMs = Date.now() - 60_000 - maxTs;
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
    for (const [key, expectedVal] of Object.entries(expect.contains)) {
      const match = rows.some(r => {
        const val = r[key];
        if (val === undefined) return false;
        return String(val).toLowerCase().includes(String(expectedVal).toLowerCase());
      });
      if (!match) {
        errors.push(`No row contained field '${key}' with value '${expectedVal}'`);
      }
    }
  }

  return {
    passed: errors.length === 0,
    errors
  };
}

