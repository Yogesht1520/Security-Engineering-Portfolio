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

export async function runQueryInKustoEmulator(
  kusto: KustoClient,
  dataset: Map<string, Record<string, any>[]>,
  tableSchemas: Map<string, TableSchema>,
  queryText: string
): Promise<Record<string, any>[]> {
  for (const [tableName, rows] of dataset.entries()) {
    const schema = tableSchemas.get(tableName);
    if (!schema) {
      throw new Error(`Missing table schema for '${tableName}' during Kusto emulator ingestion`);
    }

    await kusto.dropTableIfExists(tableName);
    await kusto.createTable(tableName, schema.columns);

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

