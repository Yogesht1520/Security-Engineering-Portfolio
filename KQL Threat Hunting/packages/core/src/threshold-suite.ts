import fs from 'node:fs';
import path from 'node:path';
import { evaluateKqlQuery } from './kql-evaluator.js';
import { KustoClient } from './kusto-client.js';
import type { TableSchema } from './schema-loader.js';
import { runQueryInKustoEmulator } from './test-runner.js';

export interface ThresholdBoundaryCase {
  huntId: string;
  queryRelPath: string;
  caseName: string;
  table: string;
  expectedRows: number;
  buildDataset: () => Map<string, Record<string, any>[]>;
}

export interface ThresholdBoundaryResult {
  huntId: string;
  caseName: string;
  table: string;
  expectedRows: number;
  actualRows: number;
  passed: boolean;
  engine: 'kusto-emulator' | 'in-memory-kql-interpreter';
  durationMs: number;
}

function buildBeacons(deltasMs: number[]): Record<string, any>[] {
  let t = Date.parse('2026-11-05T08:00:00.000Z');
  return deltasMs.map((d) => {
    t += d;
    return {
      Timestamp: new Date(t).toISOString(),
      DeviceName: 'WS-BOUNDARY.contoso.test',
      ActionType: 'ConnectionSuccess',
      InitiatingProcessFileName: 'agent.exe',
      InitiatingProcessId: 500,
      InitiatingProcessCreationTime: '2026-11-05T07:59:00.000Z',
      RemoteIP: '203.0.113.88',
      RemotePort: 443,
      RemoteUrl: 'https://cdn.example'
    };
  });
}

function buildRdpEvents(n: number): Record<string, any>[] {
  return Array.from({ length: n }, (_, i) => ({
    Timestamp: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 30_000).toISOString(),
    DeviceName: `SRV-0${i + 1}.contoso.test`,
    ActionType: 'LogonSuccess',
    LogonType: 'RemoteInteractive',
    RemoteIP: '198.51.100.25',
    RemoteDeviceName: 'WS-01',
    AccountName: 'admin_user',
    IsLocalAdmin: true
  }));
}

function buildAzureDeletions(n: number): Record<string, any>[] {
  return Array.from({ length: n }, (_, i) => ({
    TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 30_000).toISOString(),
    OperationNameValue: 'Microsoft.Compute/virtualMachines/delete',
    ActivityStatusValue: 'Succeeded',
    Caller: 'admin@contoso.test',
    CallerIpAddress: '198.51.100.10',
    ResourceGroup: 'rg-prod',
    SubscriptionId: 'sub-1'
  }));
}

function buildMassRenames(n: number): Record<string, any>[] {
  return Array.from({ length: n }, (_, i) => ({
    Timestamp: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 1_000).toISOString(),
    DeviceName: 'DC-01.contoso.test',
    ActionType: 'FileRenamed',
    FileName: `doc_${i}.docx.locked`,
    PreviousFileName: `doc_${i}.docx`,
    FolderPath: 'C:\\Shares',
    InitiatingProcessFileName: 'encryptor.exe',
    InitiatingProcessCommandLine: 'encryptor.exe',
    InitiatingProcessAccountName: 'user'
  }));
}

function buildSpraySignins(distinctUsers: number, totalEvents: number): Record<string, any>[] {
  return Array.from({ length: totalEvents }, (_, i) => ({
    TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 1_000).toISOString(),
    UserPrincipalName: `u${i % distinctUsers}@contoso.test`,
    IPAddress: '203.0.113.50',
    ResultType: '50126',
    AppDisplayName: 'Office 365 Exchange Online',
    UserAgent: 'python'
  }));
}

export const THRESHOLD_BOUNDARY_CASES: ThresholdBoundaryCase[] = [
  {
    huntId: 'HB-C2-001',
    queryRelPath: 'hunts/c2/T1071-regular-beaconing.kql',
    caseName: 'below_threshold_14_intervals',
    table: 'DeviceNetworkEvents',
    expectedRows: 0,
    buildDataset: () => new Map([['DeviceNetworkEvents', buildBeacons(Array(15).fill(60_000))]])
  },
  {
    huntId: 'HB-C2-001',
    queryRelPath: 'hunts/c2/T1071-regular-beaconing.kql',
    caseName: 'high_jitter_16_intervals_cv_above_0.35',
    table: 'DeviceNetworkEvents',
    expectedRows: 0,
    buildDataset: () =>
      new Map([
        [
          'DeviceNetworkEvents',
          buildBeacons([
            10000, 180000, 5000, 240000, 15000, 300000, 8000, 210000,
            12000, 250000, 7000, 190000, 9000, 270000, 11000, 220000, 6000
          ])
        ]
      ])
  },
  {
    huntId: 'HB-C2-001',
    queryRelPath: 'hunts/c2/T1071-regular-beaconing.kql',
    caseName: 'at_threshold_15_regular_intervals',
    table: 'DeviceNetworkEvents',
    expectedRows: 1,
    buildDataset: () => new Map([['DeviceNetworkEvents', buildBeacons(Array(16).fill(60_000))]])
  },
  {
    huntId: 'HB-LM-001',
    queryRelPath: 'hunts/lateral/T1021.001-rdp-lateral-movement.kql',
    caseName: 'below_threshold_3_hosts',
    table: 'DeviceLogonEvents',
    expectedRows: 0,
    buildDataset: () => new Map([['DeviceLogonEvents', buildRdpEvents(3)]])
  },
  {
    huntId: 'HB-LM-001',
    queryRelPath: 'hunts/lateral/T1021.001-rdp-lateral-movement.kql',
    caseName: 'at_threshold_4_hosts',
    table: 'DeviceLogonEvents',
    expectedRows: 1,
    buildDataset: () => new Map([['DeviceLogonEvents', buildRdpEvents(4)]])
  },
  {
    huntId: 'HB-CL-004',
    queryRelPath: 'hunts/cloud/T1485-azure-resource-deletion.kql',
    caseName: 'below_threshold_2_deletions',
    table: 'AzureActivity',
    expectedRows: 0,
    buildDataset: () => new Map([['AzureActivity', buildAzureDeletions(2)]])
  },
  {
    huntId: 'HB-CL-004',
    queryRelPath: 'hunts/cloud/T1485-azure-resource-deletion.kql',
    caseName: 'at_threshold_3_deletions',
    table: 'AzureActivity',
    expectedRows: 1,
    buildDataset: () => new Map([['AzureActivity', buildAzureDeletions(3)]])
  },
  {
    huntId: 'HB-RW-002',
    queryRelPath: 'hunts/ransomware/T1486-mass-file-rename.kql',
    caseName: 'below_threshold_19_renames',
    table: 'DeviceFileEvents',
    expectedRows: 0,
    buildDataset: () => new Map([['DeviceFileEvents', buildMassRenames(19)]])
  },
  {
    huntId: 'HB-RW-002',
    queryRelPath: 'hunts/ransomware/T1486-mass-file-rename.kql',
    caseName: 'at_threshold_20_renames',
    table: 'DeviceFileEvents',
    expectedRows: 1,
    buildDataset: () => new Map([['DeviceFileEvents', buildMassRenames(20)]])
  },
  {
    huntId: 'HB-ID-001',
    queryRelPath: 'hunts/identity/T1110.003-password-spray.kql',
    caseName: 'single_account_20_retries_not_spray',
    table: 'SigninLogs',
    expectedRows: 0,
    buildDataset: () => new Map([['SigninLogs', buildSpraySignins(1, 20)]])
  },
  {
    huntId: 'HB-ID-001',
    queryRelPath: 'hunts/identity/T1110.003-password-spray.kql',
    caseName: 'below_threshold_9_accounts',
    table: 'SigninLogs',
    expectedRows: 0,
    buildDataset: () => new Map([['SigninLogs', buildSpraySignins(9, 9)]])
  },
  {
    huntId: 'HB-ID-001',
    queryRelPath: 'hunts/identity/T1110.003-password-spray.kql',
    caseName: 'at_threshold_10_accounts',
    table: 'SigninLogs',
    expectedRows: 1,
    buildDataset: () => new Map([['SigninLogs', buildSpraySignins(10, 10)]])
  }
];

/**
 * Executes all 5 threshold-boundary suites (12 cases) against either the real
 * Kusto emulator (when online & tableSchemas provided) or the in-memory evaluator.
 */
export async function runThresholdBoundarySuite(
  rootDir: string,
  options?: {
    kusto?: KustoClient;
    tableSchemas?: Map<string, TableSchema>;
    useKusto?: boolean;
  }
): Promise<ThresholdBoundaryResult[]> {
  const useKusto = Boolean(options?.useKusto && options?.kusto && options?.tableSchemas);
  const engine: ThresholdBoundaryResult['engine'] = useKusto
    ? 'kusto-emulator'
    : 'in-memory-kql-interpreter';

  const results: ThresholdBoundaryResult[] = [];
  for (const tc of THRESHOLD_BOUNDARY_CASES) {
    const queryText = fs.readFileSync(path.join(rootDir, tc.queryRelPath), 'utf8');
    const dataset = tc.buildDataset();
    const startMs = Date.now();
    const rows = useKusto
      ? await runQueryInKustoEmulator(options!.kusto!, dataset, options!.tableSchemas!, queryText)
      : evaluateKqlQuery(queryText, dataset);
    const durationMs = Date.now() - startMs;

    results.push({
      huntId: tc.huntId,
      caseName: tc.caseName,
      table: tc.table,
      expectedRows: tc.expectedRows,
      actualRows: rows.length,
      passed: rows.length === tc.expectedRows,
      engine,
      durationMs
    });
  }

  return results;
}

