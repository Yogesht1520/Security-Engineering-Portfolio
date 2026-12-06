import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import YAML from 'yaml';
import { evaluateKqlQuery } from '../src/kql-evaluator.js';
import { evaluateAssertions, runQueryInKustoEmulator, shiftDatasetTimestampsToRecent } from '../src/test-runner.js';
import { loadTableSchemas } from '../src/schema-loader.js';
import { KustoClient } from '../src/kusto-client.js';
import { loadScenarioFromFile, generateScenarioDataset, ALL_BASELINE_TABLES } from '../../datagen/src/index.js';

describe('Detection Integrity & Mutation Testing', () => {
  const rootDir = path.resolve(__dirname, '../../..');

  it('Pillar 1 (True Positive): HB-RW-001 detects ransomware shadow copy inhibition on attack dataset', () => {
    const scPath = path.join(rootDir, 'scenarios/03-ransomware-precursors.yml');
    const scenario = loadScenarioFromFile(scPath);
    const attackDataset = generateScenarioDataset(scenario);

    const kqlPath = path.join(rootDir, 'hunts/ransomware/T1490-shadow-copy-deletion.kql');
    const query = fs.readFileSync(kqlPath, 'utf8');

    const results = evaluateKqlQuery(query, attackDataset);

    // Scenario 03 injects 3 recovery inhibition commands: vssadmin, wmic, and bcdedit
    expect(results.length).toBeGreaterThanOrEqual(1);
    expect(results.some(r => r.FileName === 'vssadmin.exe')).toBe(true);
    expect(results.some(r => r.ProcessCommandLine.includes('delete shadows'))).toBe(true);
  });

  it('Pillar 2 (True Negative): HB-RW-001 produces zero alerts on benign baseline noise', () => {
    const baselineDataset = generateScenarioDataset({
      id: 'baseline-test',
      title: 'Enterprise Noise Baseline',
      seed: 42,
      window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
      baseline: {
        users: 50,
        tables: ['DeviceProcessEvents', 'SigninLogs', 'CloudAppEvents', 'DeviceRegistryEvents']
      },
      steps: []
    });

    const kqlPath = path.join(rootDir, 'hunts/ransomware/T1490-shadow-copy-deletion.kql');
    const query = fs.readFileSync(kqlPath, 'utf8');

    const baselineAlerts = evaluateKqlQuery(query, baselineDataset);
    expect(baselineAlerts.length).toBe(0);
  });

  it('Pillar 3 (Mutation / Failure Injection): Broken detection query fails positive assertion', () => {
    const scPath = path.join(rootDir, 'scenarios/03-ransomware-precursors.yml');
    const scenario = loadScenarioFromFile(scPath);
    const attackDataset = generateScenarioDataset(scenario);

    // Intentionally mutate detection condition to search for a non-existent utility
    const mutatedQuery = `
      let lookback = 3d;
      DeviceProcessEvents
      | where Timestamp > ago(lookback)
      | where FileName =~ "non_existent_antivirus_tool.exe"
      | where ProcessCommandLine has "delete shadows"
      | project Timestamp, DeviceName, FileName, ProcessCommandLine
    `;

    const mutatedResults = evaluateKqlQuery(mutatedQuery, attackDataset);

    // Proves that test harness is sensitive to logic errors and cannot pass spuriously
    const assertion = evaluateAssertions(mutatedResults, {
      min_rows: 1,
      contains: { FileName: 'vssadmin.exe' }
    });
    expect(assertion.passed).toBe(false);
  });

  it('Pillar 4 (Identity Correlation): HB-ID-001 correlates password spray failures with compromised login', () => {
    const scPath = path.join(rootDir, 'scenarios/01-password-spray-to-mailbox-rule.yml');
    const scenario = loadScenarioFromFile(scPath);
    const attackDataset = generateScenarioDataset(scenario);

    const kqlPath = path.join(rootDir, 'hunts/identity/T1110.003-password-spray.kql');
    const query = fs.readFileSync(kqlPath, 'utf8');

    const results = evaluateKqlQuery(query, attackDataset);

    expect(results.length).toBeGreaterThanOrEqual(1);
    const sprayCluster = results.find(r => r.SprayIP === '203.0.113.50');
    expect(sprayCluster).toBeDefined();
    expect(sprayCluster!.SprayedAccounts).toBeGreaterThanOrEqual(10);
    expect(sprayCluster!.CorrelationStatus).toBe('Direct Compromise Lead (Same IP)');
  });

  it('Pillar 5 (Geodesic & International Date Line): HB-ID-003 calculates true distance across +/-180 longitude', () => {
    const kqlPath = path.join(rootDir, 'hunts/identity/T1078-impossible-travel.kql');
    const query = fs.readFileSync(kqlPath, 'utf8');

    const dataset = new Map<string, Record<string, any>[]>([
      ['SigninLogs', [
        // Case A: International Date Line crossing (Fiji +178.0650 -> Samoa -172.1046, ~1150 km in 15 mins => >4000 km/h)
        {
          TimeGenerated: '2026-11-05T10:00:00.000Z',
          UserId: 'uid-dateline',
          UserPrincipalName: 'traveler@contoso.test',
          IPAddress: '198.51.100.10',
          ResultType: '0',
          Location: 'FJ',
          LocationDetails: { geoCoordinates: { latitude: -17.7134, longitude: 178.0650 } },
          AppDisplayName: 'Microsoft Teams',
          UserAgent: 'Mozilla/5.0'
        },
        {
          TimeGenerated: '2026-11-05T10:15:00.000Z',
          UserId: 'uid-dateline',
          UserPrincipalName: 'traveler@contoso.test',
          IPAddress: '203.0.113.77',
          ResultType: '0',
          Location: 'WS',
          LocationDetails: { geoCoordinates: { latitude: -13.7590, longitude: -172.1046 } },
          AppDisplayName: 'Office 365 Exchange Online',
          UserAgent: 'Mozilla/5.0'
        },
        // Case B: Plausible train travel (London -> Paris ~344 km in 4 hours => ~86 km/h, should NOT trigger)
        {
          TimeGenerated: '2026-11-05T08:00:00.000Z',
          UserId: 'uid-plausible',
          UserPrincipalName: 'commuter@contoso.test',
          IPAddress: '198.51.100.20',
          ResultType: '0',
          Location: 'GB',
          LocationDetails: { geoCoordinates: { latitude: 51.5074, longitude: -0.1278 } },
          AppDisplayName: 'Microsoft Teams',
          UserAgent: 'Mozilla/5.0'
        },
        {
          TimeGenerated: '2026-11-05T12:00:00.000Z',
          UserId: 'uid-plausible',
          UserPrincipalName: 'commuter@contoso.test',
          IPAddress: '198.51.100.21',
          ResultType: '0',
          Location: 'FR',
          LocationDetails: { geoCoordinates: { latitude: 48.8566, longitude: 2.3522 } },
          AppDisplayName: 'Microsoft Teams',
          UserAgent: 'Mozilla/5.0'
        }
      ]]
    ]);

    const results = evaluateKqlQuery(query, dataset);
    expect(results.length).toBe(1);
    expect(results[0].UserPrincipalName).toBe('traveler@contoso.test');
    // Fiji to Samoa geodesic distance is ~1,150 km (not ~39,000 km naive longitude wrap)
    expect(results[0].CalculatedDistanceKm).toBeGreaterThan(1000);
    expect(results[0].CalculatedDistanceKm).toBeLessThan(1400);
    expect(results[0].TravelSpeedKph).toBeGreaterThan(4000);
  });

  it('Pillar 6 (Brute Force Windows & Multi-IP): HB-ID-002 handles delayed success and excludes expired windows', () => {
    const kqlPath = path.join(rootDir, 'hunts/identity/T1110-brute-force-success.kql');
    const query = fs.readFileSync(kqlPath, 'utf8');

    const failures: Record<string, any>[] = [];
    for (let i = 0; i < 12; i++) {
      failures.push({
        TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 30_000).toISOString(),
        UserPrincipalName: 'victim@contoso.test',
        IPAddress: i % 2 === 0 ? '203.0.113.10' : '203.0.113.11',
        ResultType: '50126',
        AppDisplayName: 'Azure Portal',
        UserAgent: 'python-requests'
      });
    }

    const dataset = new Map<string, Record<string, any>[]>([
      ['SigninLogs', [
        ...failures,
        // Delayed success 90 minutes after LastFailure from a different IP (within 2h followUpWindow -> correlated)
        {
          TimeGenerated: '2026-11-05T11:35:00.000Z',
          UserPrincipalName: 'victim@contoso.test',
          IPAddress: '198.51.100.99',
          ResultType: '0',
          AppDisplayName: 'Office 365 Exchange Online',
          UserAgent: 'Mozilla/5.0'
        },
        // Expired success 4 hours after LastFailure (outside 2h followUpWindow -> excluded)
        {
          TimeGenerated: '2026-11-05T14:30:00.000Z',
          UserPrincipalName: 'victim@contoso.test',
          IPAddress: '203.0.113.10',
          ResultType: '0',
          AppDisplayName: 'Microsoft Teams',
          UserAgent: 'Mozilla/5.0'
        }
      ]]
    ]);

    const results = evaluateKqlQuery(query, dataset);
    expect(results.length).toBe(1);
    expect(results[0].SuccessIP).toBe('198.51.100.99');
    expect(results[0].OutcomeTag).toBe('Investigative Lead (Different IP)');
  });

  it('Pillar 7 (C2 Process Isolation): HB-C2-001 separates distinct PIDs/creation times for same binary', () => {
    const kqlPath = path.join(rootDir, 'hunts/c2/T1071-regular-beaconing.kql');
    const query = fs.readFileSync(kqlPath, 'utf8');

    const events: Record<string, any>[] = [];
    // Process A (PID 1001): 17 regular 60s beacons (should be detected)
    for (let i = 0; i < 17; i++) {
      events.push({
        Timestamp: new Date(Date.parse('2026-11-05T08:00:00.000Z') + i * 60_000).toISOString(),
        DeviceName: 'WS-01.contoso.test',
        ActionType: 'ConnectionSuccess',
        InitiatingProcessFileName: 'powershell.exe',
        InitiatingProcessId: 1001,
        InitiatingProcessCreationTime: '2026-11-05T07:59:50.000Z',
        RemoteIP: '203.0.113.88',
        RemotePort: 443,
        RemoteUrl: 'https://cdn.example'
      });
    }
    // Process B (PID 2002): 5 irregular connections (below minConnections, must NOT merge with PID 1001)
    for (let i = 0; i < 5; i++) {
      events.push({
        Timestamp: new Date(Date.parse('2026-11-05T08:00:15.000Z') + i * 137_000).toISOString(),
        DeviceName: 'WS-01.contoso.test',
        ActionType: 'ConnectionSuccess',
        InitiatingProcessFileName: 'powershell.exe',
        InitiatingProcessId: 2002,
        InitiatingProcessCreationTime: '2026-11-05T08:00:10.000Z',
        RemoteIP: '203.0.113.88',
        RemotePort: 443,
        RemoteUrl: 'https://cdn.example'
      });
    }

    const results = evaluateKqlQuery(query, new Map([['DeviceNetworkEvents', events]]));
    expect(results.length).toBe(1);
    expect(results[0].ProcessInstance).toContain('PID:1001');
    expect(results[0].TotalConnections).toBe(16); // 17 points -> 16 inter-arrival intervals
    expect(results[0].JitterRatio).toBeLessThanOrEqual(0.35);
  });

  it('P0.1 Semantics: evaluates ago() time bounds, whole-term has matching, and throws on unsupported operators', () => {
    const ds = new Map<string, Record<string, any>[]>([
      ['DeviceProcessEvents', [
        {
          Timestamp: '2026-11-05T10:00:00.000Z',
          FileName: 'powershell.exe',
          ProcessCommandLine: 'powershell.exe -enc AAAA'
        },
        {
          Timestamp: '2026-10-01T10:00:00.000Z', // 35 days older -> outside ago(7d)
          FileName: 'powershell.exe',
          ProcessCommandLine: 'powershell.exe -enc BBBB'
        }
      ]]
    ]);

    // 1. Real ago(7d) filtering
    const recent = evaluateKqlQuery(
      'DeviceProcessEvents | where Timestamp > ago(7d)',
      ds,
      { now: '2026-11-05T12:00:00.000Z' }
    );
    expect(recent.length).toBe(1);
    expect(recent[0].ProcessCommandLine).toContain('AAAA');

    // 2. Kusto whole-term `has` vs substring `contains`
    const hasPartial = evaluateKqlQuery('DeviceProcessEvents | where FileName has "power"', ds);
    expect(hasPartial.length).toBe(0);

    const hasWhole = evaluateKqlQuery('DeviceProcessEvents | where FileName has "powershell"', ds);
    expect(hasWhole.length).toBe(2);

    const containsPartial = evaluateKqlQuery('DeviceProcessEvents | where FileName contains "power"', ds);
    expect(containsPartial.length).toBe(2);

    // 3. Explicit errors on unsupported operators/functions
    expect(() => evaluateKqlQuery('DeviceProcessEvents | mv-apply x = 1 on (project x)', ds))
      .toThrow(/Unsupported KQL pipeline operator/);
    expect(() => evaluateKqlQuery('DeviceProcessEvents | extend x = unknown_scalar_fn(FileName)', ds))
      .toThrow(/Unsupported KQL scalar function/);
    expect(() => evaluateKqlQuery('DeviceProcessEvents | summarize p = percentile(Timestamp, 95)', ds))
      .toThrow(/Unsupported KQL aggregation function/);
  });

  it('P0.2 Kusto Emulator Execution: ingests before querying and never silently falls back on error', async () => {
    const tableSchemas = loadTableSchemas(path.join(rootDir, 'schemas/tables'));
    const callOrder: string[] = [];

    const mockClient = {
      dropTableIfExists: async (tbl: string) => { callOrder.push(`drop:${tbl}`); },
      createTable: async (tbl: string) => { callOrder.push(`create:${tbl}`); },
      ingestRows: async (tbl: string, _cols: string[], rows: any[]) => { callOrder.push(`ingest:${tbl}:${rows.length}`); },
      executeQuery: async () => {
        callOrder.push('query');
        return [{ FileName: 'vssadmin.exe' }];
      }
    } as unknown as KustoClient;

    const ds = new Map<string, Record<string, any>[]>([
      ['DeviceProcessEvents', [{ Timestamp: '2026-11-05T10:00:00.000Z', FileName: 'vssadmin.exe' }]]
    ]);

    const rows = await runQueryInKustoEmulator(mockClient, ds, tableSchemas, 'DeviceProcessEvents');
    expect(rows.length).toBe(1);
    expect(callOrder).toContain('drop:DeviceProcessEvents');
    expect(callOrder).toContain('create:DeviceProcessEvents');
    expect(callOrder).toContain('ingest:DeviceProcessEvents:1');
    // All 12 schema tables must be created even if a scenario has 0 rows for them
    expect(callOrder).toContain('create:DeviceNetworkEvents');
    expect(callOrder).toContain('create:AuditLogs');
    expect(callOrder[callOrder.length - 1]).toBe('query');

    // Verify timestamp shifting preserves event ordering, deltas, and process creation times
    const shiftInput = new Map<string, Record<string, any>[]>([
      ['DeviceNetworkEvents', [
        {
          Timestamp: '2026-01-10T08:00:00.000Z',
          InitiatingProcessCreationTime: '2026-01-10T07:59:30.000Z'
        },
        {
          Timestamp: '2026-01-10T08:05:00.000Z',
          InitiatingProcessCreationTime: '2026-01-10T07:59:30.000Z'
        }
      ]]
    ]);
    const shifted = shiftDatasetTimestampsToRecent(shiftInput).get('DeviceNetworkEvents')!;
    const t0 = Date.parse(shifted[0].Timestamp);
    const t1 = Date.parse(shifted[1].Timestamp);
    const p0 = Date.parse(shifted[0].InitiatingProcessCreationTime);
    expect(t1 - t0).toBe(5 * 60 * 1000);
    expect(t0 - p0).toBe(30 * 1000);
    expect(shifted[0].InitiatingProcessCreationTime).toBe(shifted[1].InitiatingProcessCreationTime);

    const failingClient = {
      ...mockClient,
      executeQuery: async () => { throw new Error('Kusto syntax error 400'); }
    } as unknown as KustoClient;

    await expect(runQueryInKustoEmulator(failingClient, ds, tableSchemas, 'DeviceProcessEvents'))
      .rejects.toThrow('Kusto syntax error 400');
  });

  it('P1 Strengthened Mutation Testing: multiple broken query mutations fail positive assertions', () => {
    const sc1 = generateScenarioDataset(loadScenarioFromFile(path.join(rootDir, 'scenarios/01-password-spray-to-mailbox-rule.yml')));
    const sc2 = generateScenarioDataset(loadScenarioFromFile(path.join(rootDir, 'scenarios/02-phish-to-powershell-to-persistence.yml')));
    const sc3 = generateScenarioDataset(loadScenarioFromFile(path.join(rootDir, 'scenarios/03-ransomware-precursors.yml')));

    // Mutation 1: HB-RW-001 wrong binary -> fails min_rows: 1
    const rw1 = fs.readFileSync(path.join(rootDir, 'hunts/ransomware/T1490-shadow-copy-deletion.kql'), 'utf8');
    const rw1Expect = { min_rows: 1, contains: { FileName: 'vssadmin.exe' } };
    expect(evaluateAssertions(evaluateKqlQuery(rw1, sc3), rw1Expect).passed).toBe(true);
    const rw1MutatedFlag = rw1.replace('has_all ("delete", "shadows")', 'has_all ("delete", "nonexistent_flag")');
    expect(evaluateAssertions(evaluateKqlQuery(rw1MutatedFlag, sc3), rw1Expect).passed).toBe(false);

    // Mutation 2: HB-ID-001 inflated threshold minUsers = 999 -> fails min_rows: 1
    const id1 = fs.readFileSync(path.join(rootDir, 'hunts/identity/T1110.003-password-spray.kql'), 'utf8');
    const id1Expect = { min_rows: 1, contains: { IPAddress: '203.0.113.50' } };
    expect(evaluateAssertions(evaluateKqlQuery(id1, sc1), id1Expect).passed).toBe(true);
    const id1MutatedThreshold = id1.replace('let minUsers = 10;', 'let minUsers = 999;');
    expect(evaluateAssertions(evaluateKqlQuery(id1MutatedThreshold, sc1), id1Expect).passed).toBe(false);

    // Mutation 3: HB-EP-001 projection omitting FileName -> fails contains: { FileName: 'powershell.exe' }
    const ep1 = fs.readFileSync(path.join(rootDir, 'hunts/endpoint/T1204.002-office-spawning-script.kql'), 'utf8');
    const ep1Expect = { min_rows: 1, contains: { FileName: 'powershell.exe' } };
    expect(evaluateAssertions(evaluateKqlQuery(ep1, sc2), ep1Expect).passed).toBe(true);
    const ep1MutatedProject = ep1.replace('    FileName,\n', '');
    expect(evaluateAssertions(evaluateKqlQuery(ep1MutatedProject, sc2), ep1Expect).passed).toBe(false);

    // Mutation 4: HB-EP-002 expired ago() window -> fails min_rows: 1
    const ep2 = fs.readFileSync(path.join(rootDir, 'hunts/endpoint/T1059.001-encoded-powershell.kql'), 'utf8');
    const ep2Expect = { min_rows: 1, contains: { FileName: 'powershell.exe' } };
    const ep2MutatedLookback = ep2.replace('let lookback = 7d;', 'let lookback = 1s;');
    expect(
      evaluateAssertions(
        evaluateKqlQuery(ep2MutatedLookback, sc2, { now: '2026-02-15T12:00:00.000Z' }),
        ep2Expect
      ).passed
    ).toBe(false);

    // Mutation 5 (Correlation - Remove time filter): old events qualify if ago() filter is removed
    const oldEventDs = new Map<string, Record<string, any>[]>([
      ['DeviceProcessEvents', [{
        Timestamp: '2026-01-01T00:00:00.000Z',
        DeviceName: 'WS-OLD',
        AccountName: 'user',
        FileName: 'powershell.exe',
        ProcessCommandLine: 'powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA',
        InitiatingProcessFileName: 'winword.exe',
        InitiatingProcessCommandLine: 'winword.exe',
        FolderPath: 'C:\\Windows\\System32',
        SHA256: 'abc'
      }]]
    ]);
    // With ago(7d) intact relative to Feb 15, Jan 1 event is excluded (max_rows: 0 passes)
    expect(
      evaluateAssertions(evaluateKqlQuery(ep2, oldEventDs, { now: '2026-02-15T12:00:00.000Z' }), { max_rows: 0 }).passed
    ).toBe(true);
    // Removing time filter causes stale Jan 1 event to match (max_rows: 0 fails)
    const ep2NoTimeFilter = ep2.replace('| where Timestamp > ago(lookback)', '');
    expect(
      evaluateAssertions(evaluateKqlQuery(ep2NoTimeFilter, oldEventDs, { now: '2026-02-15T12:00:00.000Z' }), { max_rows: 0 }).passed
    ).toBe(false);

    // Mutation 6 (Correlation - Break join condition): HB-ID-002 joining on wrong column breaks user correlation
    const id2 = fs.readFileSync(path.join(rootDir, 'hunts/identity/T1110-brute-force-success.kql'), 'utf8');
    const bfDs = new Map<string, Record<string, any>[]>([
      ['SigninLogs', [
        ...Array.from({ length: 12 }, (_, i) => ({
          TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 20_000).toISOString(),
          UserPrincipalName: 'victim@contoso.test',
          IPAddress: '203.0.113.10',
          ResultType: '50126',
          AppDisplayName: 'Azure Portal',
          UserAgent: 'python'
        })),
        {
          TimeGenerated: '2026-11-05T10:15:00.000Z',
          UserPrincipalName: 'victim@contoso.test',
          IPAddress: '203.0.113.10',
          ResultType: '0',
          AppDisplayName: 'Office 365 Exchange Online',
          UserAgent: 'Mozilla/5.0'
        }
      ]]
    ]);
    const id2Expect = { min_rows: 1, contains: { UserPrincipalName: 'victim@contoso.test' } };
    expect(evaluateAssertions(evaluateKqlQuery(id2, bfDs), id2Expect).passed).toBe(true);
    const id2BrokenJoin = id2.replace(') on UserPrincipalName', ') on AppDisplayName');
    expect(evaluateAssertions(evaluateKqlQuery(id2BrokenJoin, bfDs), id2Expect).passed).toBe(false);

    // Mutation 7 (Correlation - Destination IP condition): flipping !ipv4_is_private rejects public C2 beacon
    const c2 = fs.readFileSync(path.join(rootDir, 'hunts/c2/T1071-regular-beaconing.kql'), 'utf8');
    const c2Events: Record<string, any>[] = Array.from({ length: 17 }, (_, i) => ({
      Timestamp: new Date(Date.parse('2026-11-05T08:00:00.000Z') + i * 60_000).toISOString(),
      DeviceName: 'WS-01.contoso.test',
      ActionType: 'ConnectionSuccess',
      InitiatingProcessFileName: 'powershell.exe',
      InitiatingProcessId: 1001,
      InitiatingProcessCreationTime: '2026-11-05T07:59:50.000Z',
      RemoteIP: '203.0.113.88',
      RemotePort: 443,
      RemoteUrl: 'https://cdn.example'
    }));
    const c2Ds = new Map([['DeviceNetworkEvents', c2Events]]);
    const c2Expect = { min_rows: 1, contains: { RemoteIP: '203.0.113.88' } };
    expect(evaluateAssertions(evaluateKqlQuery(c2, c2Ds), c2Expect).passed).toBe(true);
    const c2MutatedIp = c2.replace('not(ipv4_is_private(RemoteIP))', 'ipv4_is_private(RemoteIP)');
    expect(evaluateAssertions(evaluateKqlQuery(c2MutatedIp, c2Ds), c2Expect).passed).toBe(false);

    // Mutation 8 (Correlation - Remove process-instance identity): two distinct PIDs merge if PID+CreationTime is removed
    const twoPidEvents: Record<string, any>[] = [
      ...Array.from({ length: 9 }, (_, i) => ({
        Timestamp: new Date(Date.parse('2026-11-05T08:00:00.000Z') + i * 60_000).toISOString(),
        DeviceName: 'WS-01.contoso.test',
        ActionType: 'ConnectionSuccess',
        InitiatingProcessFileName: 'powershell.exe',
        InitiatingProcessId: 1001,
        InitiatingProcessCreationTime: '2026-11-05T07:59:50.000Z',
        RemoteIP: '203.0.113.88',
        RemotePort: 443,
        RemoteUrl: 'https://cdn.example'
      })),
      ...Array.from({ length: 9 }, (_, i) => ({
        Timestamp: new Date(Date.parse('2026-11-05T08:09:00.000Z') + i * 60_000).toISOString(),
        DeviceName: 'WS-01.contoso.test',
        ActionType: 'ConnectionSuccess',
        InitiatingProcessFileName: 'powershell.exe',
        InitiatingProcessId: 2002,
        InitiatingProcessCreationTime: '2026-11-05T08:08:50.000Z',
        RemoteIP: '203.0.113.88',
        RemotePort: 443,
        RemoteUrl: 'https://cdn.example'
      }))
    ];
    const twoPidDs = new Map([['DeviceNetworkEvents', twoPidEvents]]);
    // Intact query keeps both PIDs separate (each has 8 intervals < 15 -> 0 rows, max_rows: 0 passes)
    expect(evaluateAssertions(evaluateKqlQuery(c2, twoPidDs), { max_rows: 0 }).passed).toBe(true);
    // Removing PID+CreationTime from ProcessInstance merges them into 17 intervals (>= 15 -> 1 row, max_rows: 0 fails)
    const c2NoPid = c2.replace(
      /\| extend ProcessInstance = strcat\([\s\S]*?\r?\n\)/,
      '| extend ProcessInstance = InitiatingProcessFileName'
    );
    expect(evaluateAssertions(evaluateKqlQuery(c2NoPid, twoPidDs), { max_rows: 0 }).passed).toBe(false);

    // Mutation 9 (MFA threshold): raising minDenials from 3 to 99 fails MFA fatigue detection
    const id4 = fs.readFileSync(path.join(rootDir, 'hunts/identity/T1621-mfa-fatigue.kql'), 'utf8');
    const mfaDs = new Map<string, Record<string, any>[]>([
      ['SigninLogs', [
        ...Array.from({ length: 3 }, (_, i) => ({
          TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 60_000).toISOString(),
          UserPrincipalName: 'user010@contoso.test',
          IPAddress: '203.0.113.45',
          ResultType: '500121',
          ResultDescription: 'Authentication failed during strong authentication request.',
          AppDisplayName: 'Office 365 Exchange Online',
          UserAgent: 'Mozilla/5.0'
        })),
        {
          TimeGenerated: '2026-11-05T10:15:00.000Z',
          UserPrincipalName: 'user010@contoso.test',
          IPAddress: '203.0.113.45',
          ResultType: '0',
          ResultDescription: 'Success',
          AppDisplayName: 'Office 365 Exchange Online',
          UserAgent: 'Mozilla/5.0'
        }
      ]]
    ]);
    const id4Expect = { min_rows: 1, contains: { UserPrincipalName: 'user010@contoso.test' } };
    expect(evaluateAssertions(evaluateKqlQuery(id4, mfaDs), id4Expect).passed).toBe(true);
    const id4MutatedThreshold = id4.replace('let minDenials = 3;', 'let minDenials = 99;');
    expect(evaluateAssertions(evaluateKqlQuery(id4MutatedThreshold, mfaDs), id4Expect).passed).toBe(false);
  });

  it('P1 Remaining Hunts: HB-ID-004 MFA fatigue sequence, window boundary, and baseline suppression', () => {
    const query = fs.readFileSync(path.join(rootDir, 'hunts/identity/T1621-mfa-fatigue.kql'), 'utf8');

    const mfaEvents: Record<string, any>[] = [
      // 3 MFA denials for user010 within 3 minutes
      {
        TimeGenerated: '2026-11-05T10:00:00.000Z',
        UserPrincipalName: 'user010@contoso.test',
        IPAddress: '203.0.113.45',
        ResultType: '500121',
        ResultDescription: 'Authentication failed during strong authentication request.',
        AppDisplayName: 'Office 365 Exchange Online',
        UserAgent: 'Mozilla/5.0'
      },
      {
        TimeGenerated: '2026-11-05T10:01:00.000Z',
        UserPrincipalName: 'user010@contoso.test',
        IPAddress: '203.0.113.45',
        ResultType: '500121',
        ResultDescription: 'Authentication failed during strong authentication request.',
        AppDisplayName: 'Office 365 Exchange Online',
        UserAgent: 'Mozilla/5.0'
      },
      {
        TimeGenerated: '2026-11-05T10:02:00.000Z',
        UserPrincipalName: 'user010@contoso.test',
        IPAddress: '203.0.113.45',
        ResultType: '500121',
        ResultDescription: 'Authentication failed during strong authentication request.',
        AppDisplayName: 'Office 365 Exchange Online',
        UserAgent: 'Mozilla/5.0'
      },
      // Approval within 30m follow-up window -> MUST match
      {
        TimeGenerated: '2026-11-05T10:15:00.000Z',
        UserPrincipalName: 'user010@contoso.test',
        IPAddress: '203.0.113.45',
        ResultType: '0',
        ResultDescription: 'Success',
        AppDisplayName: 'Office 365 Exchange Online',
        UserAgent: 'Mozilla/5.0'
      },
      // Approval 2 hours later (outside 30m follow-up window) -> MUST NOT match
      {
        TimeGenerated: '2026-11-05T12:15:00.000Z',
        UserPrincipalName: 'user010@contoso.test',
        IPAddress: '198.51.100.12',
        ResultType: '0',
        ResultDescription: 'Success',
        AppDisplayName: 'Microsoft Teams',
        UserAgent: 'Mozilla/5.0'
      }
    ];

    const results = evaluateKqlQuery(query, new Map([['SigninLogs', mfaEvents]]));
    expect(results.length).toBe(1);
    expect(results[0].UserPrincipalName).toBe('user010@contoso.test');
    expect(results[0].DenialCount).toBe(3);
    expect(results[0].SuccessIP).toBe('203.0.113.45');
    expect(results[0].SuccessFromSameIP).toBe(true);

    // Baseline suppression check (50 benign users)
    const baselineDs = generateScenarioDataset({
      id: 'mfa-baseline',
      title: 'MFA Baseline',
      seed: 99,
      window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
      baseline: { users: 50, tables: ['SigninLogs'] },
      steps: []
    });
    expect(evaluateKqlQuery(query, baselineDs).length).toBe(0);
  });

  it('P0 Coverage Gate: all 30 hunts have non-vacuous positive attack assertions (min_rows >= 1) and baseline suppression (max_rows: 0)', () => {
    const huntsDir = path.join(rootDir, 'hunts');
    const huntYamlFiles: string[] = [];

    function walk(dir: string) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.hunt.yml')) huntYamlFiles.push(full);
      }
    }
    walk(huntsDir);

    expect(huntYamlFiles.length).toBe(30);

    for (const file of huntYamlFiles) {
      const hunt = YAML.parse(fs.readFileSync(file, 'utf8'));
      const tests = (hunt.tests || []) as Array<{ dataset: string; expect: { min_rows?: number; max_rows?: number; contains?: Record<string, any> } }>;

      const attackTests = tests.filter(t => t.dataset !== 'baseline');
      const baselineTests = tests.filter(t => t.dataset === 'baseline');

      expect(attackTests.length, `${hunt.id} missing attack test`).toBeGreaterThanOrEqual(1);
      expect(baselineTests.length, `${hunt.id} missing baseline test`).toBeGreaterThanOrEqual(1);

      for (const at of attackTests) {
        expect(at.expect.min_rows, `${hunt.id} has vacuous min_rows`).toBeGreaterThanOrEqual(1);
        expect(at.expect.contains, `${hunt.id} missing contains assertion`).toBeDefined();
        expect(Object.keys(at.expect.contains || {}).length, `${hunt.id} empty contains`).toBeGreaterThanOrEqual(1);
      }

      for (const bt of baselineTests) {
        expect(bt.expect.max_rows, `${hunt.id} baseline must enforce max_rows: 0`).toBe(0);
      }
    }
  });

  it('P1 Assertion Semantics: prevents cross-row and substring false matches, handles scalars/nulls/arrays', () => {
    // 1. Cross-row false match MUST FAIL (fields split across two different rows)
    const splitRows = [
      { DeviceName: 'DC-SRV-01', InitiatingProcessFileName: 'explorer.exe' },
      { DeviceName: 'WORKSTATION-02', InitiatingProcessFileName: 'svchost_update.exe' }
    ];
    expect(
      evaluateAssertions(splitRows, {
        min_rows: 1,
        contains: { DeviceName: 'DC-SRV-01', InitiatingProcessFileName: 'svchost_update.exe' }
      }).passed
    ).toBe(false);

    // Same-row match MUST PASS
    const sameRow = [{ DeviceName: 'DC-SRV-01', InitiatingProcessFileName: 'svchost_update.exe' }];
    expect(
      evaluateAssertions(sameRow, {
        min_rows: 1,
        contains: { DeviceName: 'DC-SRV-01', InitiatingProcessFileName: 'svchost_update.exe' }
      }).passed
    ).toBe(true);

    // 2. Substring false match MUST FAIL under normalized exact scalar equality
    expect(
      evaluateAssertions([{ FileName: 'powershell.exe.bak' }], {
        min_rows: 1,
        contains: { FileName: 'powershell.exe' }
      }).passed
    ).toBe(false);

    // 3. Explicit $contains operator, numeric equality, null, and array handling
    expect(
      evaluateAssertions(
        [{ ProcessCommandLine: 'bcdedit.exe /set {default} recoveryenabled No', Count: 25, Extra: null, Tags: ['a', 'b'] }],
        {
          min_rows: 1,
          contains: {
            ProcessCommandLine: { $contains: 'recoveryenabled' },
            Count: 25,
            Extra: null,
            Tags: ['a', 'b']
          }
        }
      ).passed
    ).toBe(true);
  });

  it('P1 Baseline Coverage Gate: all 12 tables have nonzero benign events and all 30 hunts produce 0 alerts', () => {
    const baselineDs = generateScenarioDataset({
      id: 'full-baseline-gate',
      title: 'Full 12-Table Benign Baseline',
      seed: 1337,
      window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
      baseline: {
        users: 50,
        tables: [...ALL_BASELINE_TABLES]
      },
      steps: []
    });

    // Every one of the 12 schema tables must contain nonzero benign events
    expect(ALL_BASELINE_TABLES.length).toBe(12);
    for (const tbl of ALL_BASELINE_TABLES) {
      expect((baselineDs.get(tbl) || []).length, `Baseline table ${tbl} is empty`).toBeGreaterThan(0);
    }

    // All 30 hunts must produce 0 false positives against the populated 12-table baseline
    const huntsDir = path.join(rootDir, 'hunts');
    const huntYamlFiles: string[] = [];
    function walk(dir: string) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.hunt.yml')) huntYamlFiles.push(full);
      }
    }
    walk(huntsDir);

    for (const yamlFile of huntYamlFiles) {
      const hunt = YAML.parse(fs.readFileSync(yamlFile, 'utf8'));
      const kqlFile = yamlFile.replace(/\.hunt\.yml$/, '.kql');
      const query = fs.readFileSync(kqlFile, 'utf8');
      for (const tbl of hunt.tables as string[]) {
        expect((baselineDs.get(tbl) || []).length, `${hunt.id} source table ${tbl} empty`).toBeGreaterThan(0);
      }
      const rows = evaluateKqlQuery(query, baselineDs);
      expect(rows.length, `${hunt.id} triggered false positive on benign baseline`).toBe(0);
    }

    // Distinct null vs undefined (missing field) and strict string $contains checks
    expect(evaluateAssertions([{ Extra: undefined }], { min_rows: 1, contains: { Extra: null } }).passed).toBe(false);
    expect(evaluateAssertions([{ Extra: null }], { min_rows: 1, contains: { Extra: null } }).passed).toBe(true);
    expect(evaluateAssertions([{ Obj: { a: 1 } }], { min_rows: 1, contains: { Obj: { $contains: '1' } } }).passed).toBe(false);
  });

  it('P1 Multi-Seed Baseline Robustness: all 30 hunts produce 0 alerts across 5 deterministic seeds', () => {
    const seeds = [1337, 2026, 4242, 9001, 12345];
    const huntsDir = path.join(rootDir, 'hunts');
    const huntYamlFiles: string[] = [];
    function walk(dir: string) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.hunt.yml')) huntYamlFiles.push(full);
      }
    }
    walk(huntsDir);

    const parsedHunts = huntYamlFiles.map(f => ({
      id: (YAML.parse(fs.readFileSync(f, 'utf8')) as any).id,
      query: fs.readFileSync(f.replace(/\.hunt\.yml$/, '.kql'), 'utf8')
    }));

    for (const seed of seeds) {
      const ds = generateScenarioDataset({
        id: `baseline-${seed}`,
        title: `Benign Baseline Seed ${seed}`,
        seed,
        window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
        baseline: { users: 50, tables: [...ALL_BASELINE_TABLES] },
        steps: []
      });

      for (const hunt of parsedHunts) {
        const rows = evaluateKqlQuery(hunt.query, ds);
        expect(rows.length, `${hunt.id} fired on benign seed ${seed}`).toBe(0);
      }
    }
  });

  it('P1 Threshold-Boundary & Adversarial Benign Tests: exact below/above thresholds behave as designed', () => {
    // 1. C2 Beaconing (HB-C2-001): 14 intervals (< 15) -> 0; 16 high-jitter intervals (> 0.35) -> 0; 15 regular intervals -> 1
    const c2Query = fs.readFileSync(path.join(rootDir, 'hunts/c2/T1071-regular-beaconing.kql'), 'utf8');
    const makeBeacons = (deltasMs: number[]) => {
      let t = Date.parse('2026-11-05T08:00:00.000Z');
      return deltasMs.map((d, i) => {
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
    };
    // 15 timestamps = 14 intervals (< minConnections 15) -> 0 rows
    expect(evaluateKqlQuery(c2Query, new Map([['DeviceNetworkEvents', makeBeacons(Array(15).fill(60_000))]])).length).toBe(0);
    // 17 timestamps = 16 intervals with excessive jitter (CV > 0.35) -> 0 rows
    const noisyDeltas = [10000, 180000, 5000, 240000, 15000, 300000, 8000, 210000, 12000, 250000, 7000, 190000, 9000, 270000, 11000, 220000, 6000];
    expect(evaluateKqlQuery(c2Query, new Map([['DeviceNetworkEvents', makeBeacons(noisyDeltas)]])).length).toBe(0);
    // 16 timestamps = 15 intervals with 0 jitter -> 1 row
    expect(evaluateKqlQuery(c2Query, new Map([['DeviceNetworkEvents', makeBeacons(Array(16).fill(60_000))]])).length).toBe(1);

    // 2. RDP Fan-Out (HB-LM-001): 3 hosts (< 4) -> 0; 4 hosts (>= 4) -> 1
    const rdpQuery = fs.readFileSync(path.join(rootDir, 'hunts/lateral/T1021.001-rdp-lateral-movement.kql'), 'utf8');
    const makeRdp = (n: number) => Array.from({ length: n }, (_, i) => ({
      Timestamp: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 30_000).toISOString(),
      DeviceName: `SRV-0${i + 1}.contoso.test`,
      ActionType: 'LogonSuccess',
      LogonType: 'RemoteInteractive',
      RemoteIP: '198.51.100.25',
      RemoteDeviceName: 'WS-01',
      AccountName: 'admin_user',
      IsLocalAdmin: true
    }));
    expect(evaluateKqlQuery(rdpQuery, new Map([['DeviceLogonEvents', makeRdp(3)]])).length).toBe(0);
    expect(evaluateKqlQuery(rdpQuery, new Map([['DeviceLogonEvents', makeRdp(4)]])).length).toBe(1);

    // 3. Azure Resource Deletion (HB-CL-004): 2 deletions (< 3) -> 0; 3 deletions (>= 3) -> 1
    const azQuery = fs.readFileSync(path.join(rootDir, 'hunts/cloud/T1485-azure-resource-deletion.kql'), 'utf8');
    const makeAzDel = (n: number) => Array.from({ length: n }, (_, i) => ({
      TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 30_000).toISOString(),
      OperationNameValue: 'Microsoft.Compute/virtualMachines/delete',
      ActivityStatusValue: 'Succeeded',
      Caller: 'admin@contoso.test',
      CallerIpAddress: '198.51.100.10',
      ResourceGroup: 'rg-prod',
      SubscriptionId: 'sub-1'
    }));
    expect(evaluateKqlQuery(azQuery, new Map([['AzureActivity', makeAzDel(2)]])).length).toBe(0);
    expect(evaluateKqlQuery(azQuery, new Map([['AzureActivity', makeAzDel(3)]])).length).toBe(1);

    // 4. Mass File Rename (HB-RW-002): 19 renames (< 20) -> 0; 20 renames (>= 20) -> 1
    const rw2Query = fs.readFileSync(path.join(rootDir, 'hunts/ransomware/T1486-mass-file-rename.kql'), 'utf8');
    const makeRenames = (n: number) => Array.from({ length: n }, (_, i) => ({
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
    expect(evaluateKqlQuery(rw2Query, new Map([['DeviceFileEvents', makeRenames(19)]])).length).toBe(0);
    expect(evaluateKqlQuery(rw2Query, new Map([['DeviceFileEvents', makeRenames(20)]])).length).toBe(1);

    // 5. Password Spray (HB-ID-001): 20 retries on 1 account -> 0; 9 accounts (< 10) -> 0; 10 accounts (>= 10) -> 1
    const sprayQuery = fs.readFileSync(path.join(rootDir, 'hunts/identity/T1110.003-password-spray.kql'), 'utf8');
    const makeSpray = (distinctUsers: number, totalEvents: number) => Array.from({ length: totalEvents }, (_, i) => ({
      TimeGenerated: new Date(Date.parse('2026-11-05T10:00:00.000Z') + i * 1_000).toISOString(),
      UserPrincipalName: `u${i % distinctUsers}@contoso.test`,
      IPAddress: '203.0.113.50',
      ResultType: '50126',
      AppDisplayName: 'Office 365 Exchange Online',
      UserAgent: 'python'
    }));
    expect(evaluateKqlQuery(sprayQuery, new Map([['SigninLogs', makeSpray(1, 20)]])).length).toBe(0);
    expect(evaluateKqlQuery(sprayQuery, new Map([['SigninLogs', makeSpray(9, 9)]])).length).toBe(0);
    expect(evaluateKqlQuery(sprayQuery, new Map([['SigninLogs', makeSpray(10, 10)]])).length).toBe(1);
  });

  it('P1 Seed Reproducibility & Diversity Gate: deterministic generation and diverse baseline population', () => {
    const serializeDataset = (ds: Map<string, Record<string, any>[]>) =>
      JSON.stringify(
        Array.from(ds.entries()).sort(([a], [b]) => a.localeCompare(b))
      );

    const makeBaselineConfig = (seed: number) => ({
      id: `baseline-repro-${seed}`,
      title: `Baseline ${seed}`,
      seed,
      window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
      baseline: { users: 50, tables: [...ALL_BASELINE_TABLES] },
      steps: []
    });

    const ds1 = generateScenarioDataset(makeBaselineConfig(1337));
    const ds2 = generateScenarioDataset(makeBaselineConfig(1337));
    const dsOther = generateScenarioDataset(makeBaselineConfig(2026));

    // Identical seed -> byte-identical serialized telemetry; different seed -> distinct telemetry
    expect(serializeDataset(ds1)).toBe(serializeDataset(ds2));
    expect(serializeDataset(ds1)).not.toBe(serializeDataset(dsOther));

    // Repeated execution yields identical detection results
    const rwQuery = fs.readFileSync(path.join(rootDir, 'hunts/ransomware/T1490-shadow-copy-deletion.kql'), 'utf8');
    const r1 = evaluateKqlQuery(rwQuery, ds1);
    const r2 = evaluateKqlQuery(rwQuery, ds2);
    expect(r1).toEqual(r2);

    // Diversity metrics on generated baseline
    const uniqueUsers = new Set<string>();
    const uniqueIps = new Set<string>();
    const uniqueDevices = new Set<string>();
    const processNames = new Set<string>();

    for (const row of ds1.get('SigninLogs') || []) {
      if (row.UserPrincipalName) uniqueUsers.add(row.UserPrincipalName);
      if (row.IPAddress) uniqueIps.add(row.IPAddress);
    }
    for (const row of ds1.get('DeviceProcessEvents') || []) {
      if (row.DeviceName) uniqueDevices.add(row.DeviceName);
      if (row.FileName) processNames.add(row.FileName);
    }
    for (const row of ds1.get('DeviceNetworkEvents') || []) {
      if (row.DeviceName) uniqueDevices.add(row.DeviceName);
      if (row.RemoteIP) uniqueIps.add(row.RemoteIP);
    }

    expect(uniqueUsers.size).toBeGreaterThanOrEqual(40);
    expect(uniqueIps.size).toBeGreaterThanOrEqual(40);
    expect(uniqueDevices.size).toBeGreaterThanOrEqual(40);
    expect(processNames.has('MsMpEng.exe') || processNames.has('msiexec.exe')).toBe(true);
  });
});

