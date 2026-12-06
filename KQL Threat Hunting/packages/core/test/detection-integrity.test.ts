import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import { evaluateKqlQuery } from '../src/kql-evaluator.js';
import { evaluateAssertions, runQueryInKustoEmulator } from '../src/test-runner.js';
import { loadTableSchemas } from '../src/schema-loader.js';
import { KustoClient } from '../src/kusto-client.js';
import { loadScenarioFromFile, generateScenarioDataset } from '../../datagen/src/index.js';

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
    expect(mutatedResults.length).toBe(0);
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
    expect(callOrder).toEqual([
      'drop:DeviceProcessEvents',
      'create:DeviceProcessEvents',
      'ingest:DeviceProcessEvents:1',
      'query'
    ]);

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
});

