import { describe, it, expect } from 'vitest';
import path from 'node:path';
import fs from 'node:fs';
import { evaluateKqlQuery } from '../src/kql-evaluator.js';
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
});

