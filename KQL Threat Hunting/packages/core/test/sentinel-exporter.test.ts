import { describe, it, expect } from 'vitest';
import path from 'node:path';
import YAML from 'yaml';
import { buildCatalog, exportSentinelAnalyticsRule } from '../src/index.js';

describe('Sentinel Analytics Rule Exporter', () => {
  const rootDir = path.resolve(__dirname, '../../..');
  const catalog = buildCatalog(path.join(rootDir, 'hunts'), path.join(rootDir, 'scenarios'));

  it('correctly exports HB-ID-001 to a valid Scheduled Analytics Rule YAML', () => {
    const hunt = catalog.hunts.find(h => h.id === 'HB-ID-001');

    expect(hunt).toBeDefined();
    const yamlStr = exportSentinelAnalyticsRule(hunt!);

    expect(yamlStr).toContain('id: HB-ID-001');
    expect(yamlStr).toContain('name: Password spray against multiple accounts');
    expect(yamlStr).toContain('AzureActiveDirectory');
    expect(yamlStr).toContain('SigninLogs');
    expect(yamlStr).toContain('tactics:\n  - CredentialAccess');
    expect(yamlStr).toContain('T1110.003');
    expect(yamlStr).toContain('entityType: Account');
    expect(yamlStr).toContain('columnName: UserPrincipalName');
  });

  it('exports all 30 hunts with valid Sentinel Scheduled Rule deployment schema fields', () => {
    expect(catalog.hunts.length).toBe(30);

    for (const hunt of catalog.hunts) {
      const yamlStr = exportSentinelAnalyticsRule(hunt);
      const parsed = YAML.parse(yamlStr);

      expect(parsed.id).toBe(hunt.id);
      expect(parsed.name).toBe(hunt.title);
      expect(parsed.kind).toBe('Scheduled');
      expect(parsed.status).toBe('Available');
      expect(parsed.query).toBe(hunt.query.trim());
      expect(parsed.queryFrequency).toMatch(/^PT\d+[HM]$/);
      expect(parsed.queryPeriod).toMatch(/^P\d+D$/);
      expect(parsed.triggerOperator).toBe('GreaterThan');
      expect(parsed.triggerThreshold).toBe(0);
      expect(Array.isArray(parsed.tactics)).toBe(true);
      expect(parsed.tactics.length).toBeGreaterThanOrEqual(1);
      expect(Array.isArray(parsed.relevantTechniques)).toBe(true);
      expect(Array.isArray(parsed.requiredDataConnectors)).toBe(true);
      expect(parsed.requiredDataConnectors.length).toBeGreaterThanOrEqual(1);
      expect(Array.isArray(parsed.entityMappings)).toBe(true);
      expect(parsed.entityMappings.length).toBeGreaterThanOrEqual(1);
    }
  });
});
