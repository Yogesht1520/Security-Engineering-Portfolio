import path from 'node:path';
import { buildCatalog, evaluateKqlQuery } from '../packages/core/dist/index.js';
import { loadScenarioFromFile, generateScenarioDataset } from '../packages/datagen/dist/index.js';

const rootDir = path.resolve(import.meta.dirname, '..');

const scMap = {
  'scenario-01': '01-password-spray-to-mailbox-rule.yml',
  'scenario-02': '02-phish-to-powershell-to-persistence.yml',
  'scenario-03': '03-ransomware-precursors.yml'
};

const datasets = new Map();
for (const [key, file] of Object.entries(scMap)) {
  datasets.set(key, generateScenarioDataset(loadScenarioFromFile(path.join(rootDir, 'scenarios', file))));
}
datasets.set(
  'baseline',
  generateScenarioDataset({
    id: 'baseline',
    title: 'Benign Enterprise Baseline Noise',
    seed: 1337,
    window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
    baseline: {
      users: 50,
      tables: ['SigninLogs', 'DeviceProcessEvents', 'CloudAppEvents', 'DeviceRegistryEvents']
    },
    steps: []
  })
);

const catalog = buildCatalog(path.join(rootDir, 'hunts'), path.join(rootDir, 'scenarios'));
const timings = [];

for (const hunt of catalog.hunts) {
  for (const [datasetName, ds] of datasets.entries()) {
    const start = performance.now();
    const rows = evaluateKqlQuery(hunt.query, ds);
    const elapsedMs = performance.now() - start;

    timings.push({
      id: hunt.id,
      dataset: datasetName,
      rows: rows.length,
      elapsedMs
    });
  }
}

const sorted = [...timings].sort((a, b) => a.elapsedMs - b.elapsedMs);
const totalMs = timings.reduce((acc, t) => acc + t.elapsedMs, 0);
const meanMs = totalMs / timings.length;
const p95Ms = sorted[Math.floor(sorted.length * 0.95)]?.elapsedMs ?? 0;
const maxItem = sorted[sorted.length - 1];

console.log(`HuntBook In-Memory KQL Benchmark (${timings.length} query runs across ${catalog.hunts.length} hunts)`);
console.log(`  Min:  ${sorted[0].elapsedMs.toFixed(2)} ms (${sorted[0].id} / ${sorted[0].dataset})`);
console.log(`  Mean: ${meanMs.toFixed(2)} ms`);
console.log(`  P95:  ${p95Ms.toFixed(2)} ms`);
console.log(`  Max:  ${maxItem.elapsedMs.toFixed(2)} ms (${maxItem.id} / ${maxItem.dataset})`);
console.log(`  Total Suite Time: ${totalMs.toFixed(2)} ms`);
