#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { Command } from 'commander';
import pc from 'picocolors';
import YAML from 'yaml';
import {
  loadTableSchemas,
  validateKql,
  validateHuntMetadata,
  KustoClient,
  evaluateAssertions,
  runQueryInKustoEmulator,
  HuntTestCase,
  buildCatalog,
  buildCoverage,
  exportSentinelAnalyticsRule,
  evaluateKqlQuery
} from '@huntbook/core';
import { loadScenarioFromFile, generateScenarioDataset, ALL_BASELINE_TABLES } from '@huntbook/datagen';

const program = new Command();

program
  .name('huntbook')
  .description('HuntBook CLI: Detection-as-Code tooling for KQL Threat Hunting')
  .version('0.1.0');

// 1. VALIDATE COMMAND
program
  .command('validate')
  .description('Validate hunt YAML metadata and KQL queries against table schemas')
  .argument('[targetPath]', 'Specific hunt file or directory to validate', 'hunts')
  .action((targetPath) => {
    console.log(pc.bold(pc.cyan('\n🔍 HuntBook Detection-as-Code Validator\n')));

    const rootDir = process.cwd();
    const tablesDir = path.resolve(rootDir, 'schemas/tables');
    const schemaPath = path.resolve(rootDir, 'schemas/hunt.schema.json');

    const tableSchemas = loadTableSchemas(tablesDir);
    console.log(pc.dim(`Loaded ${tableSchemas.size} table schemas: ${Array.from(tableSchemas.keys()).join(', ')}`));

    function findHuntYamlFiles(dir: string): string[] {
      const results: string[] = [];
      if (!fs.existsSync(dir)) return results;
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          results.push(...findHuntYamlFiles(full));
        } else if (entry.name.endsWith('.hunt.yml')) {
          results.push(full);
        }
      }
      return results;
    }

    const huntFiles = fs.statSync(targetPath).isDirectory()
      ? findHuntYamlFiles(targetPath)
      : [targetPath];

    if (huntFiles.length === 0) {
      console.log(pc.yellow('No .hunt.yml files found to validate.'));
      process.exit(0);
    }

    let passedCount = 0;
    let failedCount = 0;

    for (const yamlFile of huntFiles) {
      const relYaml = path.relative(rootDir, yamlFile);
      const kqlFile = yamlFile.replace(/\.hunt\.yml$/, '.kql');
      const relKql = path.relative(rootDir, kqlFile);

      console.log(`\nChecking: ${pc.bold(relYaml)}`);

      const metaRes = validateHuntMetadata(yamlFile, schemaPath);
      if (!metaRes.valid) {
        console.log(pc.red(`  ✖ YAML Schema Error:`));
        for (const err of metaRes.errors) {
          console.log(pc.red(`    - ${err}`));
        }
        failedCount++;
        continue;
      }
      console.log(pc.green(`  ✔ YAML schema validation passed (${metaRes.data.id})`));

      if (!fs.existsSync(kqlFile)) {
        console.log(pc.red(`  ✖ Companion KQL file missing: ${relKql}`));
        failedCount++;
        continue;
      }

      const kqlContent = fs.readFileSync(kqlFile, 'utf8');

      if (!kqlContent.startsWith('//')) {
        console.log(pc.red(`  ✖ KQL file must begin with a comment header`));
        failedCount++;
        continue;
      }

      if (metaRes.data.parameters && Array.isArray(metaRes.data.parameters)) {
        let paramsOk = true;
        for (const p of metaRes.data.parameters) {
          const letRegex = new RegExp(`let\\s+${p.name}\\s*=`);
          if (!letRegex.test(kqlContent)) {
            console.log(pc.red(`  ✖ Parameter '${p.name}' declared in YAML missing from KQL let statements`));
            paramsOk = false;
          }
        }
        if (!paramsOk) {
          failedCount++;
          continue;
        }
      }

      const kqlRes = validateKql(kqlContent, tableSchemas);
      if (!kqlRes.valid) {
        console.log(pc.red(`  ✖ KQL Syntax / Semantic Errors in ${relKql}:`));
        for (const err of kqlRes.errors) {
          console.log(pc.red(`    - ${err}`));
        }
        failedCount++;
        continue;
      }

      console.log(pc.green(`  ✔ KQL AST & semantic validation passed`));
      passedCount++;
    }

    console.log(pc.bold('\n' + '─'.repeat(50)));
    console.log(
      pc.bold(
        `Results: ${pc.green(`${passedCount} passed`)}, ${failedCount > 0 ? pc.red(`${failedCount} failed`) : '0 failed'}`
      )
    );

    if (failedCount > 0) {
      process.exit(1);
    }
  });

// 2. GENERATE COMMAND
program
  .command('generate')
  .description('Generate synthetic scenario datasets into .cache/datasets/')
  .option('-s, --scenario <id>', 'Specific scenario to generate (e.g. scenario-01)')
  .action((options) => {
    console.log(pc.bold(pc.cyan('\n⚙️  HuntBook Synthetic Telemetry Generator\n')));

    const rootDir = process.cwd();
    const scenariosDir = path.resolve(rootDir, 'scenarios');
    const cacheDir = path.resolve(rootDir, '.cache/datasets');

    if (!fs.existsSync(scenariosDir)) {
      console.log(pc.red('scenarios/ directory not found'));
      process.exit(1);
    }

    const scenarioFiles = fs.readdirSync(scenariosDir).filter(f => f.endsWith('.yml') || f.endsWith('.yaml'));
    for (const scFile of scenarioFiles) {
      const fullPath = path.join(scenariosDir, scFile);
      const scenario = loadScenarioFromFile(fullPath);

      if (options.scenario && scenario.id !== options.scenario) {
        continue;
      }

      console.log(`Generating dataset for ${pc.bold(scenario.id)}: ${scenario.title}`);
      const dataset = generateScenarioDataset(scenario);

      const outDir = path.join(cacheDir, scenario.id);
      fs.mkdirSync(outDir, { recursive: true });

      for (const [table, rows] of dataset.entries()) {
        const tableFile = path.join(outDir, `${table}.ndjson`);
        const ndjson = rows.map((r: any) => JSON.stringify(r)).join('\n');
        fs.writeFileSync(tableFile, ndjson, 'utf8');
        console.log(pc.dim(`  ✔ Wrote ${rows.length} rows -> ${path.relative(rootDir, tableFile)}`));
      }
    }

    console.log(pc.green('\n✔ Dataset generation complete!'));
  });

// 3. TEST COMMAND
program
  .command('test')
  .description('Run synthetic test assertions against generated datasets')
  .option('-h, --hunt <id>', 'Filter test to specific hunt ID (e.g. HB-ID-001)')
  .option('-r, --report <path>', 'Write JSON validation report to path', 'reports/latest-validation.json')
  .action(async (options) => {
    console.log(pc.bold(pc.cyan('\n🧪 HuntBook Threat Hunting Test Runner\n')));

    const rootDir = process.cwd();
    const tableSchemas = loadTableSchemas(path.resolve(rootDir, 'schemas/tables'));
    const kusto = new KustoClient();
    const isOnline = await kusto.isHealthy();

    console.log(
      `Kusto Local Emulator (:8080): ${isOnline ? pc.green('ONLINE (ingesting & executing in Kusto)') : pc.yellow('OFFLINE (using in-memory KQL evaluator)')}`
    );

    if (!isOnline) {
      console.log(
        pc.dim('  To run live in Kusto emulator: run "docker compose up -d kusto-emulator"\n')
      );
    }

    function findHuntYamlFiles(dir: string): string[] {
      const results: string[] = [];
      if (!fs.existsSync(dir)) return results;
      const entries = fs.readdirSync(dir, { withFileTypes: true });
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          results.push(...findHuntYamlFiles(full));
        } else if (entry.name.endsWith('.hunt.yml')) {
          results.push(full);
        }
      }
      return results;
    }

    const huntFiles = findHuntYamlFiles(path.resolve(rootDir, 'hunts'));
    let totalTests = 0;
    let passedTests = 0;
    let totalHunts = 0;
    let attackTotal = 0;
    let attackPassed = 0;
    let baselineTotal = 0;
    let baselinePassed = 0;
    let kustoExecutions = 0;
    let baselineTableCounts: Record<string, number> | null = null;
    const reportResults: Array<{
      huntId: string;
      dataset: string;
      type: 'attack' | 'baseline';
      tables: string[];
      passed: boolean;
      matchedRows: number;
      durationMs: number;
      engine: 'kusto-emulator' | 'in-memory-kql-interpreter';
      errors: string[];
    }> = [];

    for (const yamlFile of huntFiles) {
      const content = fs.readFileSync(yamlFile, 'utf8');
      const hunt = YAML.parse(content);

      if (options.hunt && hunt.id !== options.hunt) {
        continue;
      }

      if (!hunt.tests || !Array.isArray(hunt.tests)) {
        continue;
      }

      totalHunts++;
      console.log(`\nHunt ${pc.bold(hunt.id)}: ${hunt.title}`);

      for (const t of hunt.tests as HuntTestCase[]) {
        totalTests++;
        const isBaseline = t.dataset === 'baseline';
        if (isBaseline) baselineTotal++;
        else attackTotal++;
        process.stdout.write(`  [Test] dataset: ${t.dataset} ... `);

        const scMap: Record<string, string> = {
          'scenario-01': '01-password-spray-to-mailbox-rule.yml',
          'scenario-02': '02-phish-to-powershell-to-persistence.yml',
          'scenario-03': '03-ransomware-precursors.yml'
        };

        const kqlFile = yamlFile.replace(/\.hunt\.yml$/, '.kql');
        const queryText = fs.existsSync(kqlFile) ? fs.readFileSync(kqlFile, 'utf8') : '';

        let rows: Record<string, any>[] = [];
        const execStartTime = Date.now();

        let targetDataset: Map<string, Record<string, any>[]> | null = null;
        if (isBaseline) {
          targetDataset = generateScenarioDataset({
            id: 'baseline',
            title: 'Benign Enterprise Baseline Noise',
            seed: 1337,
            window: { start: '2026-11-05T00:00:00Z', duration: '24h' },
            baseline: {
              users: 50,
              tables: [...ALL_BASELINE_TABLES]
            },
            steps: []
          });
          if (!baselineTableCounts) {
            baselineTableCounts = {};
            for (const [tbl, tblRows] of targetDataset.entries()) {
              baselineTableCounts[tbl] = tblRows.length;
            }
          }
        } else if (scMap[t.dataset]) {
          const scPath = path.resolve(rootDir, 'scenarios', scMap[t.dataset]);
          const scenario = loadScenarioFromFile(scPath);
          targetDataset = generateScenarioDataset(scenario);
        } else {
          console.log(pc.red(`✖ FAIL (Unknown dataset '${t.dataset}')`));
          continue;
        }

        if (!targetDataset) {
          console.log(pc.red(`✖ FAIL (Dataset '${t.dataset}' could not be loaded)`));
          continue;
        }

        if (isOnline) {
          // Execute directly in Kusto emulator after schema reset + telemetry ingestion (no silent fallback)
          try {
            rows = await runQueryInKustoEmulator(kusto, targetDataset, tableSchemas, queryText);
            kustoExecutions++;
          } catch (err: any) {
            const durationMs = Date.now() - execStartTime;
            console.log(pc.red(`✖ FAIL (Kusto emulator error in ${durationMs}ms)`));
            console.log(pc.red(`    - Hunt: ${hunt.id} (${path.relative(rootDir, kqlFile)})`));
            console.log(pc.red(`    - Dataset: ${t.dataset} (tables: ${Array.from(targetDataset.keys()).join(', ') || 'none'})`));
            console.log(pc.red(`    - Error: ${err?.message || String(err)}`));
            continue;
          }
        } else {
          rows = evaluateKqlQuery(queryText, targetDataset);
        }

        const durationMs = Date.now() - execStartTime;
        const assertion = evaluateAssertions(rows, t.expect);
        reportResults.push({
          huntId: hunt.id,
          dataset: t.dataset,
          type: isBaseline ? 'baseline' : 'attack',
          tables: hunt.tables || [],
          passed: assertion.passed,
          matchedRows: rows.length,
          durationMs,
          engine: isOnline ? 'kusto-emulator' : 'in-memory-kql-interpreter',
          errors: assertion.errors
        });
        if (assertion.passed) {
          console.log(pc.green(`✔ PASS (${rows.length} rows matched in ${durationMs}ms)`));
          passedTests++;
          if (isBaseline) baselinePassed++;
          else attackPassed++;
        } else {
          console.log(pc.red(`✖ FAIL (${rows.length} rows in ${durationMs}ms)`));
          for (const err of assertion.errors) {
            console.log(pc.red(`    - ${err}`));
          }
        }
      }
    }

    console.log(pc.bold('\n' + '─'.repeat(50)));
    console.log(
      pc.bold(
        `Test Summary: ${pc.green(`${passedTests} passed`)}, ${totalTests - passedTests > 0 ? pc.red(`${totalTests - passedTests} failed`) : '0 failed'}`
      )
    );
    console.log(`  Hunts Evaluated:            ${totalHunts}`);
    console.log(`  Positive Attack Assertions: ${attackPassed}/${attackTotal} passed`);
    console.log(`  Benign Baseline Assertions: ${baselinePassed}/${baselineTotal} passed`);
    console.log(`  Real Kusto Executions:      ${kustoExecutions}/${totalTests}`);
    if (baselineTableCounts) {
      console.log('  Benign Events Per Table:');
      for (const [tbl, cnt] of Object.entries(baselineTableCounts).sort()) {
        console.log(`    - ${tbl}: ${cnt} rows`);
      }
    }

    if (!options.hunt) {
      let commitSha = process.env.GITHUB_SHA || 'unknown';
      if (commitSha === 'unknown') {
        try {
          commitSha = execSync('git rev-parse HEAD', { cwd: rootDir, encoding: 'utf8' }).trim();
        } catch {
          // ignore if git is unavailable
        }
      }
      const reportPath = path.resolve(rootDir, options.report || 'reports/latest-validation.json');
      fs.mkdirSync(path.dirname(reportPath), { recursive: true });
      fs.writeFileSync(
        reportPath,
        JSON.stringify(
          {
            commitSha,
            executedAt: new Date().toISOString(),
            validationEnvironment: {
              engine: isOnline ? 'kusto-emulator' : 'in-memory-kql-interpreter',
              nodeVersion: process.version,
              platform: process.platform
            },
            baselineSeed: 1337,
            summary: {
              huntsEvaluated: totalHunts,
              standardAssertions: {
                totalAssertions: totalTests,
                passedAssertions: passedTests,
                failedAssertions: totalTests - passedTests,
                positiveAttackAssertions: { passed: attackPassed, total: attackTotal },
                benignBaselineAssertions: { passed: baselinePassed, total: baselineTotal }
              },
              realKustoExecution: {
                engine: isOnline ? 'kusto-emulator' : 'in-memory-kql-interpreter',
                executedCount: kustoExecutions,
                totalAssertions: totalTests
              }
            },
            benignEventsPerTable: baselineTableCounts || {},
            results: reportResults
          },
          null,
          2
        ),
        'utf8'
      );
      console.log(pc.dim(`\n📄 Wrote validation report -> ${path.relative(rootDir, reportPath)}`));
    }

    if (passedTests < totalTests) {
      process.exit(1);
    }
  });

// 4. BUILD COMMAND (Catalog & Coverage)
program
  .command('build')
  .description('Build catalog.json, coverage.json, and navigator-layer.json artifacts')
  .option('-o, --output <dir>', 'Output directory for artifacts', 'dist')
  .action((options) => {
    console.log(pc.bold(pc.cyan('\n📦 HuntBook Catalog & Coverage Builder\n')));

    const rootDir = process.cwd();
    const huntsDir = path.resolve(rootDir, 'hunts');
    const scenariosDir = path.resolve(rootDir, 'scenarios');
    const outDir = path.resolve(rootDir, options.output);

    fs.mkdirSync(outDir, { recursive: true });

    // 1. Build catalog
    const catalog = buildCatalog(huntsDir, scenariosDir);
    const catalogPath = path.join(outDir, 'catalog.json');
    fs.writeFileSync(catalogPath, JSON.stringify(catalog, null, 2), 'utf8');
    console.log(pc.green(`✔ Built catalog.json (${catalog.stats.huntCount} hunts, ${catalog.stats.techniqueCount} techniques)`));

    // 2. Build coverage & navigator layer
    const { coverage, navigatorLayer } = buildCoverage(catalog);
    const coveragePath = path.join(outDir, 'coverage.json');
    const navigatorPath = path.join(outDir, 'navigator-layer.json');

    fs.writeFileSync(coveragePath, JSON.stringify(coverage, null, 2), 'utf8');
    fs.writeFileSync(navigatorPath, JSON.stringify(navigatorLayer, null, 2), 'utf8');

    console.log(pc.green(`✔ Built coverage.json (${coverage.coverageStats.totalTactics} tactics covered)`));
    console.log(pc.green(`✔ Built navigator-layer.json (MITRE ATT&CK Navigator v4.5 compatible)`));

    console.log(pc.bold('\n' + '─'.repeat(50)));
    console.log(pc.bold('Catalog Statistics:'));
    console.log(`  Hunts: ${pc.cyan(catalog.stats.huntCount)}`);
    console.log(`  Techniques: ${pc.cyan(catalog.stats.techniqueCount)}`);
    console.log(`  Tactics: ${pc.cyan(catalog.stats.tacticCount)}`);
    console.log(`  Validation: ${pc.blue(`synthetic: ${catalog.stats.validationBreakdown.synthetic}`)}, ${pc.dim(`syntax: ${catalog.stats.validationBreakdown.syntax}`)}`);
    console.log(pc.dim(`\nArtifacts written to: ${path.relative(rootDir, outDir)}/`));
  });

// 5. EXPORT SENTINEL COMMAND
program
  .command('export')
  .description('Export hunt detections to platform-native rule definitions')
  .argument('<platform>', 'Target platform (sentinel)')
  .argument('<huntId>', 'Hunt ID to export (e.g. HB-ID-001)')
  .option('-o, --output <file>', 'Output file path (defaults to stdout)')
  .action((platform, huntId, options) => {
    if (platform.toLowerCase() !== 'sentinel') {
      console.error(pc.red(`Unsupported platform: '${platform}'. Supported platforms: sentinel`));
      process.exit(1);
    }

    const rootDir = process.cwd();
    const huntsDir = path.resolve(rootDir, 'hunts');
    const scenariosDir = path.resolve(rootDir, 'scenarios');

    const catalog = buildCatalog(huntsDir, scenariosDir);
    const hunt = catalog.hunts.find(h => h.id.toLowerCase() === huntId.toLowerCase());

    if (!hunt) {
      console.error(pc.red(`Hunt not found: '${huntId}'`));
      process.exit(1);
    }

    const yamlOutput = exportSentinelAnalyticsRule(hunt);

    if (options.output) {
      const outPath = path.resolve(rootDir, options.output);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, yamlOutput, 'utf8');
      console.log(pc.green(`✔ Exported Sentinel analytics rule to: ${path.relative(rootDir, outPath)}`));
    } else {
      console.log(yamlOutput);
    }
  });

program.parse(process.argv);
