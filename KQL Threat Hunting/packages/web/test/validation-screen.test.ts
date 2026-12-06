import { describe, it, expect } from 'vitest';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { deriveValidationStates, type ValidationReportV2, type LiveCiRun, type LiveCiJob } from '../src/screens/validationStatus.js';
import { ValidationScreen } from '../src/screens/ValidationScreen.js';
import type { CatalogHunt } from '../src/types/index.js';

const sampleHunts: CatalogHunt[] = [
  {
    id: 'HB-C2-001',
    title: 'Periodic C2 Beaconing',
    category: 'c2',
    mitre: ['T1071'],
    severity: 'High',
    tables: ['DeviceNetworkEvents'],
    validation_level: 'synthetic',
    kql: 'DeviceNetworkEvents',
    tests: { total: 2, passed: 2 }
  } as unknown as CatalogHunt,
  {
    id: 'HB-ID-001',
    title: 'Password Spray',
    category: 'identity',
    mitre: ['T1110.003'],
    severity: 'High',
    tables: ['SigninLogs'],
    validation_level: 'synthetic',
    kql: 'SigninLogs',
    tests: { total: 2, passed: 2 }
  } as unknown as CatalogHunt
];

const baseReport: ValidationReportV2 = {
  commitSha: '81cc3e6dc13ae7f327e1ca2c74dda32b4abf9caa',
  workflowRunUrl: 'https://github.com/example/runs/1',
  executedAt: '2026-12-06T12:00:00.000Z',
  validationEnvironment: { engine: 'in-memory-kql-interpreter', nodeVersion: 'v22', platform: 'linux' },
  enginesByCategory: {
    standardAssertions: 'in-memory-kql-interpreter',
    thresholdBoundary: 'in-memory-kql-interpreter',
    multiSeedBaseline: 'in-memory-kql-interpreter'
  },
  summary: {
    huntsEvaluated: 2,
    standardAssertions: {
      totalAssertions: 4,
      passedAssertions: 4,
      failedAssertions: 0,
      positiveAttackAssertions: { passed: 2, total: 2 },
      benignBaselineAssertions: { passed: 2, total: 2 }
    },
    thresholdBoundary: { totalCases: 2, passedCases: 2, failedCases: 0 },
    multiSeedBaseline: { totalRuns: 2, passedRuns: 2, failedRuns: 0 }
  },
  thresholdBoundaryResults: [
    { huntId: 'HB-C2-001', caseName: 'below_threshold', expectedRows: 0, actualRows: 0, passed: true, engine: 'in-memory-kql-interpreter' },
    { huntId: 'HB-C2-001', caseName: 'at_threshold', expectedRows: 1, actualRows: 1, passed: true, engine: 'in-memory-kql-interpreter' }
  ],
  multiSeedResults: [
    { seed: 1337, engine: 'in-memory-kql-interpreter', huntsChecked: 2, falsePositives: 0, passed: true },
    { seed: 2026, engine: 'in-memory-kql-interpreter', huntsChecked: 2, falsePositives: 0, passed: true }
  ],
  perHuntResults: [
    {
      huntId: 'HB-C2-001',
      positive: { passed: true, matchedRows: 1, engine: 'in-memory-kql-interpreter', durationMs: 5 },
      benign: { passed: true, matchedRows: 0, engine: 'in-memory-kql-interpreter', durationMs: 5 }
    },
    {
      huntId: 'HB-ID-001',
      positive: { passed: true, matchedRows: 1, engine: 'in-memory-kql-interpreter', durationMs: 5 },
      benign: { passed: true, matchedRows: 0, engine: 'in-memory-kql-interpreter', durationMs: 5 }
    }
  ]
};

describe('ValidationScreen & CI Evidence State Gating', () => {
  it('flags stale report when report commitSha differs from live CI head_sha', () => {
    const liveCi: LiveCiRun = {
      id: 2,
      head_sha: '9999999999999999999999999999999999999999',
      html_url: 'https://github.com/example/runs/2',
      updated_at: '2026-12-06T12:10:00.000Z',
      status: 'completed',
      conclusion: 'success'
    };
    const jobs: LiveCiJob[] = [
      { name: 'Detection-as-Code Static & Synthetic Verification', status: 'completed', conclusion: 'success' },
      { name: 'Real Kusto Emulator Integration Tests', status: 'completed', conclusion: 'success' }
    ];

    const state = deriveValidationStates(baseReport, liveCi, jobs);
    expect(state.reportEvidenceStatus).toBe('stale');
    expect(state.overallHealthy).toBe(false);

    const html = renderToStaticMarkup(
      React.createElement(ValidationScreen, {
        hunts: sampleHunts,
        onSelectHunt: () => {},
        initialState: { report: baseReport, reportStatus: 'loaded', liveCi, ciJobs: jobs }
      })
    );
    expect(html).toContain('Stale validation report:');
  });

  it('shows failure banner and overallHealthy=false when same-commit Kusto integration job fails', () => {
    const liveCi: LiveCiRun = {
      id: 3,
      head_sha: baseReport.commitSha,
      html_url: 'https://github.com/example/runs/3',
      updated_at: '2026-12-06T12:10:00.000Z',
      status: 'completed',
      conclusion: 'failure'
    };
    const jobs: LiveCiJob[] = [
      { name: 'Detection-as-Code Static & Synthetic Verification', status: 'completed', conclusion: 'success' },
      { name: 'Real Kusto Emulator Integration Tests', status: 'completed', conclusion: 'failure' }
    ];

    const state = deriveValidationStates(baseReport, liveCi, jobs);
    expect(state.reportEvidenceStatus).toBe('passed');
    expect(state.workflowStatus).toBe('failure');
    expect(state.kustoIntegrationStatus).toBe('failure');
    expect(state.overallHealthy).toBe(false);

    const html = renderToStaticMarkup(
      React.createElement(ValidationScreen, {
        hunts: sampleHunts,
        onSelectHunt: () => {},
        initialState: { report: baseReport, reportStatus: 'loaded', liveCi, ciJobs: jobs }
      })
    );
    expect(html).toContain('Latest CI workflow failed.');
    expect(html).toContain('CI Pipeline Failed');
  });

  it('handles unavailable GitHub API gracefully without claiming pipeline health', () => {
    const state = deriveValidationStates(baseReport, null, null);
    expect(state.reportEvidenceStatus).toBe('passed');
    expect(state.workflowStatus).toBe('unavailable');
    expect(state.kustoIntegrationStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);
  });

  it('marks missing report as unavailable and renders UNVERIFIED for hunts', () => {
    const state = deriveValidationStates(null, null, null);
    expect(state.reportEvidenceStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);

    const html = renderToStaticMarkup(
      React.createElement(ValidationScreen, {
        hunts: sampleHunts,
        onSelectHunt: () => {},
        initialState: { report: null, reportStatus: 'unavailable', liveCi: null, ciJobs: null }
      })
    );
    expect(html).toContain('Bundled validation report unavailable.');
    expect(html).toContain('UNVERIFIED');
  });

  it('handles partial evidence and failed assertions accurately', () => {
    const partialReport: ValidationReportV2 = {
      ...baseReport,
      summary: {
        ...baseReport.summary!,
        thresholdBoundary: { totalCases: 12, passedCases: 11, failedCases: 1 }
      },
      perHuntResults: [baseReport.perHuntResults![0]] // HB-ID-001 omitted
    };
    const liveCi: LiveCiRun = {
      id: 4,
      head_sha: baseReport.commitSha,
      html_url: 'https://github.com/example/runs/4',
      updated_at: '2026-12-06T12:10:00.000Z',
      status: 'completed',
      conclusion: 'success'
    };
    const jobs: LiveCiJob[] = [
      { name: 'Real Kusto Emulator Integration Tests', status: 'completed', conclusion: 'success' }
    ];

    const state = deriveValidationStates(partialReport, liveCi, jobs, sampleHunts.map((h) => h.id));
    expect(state.reportEvidenceStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);

    const html = renderToStaticMarkup(
      React.createElement(ValidationScreen, {
        hunts: sampleHunts,
        onSelectHunt: () => {},
        initialState: { report: partialReport, reportStatus: 'loaded', liveCi, ciJobs: jobs }
      })
    );
    expect(html).toContain('PASSED');
    expect(html).toContain('UNVERIFIED');
  });

  it('classifies empty or malformed report as unavailable instead of passed', () => {
    const malformed = {
      commitSha: '',
      workflowRunUrl: null,
      executedAt: '',
      summary: {},
      perHuntResults: []
    } as unknown as ValidationReportV2;

    const state = deriveValidationStates(malformed, null, null);
    expect(state.reportEvidenceStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);
  });

  it('classifies report as unavailable when summary says passed but perHuntResults are missing', () => {
    const missingHuntsReport: ValidationReportV2 = {
      ...baseReport,
      perHuntResults: []
    };

    const state = deriveValidationStates(missingHuntsReport, null, null, sampleHunts.map((h) => h.id));
    expect(state.reportEvidenceStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);
  });

  it('classifies report as unavailable when assertion totals are internally inconsistent', () => {
    const inconsistentReport: ValidationReportV2 = {
      ...baseReport,
      summary: {
        ...baseReport.summary!,
        standardAssertions: {
          totalAssertions: 4,
          passedAssertions: 3,
          failedAssertions: 0, // 3 + 0 !== 4
          positiveAttackAssertions: { passed: 2, total: 2 },
          benignBaselineAssertions: { passed: 1, total: 2 }
        }
      }
    };

    const state = deriveValidationStates(inconsistentReport, null, null);
    expect(state.reportEvidenceStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);
  });

  it('rejects duplicate huntId entries when another hunt is omitted even if huntsEvaluated matches', () => {
    const duplicateHuntReport: ValidationReportV2 = {
      ...baseReport,
      perHuntResults: [
        baseReport.perHuntResults![0],
        { ...baseReport.perHuntResults![0] } // Duplicate HB-C2-001, HB-ID-001 omitted
      ]
    };

    const state = deriveValidationStates(
      duplicateHuntReport,
      null,
      null,
      sampleHunts.map((h) => h.id)
    );
    expect(state.reportEvidenceStatus).toBe('unavailable');
    expect(state.overallHealthy).toBe(false);
  });

  it('rejects non-hex commit SHA, non-integer counts, and mismatched detail arrays', () => {
    const badSha = deriveValidationStates({ ...baseReport, commitSha: 'not-a-hex-sha!' }, null, null);
    expect(badSha.reportEvidenceStatus).toBe('unavailable');

    const floatCount = deriveValidationStates(
      {
        ...baseReport,
        summary: {
          ...baseReport.summary!,
          huntsEvaluated: 2.5
        }
      },
      null,
      null
    );
    expect(floatCount.reportEvidenceStatus).toBe('unavailable');

    const mismatchedThreshArray = deriveValidationStates(
      {
        ...baseReport,
        thresholdBoundaryResults: [baseReport.thresholdBoundaryResults![0]] // 1 != totalCases 2
      },
      null,
      null
    );
    expect(mismatchedThreshArray.reportEvidenceStatus).toBe('unavailable');
  });

  it('rejects duplicate expectedHuntIds, inconsistent threshold/seed outcomes, and duplicate (seed, engine) entries', () => {
    // Duplicate expectedHuntIds should never pass set comparison
    const dupExpected = deriveValidationStates(baseReport, null, null, ['HB-C2-001', 'HB-C2-001']);
    expect(dupExpected.reportEvidenceStatus).toBe('unavailable');

    // Threshold passed: true when actualRows !== expectedRows
    const badThresh = deriveValidationStates(
      {
        ...baseReport,
        thresholdBoundaryResults: [
          { ...baseReport.thresholdBoundaryResults![0], expectedRows: 0, actualRows: 1, passed: true },
          baseReport.thresholdBoundaryResults![1]
        ]
      },
      null,
      null
    );
    expect(badThresh.reportEvidenceStatus).toBe('unavailable');

    // Negative per-hunt matchedRows
    const negMatched = deriveValidationStates(
      {
        ...baseReport,
        perHuntResults: [
          {
            ...baseReport.perHuntResults![0],
            positive: { ...baseReport.perHuntResults![0].positive!, matchedRows: -1 }
          },
          baseReport.perHuntResults![1]
        ]
      },
      null,
      null
    );
    expect(negMatched.reportEvidenceStatus).toBe('unavailable');

    // Duplicate (seed, engine) and inconsistent falsePositives vs passed
    const dupSeed = deriveValidationStates(
      {
        ...baseReport,
        multiSeedResults: [
          baseReport.multiSeedResults![0],
          { ...baseReport.multiSeedResults![0] }
        ]
      },
      null,
      null
    );
    expect(dupSeed.reportEvidenceStatus).toBe('unavailable');

    const badSeedPassed = deriveValidationStates(
      {
        ...baseReport,
        multiSeedResults: [
          { ...baseReport.multiSeedResults![0], falsePositives: 1, passed: true },
          baseReport.multiSeedResults![1]
        ]
      },
      null,
      null
    );
    expect(badSeedPassed.reportEvidenceStatus).toBe('unavailable');

    // Hybrid (same seed across different engines) is valid
    const hybridValid = deriveValidationStates(
      {
        ...baseReport,
        multiSeedResults: [
          { seed: 1337, engine: 'in-memory-kql-interpreter', huntsChecked: 2, falsePositives: 0, passed: true },
          { seed: 1337, engine: 'kusto-emulator', huntsChecked: 2, falsePositives: 0, passed: true }
        ]
      },
      null,
      null
    );
    expect(hybridValid.reportEvidenceStatus).toBe('passed');
  });

  it('marks overallHealthy=true only when report, workflow, and Kusto job all succeed on matching commit', () => {
    const liveCi: LiveCiRun = {
      id: 5,
      head_sha: baseReport.commitSha,
      html_url: 'https://github.com/example/runs/5',
      updated_at: '2026-12-06T12:10:00.000Z',
      status: 'completed',
      conclusion: 'success'
    };
    const jobs: LiveCiJob[] = [
      { name: 'Detection-as-Code Static & Synthetic Verification', status: 'completed', conclusion: 'success' },
      { name: 'Real Kusto Emulator Integration Tests', status: 'completed', conclusion: 'success' }
    ];
    const state = deriveValidationStates(baseReport, liveCi, jobs);
    expect(state.overallHealthy).toBe(true);
  });
});

