export type ReportEvidenceStatus = 'passed' | 'failed' | 'unavailable' | 'stale';
export type WorkflowStatus = 'success' | 'failure' | 'in_progress' | 'unavailable';
export type KustoIntegrationStatus = 'success' | 'failure' | 'skipped' | 'in_progress' | 'unavailable';

export interface PerHuntOutcome {
  huntId: string;
  positive: { passed: boolean; matchedRows: number; engine: string; durationMs: number } | null;
  benign: { passed: boolean; matchedRows: number; engine: string; durationMs: number } | null;
}

export interface MultiSeedResult {
  seed: number;
  engine: 'kusto-emulator' | 'in-memory-kql-interpreter';
  huntsChecked: number;
  falsePositives: number;
  passed: boolean;
}

export interface ThresholdResult {
  huntId: string;
  caseName: string;
  expectedRows: number;
  actualRows: number;
  passed: boolean;
  engine: string;
}

export interface ValidationReportV2 {
  commitSha: string;
  workflowRunUrl: string | null;
  executedAt: string;
  versions?: { generatorVersion: string; scenarioVersion: string; cliVersion: string };
  validationEnvironment?: { engine: string; nodeVersion: string; platform: string };
  enginesByCategory?: {
    standardAssertions: string;
    thresholdBoundary: string;
    multiSeedBaseline: string;
  };
  summary?: {
    huntsEvaluated: number;
    standardAssertions: {
      totalAssertions: number;
      passedAssertions: number;
      failedAssertions: number;
      positiveAttackAssertions: { passed: number; total: number };
      benignBaselineAssertions: { passed: number; total: number };
    };
    thresholdBoundary?: { totalCases: number; passedCases: number; failedCases: number };
    multiSeedBaseline?: { totalRuns: number; passedRuns: number; failedRuns: number };
  };
  perHuntResults?: PerHuntOutcome[];
  thresholdBoundaryResults?: ThresholdResult[];
  multiSeedResults?: MultiSeedResult[];
}

export interface LiveCiRun {
  id: number;
  head_sha: string;
  html_url: string;
  updated_at: string;
  conclusion: string | null;
  status: string;
  jobs_url?: string;
}

export interface LiveCiJob {
  name: string;
  status: string;
  conclusion: string | null;
}

export interface DerivedValidationState {
  reportEvidenceStatus: ReportEvidenceStatus;
  workflowStatus: WorkflowStatus;
  kustoIntegrationStatus: KustoIntegrationStatus;
  overallHealthy: boolean;
}

const isNonNegInt = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;

const isPosInt = (v: unknown): v is number =>
  typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

export function isReportComplete(
  report: ValidationReportV2 | null,
  expectedHuntIds?: string[]
): boolean {
  if (!report) return false;

  // 1. Valid hexadecimal commit SHA (7..40 hex chars)
  if (typeof report.commitSha !== 'string' || !/^[a-f0-9]{7,40}$/i.test(report.commitSha.trim())) {
    return false;
  }

  // 2. Valid execution timestamp
  if (typeof report.executedAt !== 'string' || Number.isNaN(Date.parse(report.executedAt))) {
    return false;
  }

  // 3. Standard assertion totals and internally consistent safe-integer counts
  const std = report.summary?.standardAssertions;
  if (
    !std ||
    !isPosInt(std.totalAssertions) ||
    !isNonNegInt(std.passedAssertions) ||
    !isNonNegInt(std.failedAssertions) ||
    std.passedAssertions + std.failedAssertions !== std.totalAssertions
  ) {
    return false;
  }
  const pos = std.positiveAttackAssertions;
  const ben = std.benignBaselineAssertions;
  if (
    !pos ||
    !ben ||
    !isNonNegInt(pos.passed) ||
    !isNonNegInt(pos.total) ||
    !isNonNegInt(ben.passed) ||
    !isNonNegInt(ben.total) ||
    pos.passed > pos.total ||
    ben.passed > ben.total ||
    pos.total + ben.total !== std.totalAssertions ||
    pos.passed + ben.passed !== std.passedAssertions
  ) {
    return false;
  }

  // 4. Threshold-boundary evidence & array cross-check
  const thresh = report.summary?.thresholdBoundary;
  if (
    !thresh ||
    !isPosInt(thresh.totalCases) ||
    !isNonNegInt(thresh.passedCases) ||
    !isNonNegInt(thresh.failedCases) ||
    thresh.passedCases + thresh.failedCases !== thresh.totalCases
  ) {
    return false;
  }
  if (!Array.isArray(report.thresholdBoundaryResults) || report.thresholdBoundaryResults.length !== thresh.totalCases) {
    return false;
  }
  let threshArrPassed = 0;
  for (const tc of report.thresholdBoundaryResults) {
    if (
      !tc ||
      typeof tc.huntId !== 'string' ||
      typeof tc.passed !== 'boolean' ||
      !isNonNegInt(tc.expectedRows) ||
      !isNonNegInt(tc.actualRows) ||
      tc.passed !== (tc.actualRows === tc.expectedRows)
    ) {
      return false;
    }
    if (tc.passed) threshArrPassed++;
  }
  if (threshArrPassed !== thresh.passedCases) {
    return false;
  }

  // 5. Multi-seed evidence & array cross-check
  const seeds = report.summary?.multiSeedBaseline;
  if (
    !seeds ||
    !isPosInt(seeds.totalRuns) ||
    !isNonNegInt(seeds.passedRuns) ||
    !isNonNegInt(seeds.failedRuns) ||
    seeds.passedRuns + seeds.failedRuns !== seeds.totalRuns
  ) {
    return false;
  }
  if (!Array.isArray(report.multiSeedResults) || report.multiSeedResults.length !== seeds.totalRuns) {
    return false;
  }
  let seedArrPassed = 0;
  const seenSeedEngine = new Set<string>();
  for (const sr of report.multiSeedResults) {
    if (
      !sr ||
      !isPosInt(sr.seed) ||
      !isPosInt(sr.huntsChecked) ||
      !isNonNegInt(sr.falsePositives) ||
      typeof sr.engine !== 'string' ||
      sr.engine.trim().length === 0 ||
      typeof sr.passed !== 'boolean' ||
      sr.passed !== (sr.falsePositives === 0)
    ) {
      return false;
    }
    const key = `${sr.seed}:${sr.engine}`;
    if (seenSeedEngine.has(key)) {
      return false;
    }
    seenSeedEngine.add(key);
    if (sr.passed) seedArrPassed++;
  }
  if (seedArrPassed !== seeds.passedRuns) {
    return false;
  }

  // 6 & 7. Positive integer huntsEvaluated, no duplicate huntIds, exact inventory coverage, and both positive+benign outcomes
  const huntsEvaluated = report.summary?.huntsEvaluated;
  const perHunt = report.perHuntResults;
  if (!isPosInt(huntsEvaluated) || !Array.isArray(perHunt) || perHunt.length !== huntsEvaluated) {
    return false;
  }

  const byId = new Map<string, PerHuntOutcome>();
  for (const entry of perHunt) {
    if (
      !entry ||
      typeof entry.huntId !== 'string' ||
      entry.huntId.trim().length === 0 ||
      byId.has(entry.huntId) ||
      !entry.positive ||
      typeof entry.positive.passed !== 'boolean' ||
      !isNonNegInt(entry.positive.matchedRows) ||
      !isNonNegInt(entry.positive.durationMs) ||
      !entry.benign ||
      typeof entry.benign.passed !== 'boolean' ||
      !isNonNegInt(entry.benign.matchedRows) ||
      !isNonNegInt(entry.benign.durationMs)
    ) {
      return false;
    }
    byId.set(entry.huntId, entry);
  }

  if (expectedHuntIds && expectedHuntIds.length > 0) {
    const expectedSet = new Set(expectedHuntIds);
    if (expectedSet.size !== expectedHuntIds.length) return false;
    if (byId.size !== expectedSet.size) return false;
    for (const id of expectedSet) {
      if (!byId.has(id)) return false;
    }
  }

  return true;
}

export function deriveValidationStates(
  report: ValidationReportV2 | null,
  liveCi: LiveCiRun | null,
  jobs: LiveCiJob[] | null,
  expectedHuntIds?: string[]
): DerivedValidationState {
  let workflowStatus: WorkflowStatus = 'unavailable';
  if (liveCi) {
    if (liveCi.status !== 'completed') {
      workflowStatus = 'in_progress';
    } else if (liveCi.conclusion === 'success') {
      workflowStatus = 'success';
    } else {
      workflowStatus = 'failure';
    }
  }

  let kustoIntegrationStatus: KustoIntegrationStatus = 'unavailable';
  if (jobs && jobs.length > 0) {
    const kustoJob = jobs.find((j) =>
      j.name.toLowerCase().includes('kusto emulator integration')
    );
    if (kustoJob) {
      if (kustoJob.status !== 'completed') {
        kustoIntegrationStatus = 'in_progress';
      } else if (kustoJob.conclusion === 'success') {
        kustoIntegrationStatus = 'success';
      } else if (kustoJob.conclusion === 'skipped') {
        kustoIntegrationStatus = 'skipped';
      } else {
        kustoIntegrationStatus = 'failure';
      }
    }
  }

  let reportEvidenceStatus: ReportEvidenceStatus = 'unavailable';
  if (isReportComplete(report, expectedHuntIds)) {
    const r = report!;
    const stdFailed = r.summary!.standardAssertions.failedAssertions > 0;
    const threshFailed = r.summary!.thresholdBoundary!.failedCases > 0;
    const seedFailed = r.summary!.multiSeedBaseline!.failedRuns > 0;
    const perHuntFailed = r.perHuntResults!.some(
      (h) => !h.positive?.passed || !h.benign?.passed
    );

    if (stdFailed || threshFailed || seedFailed || perHuntFailed) {
      reportEvidenceStatus = 'failed';
    } else if (liveCi?.head_sha && r.commitSha !== liveCi.head_sha) {
      reportEvidenceStatus = 'stale';
    } else {
      reportEvidenceStatus = 'passed';
    }
  }

  const overallHealthy =
    reportEvidenceStatus === 'passed' &&
    workflowStatus === 'success' &&
    kustoIntegrationStatus === 'success';

  return {
    reportEvidenceStatus,
    workflowStatus,
    kustoIntegrationStatus,
    overallHealthy
  };
}

