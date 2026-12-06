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

export function isReportComplete(
  report: ValidationReportV2 | null,
  expectedHuntIds?: string[]
): boolean {
  if (!report) return false;

  // 1. Valid commit SHA
  if (typeof report.commitSha !== 'string' || report.commitSha.trim().length < 7 || report.commitSha === 'unknown') {
    return false;
  }

  // 2. Valid execution timestamp
  if (typeof report.executedAt !== 'string' || Number.isNaN(Date.parse(report.executedAt))) {
    return false;
  }

  // 3. Standard assertion totals and internally consistent counts
  const std = report.summary?.standardAssertions;
  if (
    !std ||
    typeof std.totalAssertions !== 'number' ||
    typeof std.passedAssertions !== 'number' ||
    typeof std.failedAssertions !== 'number' ||
    std.totalAssertions <= 0 ||
    std.passedAssertions < 0 ||
    std.failedAssertions < 0 ||
    std.passedAssertions + std.failedAssertions !== std.totalAssertions
  ) {
    return false;
  }
  if (
    !std.positiveAttackAssertions ||
    !std.benignBaselineAssertions ||
    std.positiveAttackAssertions.total + std.benignBaselineAssertions.total !== std.totalAssertions ||
    std.positiveAttackAssertions.passed + std.benignBaselineAssertions.passed !== std.passedAssertions
  ) {
    return false;
  }

  // 4. Threshold-boundary evidence
  const thresh = report.summary?.thresholdBoundary;
  if (
    !thresh ||
    typeof thresh.totalCases !== 'number' ||
    typeof thresh.passedCases !== 'number' ||
    typeof thresh.failedCases !== 'number' ||
    thresh.totalCases <= 0 ||
    thresh.passedCases < 0 ||
    thresh.failedCases < 0 ||
    thresh.passedCases + thresh.failedCases !== thresh.totalCases
  ) {
    return false;
  }

  // 5. Multi-seed evidence
  const seeds = report.summary?.multiSeedBaseline;
  if (
    !seeds ||
    typeof seeds.totalRuns !== 'number' ||
    typeof seeds.passedRuns !== 'number' ||
    typeof seeds.failedRuns !== 'number' ||
    seeds.totalRuns <= 0 ||
    seeds.passedRuns < 0 ||
    seeds.failedRuns < 0 ||
    seeds.passedRuns + seeds.failedRuns !== seeds.totalRuns
  ) {
    return false;
  }

  // 6 & 7. Per-hunt results cover expected hunt inventory and each has both positive and benign outcomes
  const perHunt = report.perHuntResults;
  if (!Array.isArray(perHunt) || perHunt.length === 0) {
    return false;
  }
  if (typeof report.summary?.huntsEvaluated !== 'number' || perHunt.length < report.summary.huntsEvaluated) {
    return false;
  }

  const byId = new Map<string, PerHuntOutcome>();
  for (const entry of perHunt) {
    if (
      !entry ||
      typeof entry.huntId !== 'string' ||
      !entry.positive ||
      typeof entry.positive.passed !== 'boolean' ||
      !entry.benign ||
      typeof entry.benign.passed !== 'boolean'
    ) {
      return false;
    }
    byId.set(entry.huntId, entry);
  }

  if (expectedHuntIds && expectedHuntIds.length > 0) {
    for (const id of expectedHuntIds) {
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

