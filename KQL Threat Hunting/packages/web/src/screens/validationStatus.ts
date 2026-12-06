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

export function deriveValidationStates(
  report: ValidationReportV2 | null,
  liveCi: LiveCiRun | null,
  jobs: LiveCiJob[] | null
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
  if (report) {
    const stdFailed = (report.summary?.standardAssertions?.failedAssertions ?? 0) > 0;
    const threshFailed = (report.summary?.thresholdBoundary?.failedCases ?? 0) > 0;
    const seedFailed = (report.summary?.multiSeedBaseline?.failedRuns ?? 0) > 0;

    if (stdFailed || threshFailed || seedFailed) {
      reportEvidenceStatus = 'failed';
    } else if (liveCi?.head_sha && report.commitSha && report.commitSha !== liveCi.head_sha) {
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

