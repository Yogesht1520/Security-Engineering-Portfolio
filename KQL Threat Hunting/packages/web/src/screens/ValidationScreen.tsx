import React, { useEffect, useState } from 'react';
import {
  CheckCircle2,
  ShieldCheck,
  AlertTriangle,
  ExternalLink,
  XCircle,
  Clock,
  HelpCircle
} from 'lucide-react';
import type { CatalogHunt } from '../types/index.js';
import { ValidationBadge } from '../components/Badges.js';
import {
  deriveValidationStates,
  type LiveCiJob,
  type LiveCiRun,
  type PerHuntOutcome,
  type ValidationReportV2
} from './validationStatus.js';

interface ValidationScreenProps {
  hunts: CatalogHunt[];
  onSelectHunt: (hunt: CatalogHunt) => void;
  initialState?: {
    report: ValidationReportV2 | null;
    reportStatus: 'loading' | 'loaded' | 'unavailable';
    liveCi: LiveCiRun | null;
    ciJobs: LiveCiJob[] | null;
  };
}

export function ValidationScreen({ hunts, onSelectHunt, initialState }: ValidationScreenProps) {
  const [report, setReport] = useState<ValidationReportV2 | null>(initialState?.report ?? null);
  const [reportStatus, setReportStatus] = useState<'loading' | 'loaded' | 'unavailable'>(
    initialState?.reportStatus ?? 'loading'
  );
  const [liveCi, setLiveCi] = useState<LiveCiRun | null>(initialState?.liveCi ?? null);
  const [ciJobs, setCiJobs] = useState<LiveCiJob[] | null>(initialState?.ciJobs ?? null);

  useEffect(() => {
    if (initialState) return;
    let cancelled = false;

    fetch('./validation-report.json')
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('not found'))))
      .then((data: ValidationReportV2) => {
        if (!cancelled) {
          setReport(data);
          setReportStatus('loaded');
        }
      })
      .catch(() => {
        if (!cancelled) {
          setReport(null);
          setReportStatus('unavailable');
        }
      });

    fetch(
      'https://api.github.com/repos/Yogesht1520/Security-Engineering-Portfolio/actions/workflows/huntbook-ci.yml/runs?per_page=1'
    )
      .then((res) => (res.ok ? res.json() : Promise.reject(new Error('ci fetch failed'))))
      .then(async (payload) => {
        const latest: LiveCiRun | undefined = payload?.workflow_runs?.[0];
        if (!cancelled && latest) {
          setLiveCi(latest);
          try {
            const jobsUrl =
              latest.jobs_url ||
              `https://api.github.com/repos/Yogesht1520/Security-Engineering-Portfolio/actions/runs/${latest.id}/jobs`;
            const jobsRes = await fetch(jobsUrl);
            if (jobsRes.ok) {
              const jobsPayload = await jobsRes.json();
              if (!cancelled) {
                setCiJobs(jobsPayload?.jobs || []);
              }
            }
          } catch {
            // Optional job breakdown fetch; leave ciJobs null if unavailable
          }
        }
      })
      .catch(() => {
        // Optional live CI status check; fail gracefully when offline or rate-limited
      });

    return () => {
      cancelled = true;
    };
  }, [initialState]);

  const {
    reportEvidenceStatus,
    workflowStatus,
    kustoIntegrationStatus,
    overallHealthy
  } = deriveValidationStates(report, liveCi, ciJobs, hunts.map((h) => h.id));

  const perHuntById = new Map<string, PerHuntOutcome>();
  for (const item of report?.perHuntResults || []) {
    perHuntById.set(item.huntId, item);
  }

  const inMemorySeeds = (report?.multiSeedResults || []).filter(
    (s) => s.engine === 'in-memory-kql-interpreter'
  );
  const kustoSeeds = (report?.multiSeedResults || []).filter(
    (s) => s.engine === 'kusto-emulator'
  );

  const std = report?.summary?.standardAssertions;
  const thresh = report?.summary?.thresholdBoundary;

  const badgeClass = (state: string) => {
    if (state === 'passed' || state === 'success') return 'text-emerald-400 border-emerald-700/60 bg-emerald-950/30';
    if (state === 'failed' || state === 'failure') return 'text-red-400 border-red-700/60 bg-red-950/30';
    if (state === 'stale' || state === 'in_progress') return 'text-amber-400 border-amber-700/60 bg-amber-950/30';
    return 'text-slate-300 border-soc-border bg-soc-raised/60';
  };

  return (
    <div className="space-y-6 max-w-7xl mx-auto pb-12">
      {/* Top Banner */}
      <div className="p-5 rounded-soc bg-soc-surface border border-soc-border space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h1 className="text-base font-bold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Detection Engineering Validation & Health Status</span>
          </h1>
          <span className={`px-2.5 py-1 rounded-soc border text-[11px] font-mono ${badgeClass(overallHealthy ? 'success' : workflowStatus === 'failure' || kustoIntegrationStatus === 'failure' || reportEvidenceStatus === 'failed' ? 'failure' : 'unavailable')}`}>
            {overallHealthy
              ? 'Pipeline & Evidence Healthy'
              : workflowStatus === 'failure' || kustoIntegrationStatus === 'failure'
              ? 'CI Pipeline Failed'
              : 'Verification Incomplete / Unconfirmed'}
          </span>
        </div>
        <p className="text-xs text-soc-muted">
          Every hunt in HuntBook is verified against an objective test contract before deployment. We enforce the <strong>Honesty Rule</strong>: a query is never labeled above its actual validation level.
        </p>
      </div>

      {/* Validation Level Explainer Cards */}
      <div className="grid grid-cols-3 gap-4">
        <div className="p-4 rounded-soc bg-soc-surface border border-soc-border space-y-2">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-slate-400"></span>
            <h3 className="text-xs font-bold font-mono text-white">level: syntax</h3>
          </div>
          <p className="text-xs text-soc-muted leading-relaxed">
            KQL abstract syntax tree parsing and schema-aware semantic validation against the configured Defender XDR and Sentinel table schemas using the Kusto language service.
          </p>
          <div className="text-[11px] font-mono text-slate-500">Free • CI validated</div>
        </div>

        <div className="p-4 rounded-soc bg-soc-surface border border-blue-800/60 bg-blue-950/20 space-y-2">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-blue-400"></span>
            <h3 className="text-xs font-bold font-mono text-blue-400">level: synthetic (Current standard)</h3>
          </div>
          <p className="text-xs text-soc-muted leading-relaxed">
            Tested against deterministically generated attack telemetry in a local Kusto container. Verified to match positive attack indicators; no detections were observed in the tested synthetic baseline datasets.
          </p>
          <div className="text-[11px] font-mono text-blue-400">Free • Docker container tested</div>
        </div>

        <div className="p-4 rounded-soc bg-soc-surface border border-soc-border space-y-2">
          <div className="flex items-center gap-2">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-400"></span>
            <h3 className="text-xs font-bold font-mono text-emerald-400">level: tenant</h3>
          </div>
          <p className="text-xs text-soc-muted leading-relaxed">
            Executed inside an enterprise Microsoft Defender XDR or Microsoft Sentinel production/dev tenant against live environment telemetry. Requires environment notes.
          </p>
          <div className="text-[11px] font-mono text-amber-400">Not yet demonstrated</div>
        </div>
      </div>

      {/* Live / Bundled CI Validation Evidence Summary */}
      <div className="p-5 rounded-soc bg-soc-surface border border-soc-border space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Clock className="w-4 h-4 text-blue-400" />
            <h2 className="text-xs font-bold uppercase tracking-wider text-white">
              CI Validation Evidence Summary
            </h2>
          </div>

          {liveCi && (
            <a
              href={liveCi.html_url}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 text-xs font-mono text-blue-400 hover:underline"
            >
              <span>
                Latest GitHub CI ({liveCi.head_sha.slice(0, 7)} • {liveCi.conclusion || liveCi.status})
              </span>
              <ExternalLink className="w-3 h-3" />
            </a>
          )}
        </div>

        {/* Distinct Pipeline vs Evidence State Pills */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
          <div className={`p-2.5 rounded-soc border ${badgeClass(reportEvidenceStatus)}`}>
            Report Evidence: <strong>{reportEvidenceStatus.toUpperCase()}</strong>
          </div>
          <div className={`p-2.5 rounded-soc border ${badgeClass(workflowStatus)}`}>
            CI Workflow: <strong>{workflowStatus.toUpperCase()}</strong>
          </div>
          <div className={`p-2.5 rounded-soc border ${badgeClass(kustoIntegrationStatus)}`}>
            Kusto Integration Job: <strong>{kustoIntegrationStatus.toUpperCase()}</strong>
          </div>
        </div>

        {(workflowStatus === 'failure' || kustoIntegrationStatus === 'failure') && (
          <div className="p-3 rounded-soc border border-red-700/60 bg-red-950/30 text-xs text-red-200 flex items-start gap-2">
            <XCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <div>
              <strong>Latest CI workflow failed.</strong> Even if bundled synthetic assertions passed, the overall validation pipeline did not succeed (
              <code className="font-mono">workflowStatus={workflowStatus}</code>,{' '}
              <code className="font-mono">kustoIntegrationStatus={kustoIntegrationStatus}</code>). Inspect the GitHub Actions run before treating this build as validated.
            </div>
          </div>
        )}

        {reportStatus === 'unavailable' && (
          <div className="p-3 rounded-soc border border-amber-700/60 bg-amber-950/30 text-xs text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong>Bundled validation report unavailable.</strong> Run{' '}
              <code className="font-mono bg-black/30 px-1 py-0.5 rounded">
                node packages/cli/dist/cli.js test --report packages/web/public/validation-report.json
              </code>{' '}
              to inspect local execution evidence, or view the latest GitHub Actions workflow run above. Per-hunt statuses below are marked unverified.
            </div>
          </div>
        )}

        {reportEvidenceStatus === 'stale' && report && liveCi && (
          <div className="p-3 rounded-soc border border-amber-700/60 bg-amber-950/30 text-xs text-amber-200 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <strong>Stale validation report:</strong> bundled evidence is from commit{' '}
              <code className="font-mono">{report.commitSha.slice(0, 7)}</code>, whereas latest CI ran on{' '}
              <code className="font-mono">{liveCi.head_sha.slice(0, 7)}</code>.
            </div>
          </div>
        )}

        {report && (
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-soc bg-soc-raised/60 border border-soc-border space-y-1">
              <div className="text-[11px] font-mono text-soc-muted">Validated Commit & Run</div>
              <div className="font-mono text-white font-semibold">
                {report.commitSha.slice(0, 7)}
              </div>
              <div className="text-[11px] text-soc-muted">
                {new Date(report.executedAt).toLocaleString()}
              </div>
              {report.workflowRunUrl && (
                <a
                  href={report.workflowRunUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 text-[11px] font-mono text-blue-400 hover:underline"
                >
                  <span>Workflow Run</span>
                  <ExternalLink className="w-3 h-3" />
                </a>
              )}
            </div>

            <div className="p-3 rounded-soc bg-soc-raised/60 border border-soc-border space-y-1">
              <div className="text-[11px] font-mono text-soc-muted">Standard Assertions</div>
              <div className="font-mono text-white font-semibold">
                {std ? `${std.passedAssertions} / ${std.totalAssertions} passed` : 'N/A'}
              </div>
              <div className="text-[11px] text-soc-muted">
                Engine: {report.enginesByCategory?.standardAssertions || report.validationEnvironment?.engine || 'unknown'}
              </div>
            </div>

            <div className="p-3 rounded-soc bg-soc-raised/60 border border-soc-border space-y-1">
              <div className="text-[11px] font-mono text-soc-muted">Threshold-Boundary Suite</div>
              <div className="font-mono text-white font-semibold">
                {thresh ? `${thresh.passedCases} / ${thresh.totalCases} passed` : 'Not included'}
              </div>
              <div className="text-[11px] text-soc-muted">
                Engine: {report.enginesByCategory?.thresholdBoundary || 'unknown'}
              </div>
            </div>

            <div className="p-3 rounded-soc bg-soc-raised/60 border border-soc-border space-y-1">
              <div className="text-[11px] font-mono text-soc-muted">Multi-Seed Baseline (By Engine)</div>
              <div className="text-[11px] font-mono text-white">
                In-memory: {inMemorySeeds.filter((s) => s.passed).length}/{inMemorySeeds.length} seeds
              </div>
              <div className="text-[11px] font-mono text-white">
                Kusto: {kustoSeeds.length > 0 ? `${kustoSeeds.filter((s) => s.passed).length}/${kustoSeeds.length} seeds` : '0 seeds (offline)'}
              </div>
              <div className="text-[11px] text-amber-400 font-mono">
                Tenant validation: Not yet demonstrated
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Per-Hunt Test Evidence Table */}
      <div className="p-5 rounded-soc bg-soc-surface border border-soc-border space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-blue-400" />
            <h2 className="text-xs font-bold uppercase tracking-wider text-white">Per-Hunt Execution Evidence</h2>
          </div>
          <span className="text-xs font-mono text-soc-muted">
            {std
              ? `${std.passedAssertions} / ${std.totalAssertions} assertions passing (${report?.validationEnvironment?.engine})`
              : reportStatus === 'loading'
              ? 'Loading validation report...'
              : 'Report unavailable (unverified)'}
          </span>
        </div>

        <div className="border border-soc-border rounded-soc overflow-hidden">
          <table className="w-full text-left text-xs">
            <thead className="bg-soc-raised/80 border-b border-soc-border text-[11px] font-mono uppercase text-soc-muted">
              <tr>
                <th className="py-2.5 px-4">Hunt ID</th>
                <th className="py-2.5 px-4">Title</th>
                <th className="py-2.5 px-4">Validation Level</th>
                <th className="py-2.5 px-4">Engine</th>
                <th className="py-2.5 px-4">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/60">
              {hunts.map((hunt) => {
                const outcome = perHuntById.get(hunt.id);
                const hasOutcome = Boolean(outcome?.positive && outcome?.benign);
                const allPassed = Boolean(outcome?.positive?.passed && outcome?.benign?.passed);
                const engineLabel = outcome?.positive?.engine || outcome?.benign?.engine || '—';

                return (
                  <tr
                    key={hunt.id}
                    onClick={() => onSelectHunt(hunt)}
                    className="hover:bg-soc-raised/60 transition-colors cursor-pointer group"
                  >
                    <td className="py-2.5 px-4 font-mono font-bold text-blue-400">{hunt.id}</td>
                    <td className="py-2.5 px-4 font-medium text-white group-hover:text-blue-400 transition-colors">
                      {hunt.title}
                    </td>
                    <td className="py-2.5 px-4">
                      <ValidationBadge level={hunt.validation_level} />
                    </td>
                    <td className="py-2.5 px-4 font-mono text-soc-muted">{engineLabel}</td>
                    <td className="py-2.5 px-4 font-mono text-xs">
                      {!hasOutcome ? (
                        <span className="text-amber-400 inline-flex items-center gap-1">
                          <HelpCircle className="w-3.5 h-3.5" />
                          <span>UNVERIFIED</span>
                        </span>
                      ) : allPassed ? (
                        <span className="text-emerald-400 inline-flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>PASSED</span>
                        </span>
                      ) : (
                        <span className="text-red-400 inline-flex items-center gap-1">
                          <XCircle className="w-3.5 h-3.5" />
                          <span>FAILED</span>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
