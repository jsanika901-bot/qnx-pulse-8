import {
  ActiveTab,
  AdvisorStructuredResponse,
  CodelabValidationResult,
  DiagnosticFinding,
  IfsAnalysisResult,
  IpcAnalysisResult,
  ToolchainBundleResult,
  TraceAnalysisResult,
} from '../types/qnx';

export interface WorkbenchSnapshot {
  activeFocus: ActiveTab;
  activeSourceLabel?: string;
  question?: string;
  ifsResult: IfsAnalysisResult;
  ipcResult: IpcAnalysisResult;
  traceResult: TraceAnalysisResult;
  toolchainResult?: ToolchainBundleResult;
  codelabResult?: CodelabValidationResult;
}

export function buildOfflineDeterministicAdvice(
  snapshot: WorkbenchSnapshot,
  apiError?: string
): AdvisorStructuredResponse {
  const allFindings: DiagnosticFinding[] = [
    ...snapshot.ifsResult.findings,
    ...snapshot.ipcResult.findings,
    ...snapshot.traceResult.findings,
    ...(snapshot.toolchainResult?.findings ?? []),
    ...(snapshot.codelabResult?.findings ?? []),
  ];

  // Prioritize findings matching the active focus first
  const focusPrefix: DiagnosticFinding['module'] | null =
    snapshot.activeFocus === 'ifs'
      ? 'IFS'
      : snapshot.activeFocus === 'ipc'
      ? 'IPC'
      : snapshot.activeFocus === 'trace'
      ? 'TRACE'
      : snapshot.activeFocus === 'toolchain'
      ? 'TOOLCHAIN'
      : snapshot.activeFocus === 'codelab'
      ? 'CODELAB'
      : null;

  const focusedFindings = focusPrefix
    ? allFindings.filter((f) => f.module === focusPrefix)
    : allFindings;

  // For Codelab when lessons pass 0/0/0, still surface active workspace critical/warning context if present
  const targetPool =
    focusedFindings.length > 0
      ? focusedFindings
      : snapshot.activeFocus === 'codelab'
      ? []
      : allFindings;

  const criticals = targetPool.filter((f) => f.severity === 'CRITICAL');
  const warnings = targetPool.filter((f) => f.severity === 'WARNING');
  const infos = targetPool.filter((f) => f.severity === 'INFO');

  // Strict deduplication by finding.id so a single finding is never repeated 3x
  const topFindings: DiagnosticFinding[] = [];
  const seenIds = new Set<string>();
  for (const f of [...criticals, ...warnings, ...infos]) {
    if (seenIds.has(f.id)) continue;
    seenIds.add(f.id);
    topFindings.push(f);
    if (topFindings.length >= 3) break;
  }

  const sourceDesc = snapshot.activeSourceLabel
    ? ` (${snapshot.activeSourceLabel})`
    : '';
  const fallbackNote = apiError ? ` [API Fallback Reason: ${apiError}]` : '';

  if (topFindings.length === 0) {
    const crossCrit = allFindings.filter((f) => f.severity === 'CRITICAL').length;
    const crossWarn = allFindings.filter((f) => f.severity === 'WARNING').length;
    return {
      mode: 'offline_fallback',
      apiError,
      deterministicEvidence: `[Provenance: TIMEGUARD Offline Engine · Active=${snapshot.activeFocus.toUpperCase()}${sourceDesc}] Static scan found 0 findings in the active ${snapshot.activeFocus.toUpperCase()} view (cross-workbench total: ${crossCrit} Critical, ${crossWarn} Warning; Trace P99=${(snapshot.traceResult.metrics.p99Us / 1000).toFixed(2)}ms; IFS arch=${snapshot.ifsResult.arch}).${fallbackNote}`,
      engineeringImplication:
        '[Heuristic / Unverified Caveats] Active view satisfies TIMEGUARD host static checks, which do not prove target execution, QEMU boot compatibility, or worst-case hardware latency. Measure actual timing and image footprint on QNX SDP 8.0 target hardware with mkifs -v and tracelogger.',
      suggestedFix:
        crossCrit + crossWarn > 0
          ? `Review the ${crossCrit} Critical and ${crossWarn} Warning findings active in other workbench tabs, export the unverified host Toolchain templates, and validate on a sourced QNX SDP 8.0 environment.`
          : 'Export the generated QNX SDP 8.0 Makefile, .build, and secpol bundle from the Toolchain tab, compile with qcc/secpolcompile/mkifs, and run tracelogger + traceprinter on target hardware.',
      generatedAt: new Date().toISOString(),
    };
  }

  const evidenceLines = topFindings.map(
    (f) => `[${f.ruleId}${f.line ? ` line ${f.line}` : ''}] (${f.severity}) ${f.title}: ${f.evidence}`
  );
  const implicationLines = topFindings.map((f) => `${f.ruleId}: ${f.implication}`);
  const fixLines = topFindings.map((f) => `${f.ruleId}: ${f.remediation}`);

  return {
    mode: 'offline_fallback',
    apiError,
    deterministicEvidence: `[Provenance: TIMEGUARD Offline Engine · Active=${snapshot.activeFocus.toUpperCase()}${sourceDesc}] [Confirmed Findings] ${evidenceLines.join(' | ')}${fallbackNote}`,
    engineeringImplication: `[Confirmed Findings & Heuristic Caveats] ${implicationLines.join(' ')}`,
    suggestedFix: `${fixLines.join(' ')} [Host check only — validate final binaries with qcc, secpolcompile, mkifs -v, and target tracelogger.]`,
    generatedAt: new Date().toISOString(),
  };
}

