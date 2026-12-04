import {
  AdvisorStructuredResponse,
  CodelabValidationResult,
  DiagnosticFinding,
  IfsAnalysisResult,
  IpcAnalysisResult,
  ToolchainBundleResult,
  TraceAnalysisResult,
} from '../types/qnx';

export interface WorkbenchSnapshot {
  activeFocus: 'ifs' | 'ipc' | 'trace' | 'toolchain';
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
  const focusPrefix =
    snapshot.activeFocus === 'ifs'
      ? 'IFS'
      : snapshot.activeFocus === 'ipc'
      ? 'IPC'
      : snapshot.activeFocus === 'trace'
      ? 'TRACE'
      : snapshot.activeFocus === 'toolchain'
      ? 'TOOLCHAIN'
      : null;

  const focusedFindings = focusPrefix
    ? allFindings.filter((f) => f.module === focusPrefix)
    : allFindings;

  const targetPool = focusedFindings.length > 0 ? focusedFindings : allFindings;
  const criticals = targetPool.filter((f) => f.severity === 'CRITICAL');
  const warnings = targetPool.filter((f) => f.severity === 'WARNING');
  const topFindings = [...criticals, ...warnings, ...targetPool].slice(0, 3);

  if (topFindings.length === 0) {
    return {
      mode: 'offline_fallback',
      apiError,
      deterministicEvidence: `TIMEGUARD static & trace scan found 0 CRITICAL or WARNING anomalies in the active ${snapshot.activeFocus.toUpperCase()} workspace (Trace P99=${(snapshot.traceResult.metrics.p99Us / 1000).toFixed(2)}ms, IFS arch=${snapshot.ifsResult.arch}).`,
      engineeringImplication:
        'Current configuration satisfies static boot-ordering, QNX priority-inheritance safety checks, and deadline thresholds on host analysis. Target hardware-in-the-loop (HIL) validation with mkifs -v and tracelogger remains necessary for final verification.',
      suggestedFix:
        'Export the generated QNX SDP 8.0 Makefile and secpol bundle from the Toolchain tab, compile with qcc, and run a 60-second tracelogger soak test on target hardware.',
      generatedAt: new Date().toISOString(),
    };
  }

  const evidenceLines = topFindings.map(
    (f) => `[${f.ruleId}${f.line ? ` line ${f.line}` : ''}] ${f.title}: ${f.evidence}`
  );
  const implicationLines = topFindings.map((f) => `${f.ruleId}: ${f.implication}`);
  const fixLines = topFindings.map((f) => `${f.ruleId}: ${f.remediation}`);

  return {
    mode: 'offline_fallback',
    apiError,
    deterministicEvidence: evidenceLines.join(' | '),
    engineeringImplication: implicationLines.join(' '),
    suggestedFix: fixLines.join(' '),
    generatedAt: new Date().toISOString(),
  };
}
