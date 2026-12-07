import {
  DiagnosticFinding,
  TraceAnalysisResult,
  TraceBurst,
  TraceEvent,
  TraceFormatKind,
  TraceMalformedRecord,
  TraceRemediationExample,
} from '../types/qnx';
import { computeDiagnosticCounts, computeLineDiff } from './diffUtils';

export const PERCENTILE_METHOD_DOC =
  'Nearest-Rank Method (NIST / Hyndman-Fan Type 1): rank k = ceil((P * N) / 100), returning sorted[k - 1] with no synthetic interpolation.';

export const JITTER_DEFINITION_DOC =
  'Tail Jitter = P99 - P50 (us); Peak-to-Peak = Max - Min (us); Sequential = mean(|L[i] - L[i-1]|) over chronological samples (us).';

export function nearestRankPercentile(sorted: number[], p: number): number {
  const n = sorted.length;
  if (n === 0) return 0;
  if (p <= 0) return sorted[0];
  if (p >= 100) return sorted[n - 1];
  const k = Math.ceil(Number(((p * n) / 100).toFixed(9)));
  const idx = Math.max(0, Math.min(n - 1, k - 1));
  return sorted[idx];
}

export const MAX_TRACE_BYTES = 4 * 1024 * 1024; // 4 MiB host safety cap
export const MAX_TRACE_LINES = 25_000;

function formatDeadlineMsLabel(ms: number): string {
  if (ms >= 0.01) return ms.toFixed(2);
  if (ms >= 0.001) return ms.toFixed(3);
  return ms.toFixed(4);
}

type TimeUnit = 's' | 'ms' | 'us' | 'ns';

const VALID_STATES = new Set<TraceEvent['state']>([
  'RUNNING',
  'READY',
  'REPLY-BLOCKED',
  'SEND-BLOCKED',
  'MUTEX',
  'CONDVAR',
  'SLOG2',
  'INT',
]);

function toMs(value: number, unit: TimeUnit): number {
  switch (unit) {
    case 's':
      return value * 1000;
    case 'ms':
      return value;
    case 'us':
      return value / 1000;
    case 'ns':
      return value / 1_000_000;
  }
}

function toUs(value: number, unit: TimeUnit): number {
  switch (unit) {
    case 's':
      return Math.round(value * 1_000_000 * 1000) / 1000;
    case 'ms':
      return Math.round(value * 1000 * 1000) / 1000;
    case 'us':
      return Math.round(value * 1000) / 1000;
    case 'ns':
      return Math.round((value / 1000) * 1000) / 1000;
  }
}

function detectInputFormat(rawLogs: string, lines: string[]): TraceFormatKind {
  // Control bytes or NUL / UTF-8 replacement char indicate binary .kev / raw dump
  if (/[\x00-\x08\x0B\x0C\x0E-\x1F\uFFFD]/.test(rawLogs) || /\b(TRACE_HEADER|QNX_KER|__KEV__)\b/.test(rawLogs)) {
    return 'native_kev_binary';
  }

  const meaningful = lines.map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith('#'));
  if (meaningful.length === 0) {
    return 'empty';
  }

  const hasPulseFields = meaningful.some(
    (l) => /\blat=/.test(l) || /\bstate=/.test(l) || /\b(?:COMM|THREAD|INT|SLOG2)\b/.test(l)
  );
  if (hasPulseFields) {
    return 'qnx_pulse_text';
  }

  const looksLikeTraceprinter = meaningful.some(
    (l) => /^t:\s*0x[0-9a-f]+/i.test(l) || /\b(?:KER_CALL|KER_EXIT|THREAD_THREADY|SYSTEM_EVENT|INT_ENTR)\b/.test(l)
  );
  if (looksLikeTraceprinter) {
    return 'traceprinter_unstructured';
  }

  return 'unsupported';
}

function formatLabelFor(kind: TraceFormatKind): string {
  switch (kind) {
    case 'qnx_pulse_text':
      return 'QNX-PULSE Structured Text Trace (Normalized Host Demo Format — NOT raw .kev binary)';
    case 'native_kev_binary':
      return 'Native Binary .kev / Control-Byte Stream (Unsupported Directly — Decode via traceprinter)';
    case 'traceprinter_unstructured':
      return 'Raw QNX traceprinter Text (Missing normalized state=/lat= fields)';
    case 'unsupported':
      return 'Unsupported / Unrecognized Log Format';
    case 'empty':
      return 'Empty or Comment-Only Stream';
  }
}

function makeEmptyMetrics(deadlineThresholdUs: number): TraceAnalysisResult['metrics'] {
  return {
    sampleCount: 0,
    parsedLineCount: 0,
    malformedCount: 0,
    p50Us: 0,
    p95Us: 0,
    p99Us: 0,
    maxUs: 0,
    minUs: 0,
    meanUs: 0,
    jitterUs: 0,
    peakToPeakJitterUs: 0,
    sequentialJitterUs: 0,
    percentileMethod: PERCENTILE_METHOD_DOC,
    jitterDefinition: JITTER_DEFINITION_DOC,
    replyBlockedCount: 0,
    sendBlockedCount: 0,
    deadlineMissCount: 0,
    isolatedSpikeCount: 0,
    sustainedBurstCount: 0,
    outOfOrderCount: 0,
    duplicateTimestampCount: 0,
    missingTimestampCount: 0,
    missingEventGapCount: 0,
    deadlineThresholdUs,
  };
}

export function analyzeTraceLogs(
  rawLogs: string,
  deadlineMs = 2.0
): TraceAnalysisResult {
  const candidateThresholdUs =
    Number.isFinite(deadlineMs) && deadlineMs > 0
      ? Math.round(deadlineMs * 1000 * 1000) / 1000
      : 0;
  const validDeadline =
    Number.isFinite(deadlineMs) && deadlineMs > 0 && candidateThresholdUs > 0;
  const effectiveDeadlineMs = validDeadline ? deadlineMs : 2.0;
  const deadlineThresholdUs = validDeadline ? candidateThresholdUs : 2000;

  const events: TraceEvent[] = [];
  const malformedRecords: TraceMalformedRecord[] = [];
  const findings: DiagnosticFinding[] = [];
  const seenFindingIds = new Set<string>();
  const seenFindingKeys = new Set<string>();

  const addFinding = (finding: DiagnosticFinding) => {
    const key = `${finding.ruleId}:${finding.line ?? 0}:${finding.id}:${finding.title}`;
    if (seenFindingIds.has(finding.id) || seenFindingKeys.has(key)) return;
    seenFindingIds.add(finding.id);
    seenFindingKeys.add(key);
    findings.push(finding);
  };

  if (!validDeadline) {
    addFinding({
      id: 'trace-invalid-deadline',
      ruleId: 'TG-TRC-012',
      module: 'TRACE',
      severity: 'WARNING',
      title: `Invalid deadline configuration (${String(deadlineMs)} ms); defaulted to 2.00 ms`,
      evidence:
        Number.isFinite(deadlineMs) && deadlineMs > 0
          ? `Configured deadlineMs=${String(deadlineMs)} rounds to 0 us at nanosecond/microsecond resolution.`
          : `Configured deadlineMs=${String(deadlineMs)} is not a positive finite number.`,
      implication:
        'Deadline miss detection and P99 SLA compliance cannot be evaluated against a zero, sub-nanosecond, negative, or NaN threshold.',
      remediation:
        'Configure a positive cycle deadline >= 0.000001 ms (1 ns, e.g., 1.50 ms or 2.00 ms) matching your QNX control loop period.',
    });
  }

  const approxUtf8Bytes = new TextEncoder().encode(rawLogs).length;
  if (approxUtf8Bytes > MAX_TRACE_BYTES) {
    addFinding({
      id: 'trace-oversized-input',
      ruleId: 'TG-TRC-013',
      module: 'TRACE',
      severity: 'CRITICAL',
      title: `Trace input exceeds ${(MAX_TRACE_BYTES / (1024 * 1024)).toFixed(1)} MiB host analyzer limit (${(approxUtf8Bytes / (1024 * 1024)).toFixed(2)} MiB)`,
      evidence: `Payload byte size ${approxUtf8Bytes} exceeds MAX_TRACE_BYTES=${MAX_TRACE_BYTES}; parsing skipped to prevent browser OOM/freeze.`,
      implication:
        'Unbounded trace buffers cannot be safely diffed or plotted in browser memory without risking tab instability.',
      remediation:
        'Slice the trace to the relevant window (< 4 MiB / 25,000 lines) or analyze offline with `python3 qnx_pulse_cli.py trace <file> --json`.',
    });

    return {
      detectedFormat: 'unsupported',
      formatLabel: `Oversized Trace Stream (${(approxUtf8Bytes / (1024 * 1024)).toFixed(2)} MiB > 4.0 MiB host cap)`,
      events: [],
      malformedRecords: [
        {
          line: 1,
          kind: 'unsupported',
          reason: `Input exceeds ${MAX_TRACE_BYTES} byte host browser limit.`,
          rawLine: rawLogs.slice(0, 80),
        },
      ],
      findings,
      counts: computeDiagnosticCounts(findings),
      metrics: { ...makeEmptyMetrics(deadlineThresholdUs), malformedCount: 1 },
      bursts: [],
      normalizedLogs: '',
      normalizationSummary: [],
      normalizationDiff: [],
      remediationExamples: [],
    };
  }

  const lines = rawLogs.split(/\r?\n/);
  if (lines.length > MAX_TRACE_LINES) {
    addFinding({
      id: 'trace-oversized-input',
      ruleId: 'TG-TRC-013',
      module: 'TRACE',
      severity: 'CRITICAL',
      title: `Trace input exceeds ${MAX_TRACE_LINES.toLocaleString()} line host analyzer limit (${lines.length.toLocaleString()} lines)`,
      evidence: `Input contains ${lines.length} lines > MAX_TRACE_LINES=${MAX_TRACE_LINES}; parsing aborted cleanly to preserve UI responsiveness.`,
      implication:
        'Large multi-minute captures can exhaust browser table/diff resources if evaluated in full.',
      remediation:
        'Filter or window the trace to <= 25,000 lines, or run the standalone Python CLI (`qnx_pulse_cli.py trace`).',
    });

    return {
      detectedFormat: 'unsupported',
      formatLabel: `Oversized Trace Stream (${lines.length.toLocaleString()} lines > ${MAX_TRACE_LINES.toLocaleString()} line cap)`,
      events: [],
      malformedRecords: [
        {
          line: 1,
          kind: 'unsupported',
          reason: `Input contains ${lines.length} lines, exceeding ${MAX_TRACE_LINES} line host limit.`,
          rawLine: lines[0]?.slice(0, 80) ?? '',
        },
      ],
      findings,
      counts: computeDiagnosticCounts(findings),
      metrics: { ...makeEmptyMetrics(deadlineThresholdUs), malformedCount: 1 },
      bursts: [],
      normalizedLogs: '',
      normalizationSummary: [],
      normalizationDiff: [],
      remediationExamples: [],
    };
  }

  const detectedFormat = detectInputFormat(rawLogs, lines);
  const formatLabel = formatLabelFor(detectedFormat);

  if (detectedFormat === 'empty') {
    addFinding({
      id: 'trace-empty-input',
      ruleId: 'TG-TRC-000',
      module: 'TRACE',
      severity: 'INFO',
      title: 'Empty or comment-only trace input — no telemetry samples parsed',
      evidence: '0 non-comment trace lines found; all latency percentiles and jitter values are 0 us.',
      implication:
        'No runtime behavior can be inferred from an empty capture. Percentile and jitter zeros reflect absence of samples, not measured determinism.',
      remediation:
        'Paste a QNX-PULSE structured trace log, upload a .log capture, or select a built-in trace preset.',
    });

    return {
      detectedFormat,
      formatLabel,
      events: [],
      malformedRecords: [],
      findings,
      counts: computeDiagnosticCounts(findings),
      metrics: makeEmptyMetrics(deadlineThresholdUs),
      bursts: [],
      normalizedLogs: rawLogs,
      normalizationSummary: [],
      normalizationDiff: computeLineDiff(rawLogs, rawLogs),
      remediationExamples: [],
    };
  }

  if (detectedFormat === 'native_kev_binary') {
    addFinding({
      id: 'trace-native-kev-binary',
      ruleId: 'TG-TRC-010',
      module: 'TRACE',
      severity: 'CRITICAL',
      title: 'Native binary .kev / non-printable stream detected (requires traceprinter decoding)',
      evidence: 'Stream contains binary control bytes or .kev kernel trace signatures.',
      implication:
        'TIMEGUARD runs static/text trace analysis in the browser and does not decode binary QNX .kev kernel event files natively; attempting to treat binary bytes as text would misreport latencies.',
      remediation:
        'Decode the capture on your QNX SDP 8.0 host with `traceprinter -f capture.kev -o capture.txt` or inspect it in QNX Momentics System Profiler, then export normalized timestamp/state/latency records.',
    });

    return {
      detectedFormat,
      formatLabel,
      events: [],
      malformedRecords: [
        {
          line: 1,
          kind: 'unsupported',
          reason: 'Binary .kev or control-character stream cannot be parsed as text.',
          rawLine: lines[0]?.slice(0, 80) ?? '',
        },
      ],
      findings,
      counts: computeDiagnosticCounts(findings),
      metrics: { ...makeEmptyMetrics(deadlineThresholdUs), malformedCount: 1 },
      bursts: [],
      normalizedLogs: rawLogs,
      normalizationSummary: [],
      normalizationDiff: computeLineDiff(rawLogs, rawLogs),
      remediationExamples: [
        {
          id: 'ex-kev-decode',
          ruleId: 'TG-TRC-010',
          title: 'Decode QNX Binary .kev Capture on QNX SDP 8.0 Host',
          beforeCode: `# Uploading raw binary tracelogger output directly:
tracelogger -w -n 10000 -f /tmp/capture.kev`,
          afterCode: `# 1. Capture on QNX 8.0 target:
tracelogger -s 5 -f /dev/shmem/capture.kev
# 2. Decode on SDP 8.0 host with traceprinter:
traceprinter -f capture.kev -v > capture_decoded.txt`,
          explanation:
            'QNX tracelogger emits a compact binary kernel event stream (.kev). Use QNX Momentics System Profiler or traceprinter on the host to decode timestamps and thread state transitions before normalizing into text streams (unverified without QNX SDP 8.0 host tools).',
        },
      ],
    };
  }

  const tsUnitsSeen = new Set<TimeUnit>();
  const latUnitsSeen = new Set<TimeUnit>();
  const missingLatUnitLines: number[] = [];
  const droppedMarkerLines: { line: number; text: string }[] = [];
  let missingTimestampCount = 0;

  lines.forEach((rawLine, i) => {
    const lineNum = i + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) return;

    // Detect explicit dropped-buffer markers
    if (/\b(EVENTS_DROPPED|BUFFER_OVERFLOW|LOST_EVENTS|TRACE_DROPPED|SLOG2_DROPPED)\b/i.test(trimmed)) {
      droppedMarkerLines.push({ line: lineNum, text: trimmed });
      return;
    }

    // Detect negative or corrupt leading timestamp
    const negTsMatch = trimmed.match(/^(-\d+(?:\.\d+)?)\s*(ns|us|ms|s)?\b/i);
    if (negTsMatch) {
      malformedRecords.push({
        line: lineNum,
        kind: 'malformed',
        reason: `Negative timestamp "${negTsMatch[0]}" is invalid in monotonic trace captures.`,
        rawLine: trimmed,
      });
      return;
    }

    const corruptTsMatch = trimmed.match(/^(\d+\.\d+\.\d+\S*)/);
    if (corruptTsMatch) {
      malformedRecords.push({
        line: lineNum,
        kind: 'malformed',
        reason: `Malformed timestamp syntax "${corruptTsMatch[1]}".`,
        rawLine: trimmed,
      });
      return;
    }

    // Parse leading timestamp: s, ms, us, or ns
    const tsMatch = trimmed.match(/^(\d+(?:\.\d+)?)\s*(ns|us|ms|s)\b/i);
    let hasExplicitTimestamp = false;
    let timestampUnit: TimeUnit | undefined;
    let timestampMs = 0;
    let timestampLabel = `unscheduled (L${lineNum})`;

    if (tsMatch) {
      hasExplicitTimestamp = true;
      timestampUnit = tsMatch[2].toLowerCase() as TimeUnit;
      tsUnitsSeen.add(timestampUnit);
      timestampMs = toMs(parseFloat(tsMatch[1]), timestampUnit);
      timestampLabel = `${tsMatch[1]}${timestampUnit}`;
    } else {
      // Check if line has a unitless leading number before [CPUx] or structured record
      const unitlessTs = trimmed.match(/^(\d+(?:\.\d+)?)\s+(?:\[CPU\d+\]|COMM\b|THREAD\b|INT\b|SLOG2\b)/i);
      if (unitlessTs) {
        malformedRecords.push({
          line: lineNum,
          kind: 'incomplete',
          reason: `Timestamp "${unitlessTs[1]}" is missing a unit (s, ms, us, or ns).`,
          rawLine: trimmed,
        });
        return;
      }
    }

    const cpuMatch = trimmed.match(/\[CPU(\d+)\]/i);
    const cpu = cpuMatch ? parseInt(cpuMatch[1], 10) : 0;

    // Priority validation (QNX user priorities 1-255, idle 0)
    const prioRawMatch = trimmed.match(/\bprio=([^\s]+)/i);
    let priority = 64;
    let priorityInvalid = false;
    if (prioRawMatch) {
      if (!/^\d+$/.test(prioRawMatch[1])) {
        priorityInvalid = true;
        malformedRecords.push({
          line: lineNum,
          kind: 'malformed',
          reason: `Non-numeric priority "${prioRawMatch[1]}" (expected integer 0–255).`,
          rawLine: trimmed,
        });
      } else {
        const parsedPrio = parseInt(prioRawMatch[1], 10);
        if (parsedPrio < 0 || parsedPrio > 255) {
          priorityInvalid = true;
          malformedRecords.push({
            line: lineNum,
            kind: 'malformed',
            reason: `Priority ${parsedPrio} is outside QNX Neutrino range (0–255).`,
            rawLine: trimmed,
          });
        } else {
          priority = parsedPrio;
        }
      }
    }

    // Latency parsing & unit validation
    const latRawMatch = trimmed.match(/\blat=([^\s]+)/i);
    let latencyUs = 0;
    let hasValidLatency = false;
    let latencyUnit: TraceEvent['latencyUnit'] = 'none';

    if (latRawMatch) {
      const latTyped = latRawMatch[1].match(/^(\d+(?:\.\d+)?)\s*(ns|us|ms|s)$/i);
      const latUnitless = latRawMatch[1].match(/^(\d+(?:\.\d+)?)$/);
      if (latTyped) {
        const val = parseFloat(latTyped[1]);
        const unit = latTyped[2].toLowerCase() as TimeUnit;
        if (Number.isFinite(val) && val >= 0) {
          latencyUs = toUs(val, unit);
          hasValidLatency = true;
          latencyUnit = unit;
          latUnitsSeen.add(unit);
        }
      } else if (latUnitless) {
        missingLatUnitLines.push(lineNum);
        malformedRecords.push({
          line: lineNum,
          kind: 'incomplete',
          reason: `Latency "lat=${latRawMatch[1]}" is missing a unit (us, ms, ns, or s).`,
          rawLine: trimmed,
        });
      } else {
        malformedRecords.push({
          line: lineNum,
          kind: 'malformed',
          reason: `Invalid latency field "lat=${latRawMatch[1]}".`,
          rawLine: trimmed,
        });
      }
    }

    // State parsing & validation (never synthesize a default state)
    const stateRawMatch = trimmed.match(/\bstate=([^\s]+)/i);
    let parsedState: TraceEvent['state'] | null = null;
    let invalidStateValue: string | null = null;
    if (stateRawMatch) {
      const upper = stateRawMatch[1].toUpperCase() as TraceEvent['state'];
      if (VALID_STATES.has(upper)) {
        parsedState = upper;
      } else {
        invalidStateValue = stateRawMatch[1];
      }
    }

    const targetMatch = trimmed.match(/\btarget=([^\s]+)/i);
    const target = targetMatch ? targetMatch[1] : undefined;

    const procMatch = trimmed.match(/\b(?:COMM|THREAD|INT|SLOG2)\s+([^\s]+)/i);
    const hasProcess = Boolean(procMatch);
    const procFull = procMatch ? procMatch[1] : `unknown_L${lineNum}`;
    const [process, thread] = procFull.includes('/')
      ? procFull.split('/')
      : [procFull, '1'];

    // Reject completely unparseable lines
    const hasAnyStructuredSignal =
      hasExplicitTimestamp || Boolean(cpuMatch) || Boolean(latRawMatch) || Boolean(stateRawMatch) || hasProcess;

    if (!hasAnyStructuredSignal) {
      malformedRecords.push({
        line: lineNum,
        kind: 'malformed',
        reason: 'Unrecognized line syntax (expected timestamp, [CPUx], COMM/THREAD, state=, and lat=).',
        rawLine: trimmed,
      });
      return;
    }

    if (invalidStateValue) {
      malformedRecords.push({
        line: lineNum,
        kind: 'malformed',
        reason: `Unsupported thread state "state=${invalidStateValue}".`,
        rawLine: trimmed,
      });
      return;
    }

    if (priorityInvalid) {
      return;
    }

    // Strictly reject records missing lat= or state= so synthetic 0us or RUNNING values are never injected
    if (!hasValidLatency) {
      if (!latRawMatch) {
        malformedRecords.push({
          line: lineNum,
          kind: 'incomplete',
          reason: 'Incomplete record: missing required "lat=<value><us|ms|ns|s>" measurement.',
          rawLine: trimmed,
        });
      }
      return;
    }

    if (!parsedState) {
      malformedRecords.push({
        line: lineNum,
        kind: 'incomplete',
        reason: 'Incomplete record: missing required "state=<RUNNING|READY|REPLY-BLOCKED|SEND-BLOCKED|MUTEX|CONDVAR|SLOG2|INT>".',
        rawLine: trimmed,
      });
      return;
    }

    if (!hasExplicitTimestamp) {
      missingTimestampCount++;
      malformedRecords.push({
        line: lineNum,
        kind: 'incomplete',
        reason: 'Incomplete record: missing leading timestamp token (e.g. 0.001000s or 1.00ms).',
        rawLine: trimmed,
      });
    }

    const isDeadlineMiss = latencyUs > deadlineThresholdUs;

    events.push({
      index: events.length,
      line: lineNum,
      timestampMs,
      hasExplicitTimestamp,
      timestampUnit,
      timestampLabel,
      cpu,
      process,
      thread,
      priority,
      state: parsedState,
      latencyUs,
      hasValidLatency: true,
      latencyUnit,
      target,
      isDeadlineMiss,
      isReplyBlockedBurst: false,
      isSustainedBurst: false,
      isIsolatedSpike: false,
      rawLine: trimmed,
    });
  });

  // Unsupported format guard when no valid latency samples exist and unsupported lines were found
  if (events.length === 0 && (detectedFormat === 'traceprinter_unstructured' || detectedFormat === 'unsupported')) {
    addFinding({
      id: 'trace-unsupported-format',
      ruleId: 'TG-TRC-010',
      module: 'TRACE',
      severity: 'WARNING',
      title:
        detectedFormat === 'traceprinter_unstructured'
          ? 'Unstructured raw traceprinter text detected without state=/lat= fields'
          : 'Unsupported trace log format — no valid latency samples extracted',
      evidence: `${malformedRecords.length} non-matching line(s) inspected; 0 valid latency samples parsed.`,
      implication:
        'TIMEGUARD host trace diagnostics require normalized text records (<timestamp> [CPUx] <COMM|THREAD|INT|SLOG2> <proc> prio=<n> state=<STATE> lat=<n><us|ms>) and do not fabricate latencies from raw kernel traces.',
      remediation:
        'Convert traceprinter output into normalized latency records or select one of the built-in QNX-PULSE structured trace presets.',
    });
  }

  // 1. Validate timestamp ordering, duplicate timestamps, and gaps across explicit-timestamp events
  const explicitEvents = events.filter((e) => e.hasExplicitTimestamp);
  let outOfOrderCount = 0;
  const outOfOrderSamples: { line: number; prevMs: number; currMs: number }[] = [];
  let maxTsSeen = -Infinity;

  for (const ev of explicitEvents) {
    if (ev.timestampMs < maxTsSeen - 1e-9) {
      outOfOrderCount++;
      outOfOrderSamples.push({ line: ev.line, prevMs: maxTsSeen, currMs: ev.timestampMs });
    } else {
      maxTsSeen = ev.timestampMs;
    }
  }

  if (outOfOrderCount > 0) {
    const first = outOfOrderSamples[0];
    addFinding({
      id: 'trace-out-of-order',
      ruleId: 'TG-TRC-007',
      module: 'TRACE',
      severity: 'WARNING',
      title: `Out-of-order timestamps detected (${outOfOrderCount} backward jump${outOfOrderCount > 1 ? 's' : ''})`,
      line: first.line,
      evidence: `Line ${first.line}: timestamp ${first.currMs.toFixed(3)}ms < preceding ${first.prevMs.toFixed(3)}ms (${outOfOrderCount} total inversions).`,
      implication:
        'Unsorted multi-CPU trace buffers or merged slogger2/tracelogger streams corrupt sequential burst detection and inter-arrival jitter unless sorted chronologically.',
      remediation:
        'Sort trace events chronologically using monotonic ClockCycles timestamps before burst/jitter evaluation (see Normalized Log Diff tab).',
    });
  }

  // Duplicate timestamp validation
  const tsGroups = new Map<string, TraceEvent[]>();
  for (const ev of explicitEvents) {
    const key = ev.timestampMs.toFixed(6);
    const list = tsGroups.get(key) ?? [];
    list.push(ev);
    tsGroups.set(key, list);
  }

  let duplicateTimestampCount = 0;
  const duplicatePairs: { keyMs: number; lines: number[]; sameCpu: boolean }[] = [];
  for (const [, group] of tsGroups.entries()) {
    if (group.length > 1) {
      duplicateTimestampCount += group.length - 1;
      const cpus = new Set(group.map((g) => g.cpu));
      duplicatePairs.push({
        keyMs: group[0].timestampMs,
        lines: group.map((g) => g.line),
        sameCpu: cpus.size < group.length,
      });
    }
  }

  if (duplicateTimestampCount > 0) {
    const sameCpuCount = duplicatePairs.filter((p) => p.sameCpu).length;
    const firstDup = duplicatePairs[0];
    addFinding({
      id: 'trace-duplicate-timestamps',
      ruleId: 'TG-TRC-007B',
      module: 'TRACE',
      severity: 'WARNING',
      title: `Duplicate timestamps detected (${duplicateTimestampCount} collision${duplicateTimestampCount > 1 ? 's' : ''})`,
      line: firstDup.lines[0],
      evidence: `Timestamp ${firstDup.keyMs.toFixed(3)}ms repeated on lines ${firstDup.lines.join(', ')}${sameCpuCount > 0 ? ' (same-CPU timestamp collision)' : ' (concurrent multi-CPU timestamps)'}.`,
      implication:
        sameCpuCount > 0
          ? 'Identical timestamps on the same CPU core indicate duplicated log lines, coarse timer granularity, or stalled clock synchronization.'
          : 'Simultaneous timestamps across different CPU cores occur on SMP targets, but duplicated timestamps may also indicate merged duplicate records.',
      remediation:
        'Deduplicate repeated log lines and verify monotonic high-resolution ClockCycles() timestamp resolution on target.',
    });
  }

  // Missing timestamps finding
  if (missingTimestampCount > 0) {
    const firstMissing = events.find((e) => !e.hasExplicitTimestamp);
    addFinding({
      id: 'trace-missing-timestamps',
      ruleId: 'TG-TRC-008',
      module: 'TRACE',
      severity: 'WARNING',
      title: `Missing timestamp on ${missingTimestampCount} trace record${missingTimestampCount > 1 ? 's' : ''}`,
      line: firstMissing?.line,
      evidence: `Line ${firstMissing?.line ?? '?'}: missing leading timestamp (<val><s|ms|us|ns>); excluded from chronological burst, sequential jitter, and timeline calculations.`,
      implication:
        'Records without timestamps cannot be placed reliably on the timeline or correlated into chronological deadline-miss or IPC bursts.',
      remediation:
        'Include monotonic timestamps (e.g., 0.001000s or 1.000ms) on every logged event record.',
    });
  }

  // Explicit dropped event markers & unexplained periodic gaps
  const chronologicalExplicit = [...explicitEvents].sort(
    (a, b) => a.timestampMs - b.timestampMs || a.line - b.line
  );
  let missingEventGapCount = droppedMarkerLines.length;
  let firstGapLine: number | undefined;
  const gapDescriptions: string[] = droppedMarkerLines.map(
    (d) => `Line ${d.line} explicit marker: ${d.text}`
  );

  if (chronologicalExplicit.length >= 4) {
    const positiveDeltas: number[] = [];
    for (let i = 1; i < chronologicalExplicit.length; i++) {
      const dt = chronologicalExplicit[i].timestampMs - chronologicalExplicit[i - 1].timestampMs;
      if (dt > 1e-6) positiveDeltas.push(dt);
    }
    if (positiveDeltas.length >= 3) {
      const sortedDeltas = [...positiveDeltas].sort((a, b) => a - b);
      const medianDt = nearestRankPercentile(sortedDeltas, 50);

      if (medianDt > 0) {
        for (let i = 1; i < chronologicalExplicit.length; i++) {
          const prev = chronologicalExplicit[i - 1];
          const curr = chronologicalExplicit[i];
          const dt = curr.timestampMs - prev.timestampMs;
          const prevLatMs = prev.hasValidLatency ? prev.latencyUs / 1000 : 0;
          const expectedMaxMs = Math.max(medianDt * 2.5, prevLatMs * 1.5 + medianDt);
          if (dt > expectedMaxMs && dt - medianDt >= 1.5) {
            missingEventGapCount++;
            if (firstGapLine === undefined) firstGapLine = prev.line;
            gapDescriptions.push(
              `Gap of ${dt.toFixed(2)}ms between lines ${prev.line} (${prev.timestampMs.toFixed(2)}ms) and ${curr.line} (${curr.timestampMs.toFixed(2)}ms) vs median cadence ${medianDt.toFixed(2)}ms`
            );
          }
        }
      }
    }
  }

  if (missingEventGapCount > 0) {
    addFinding({
      id: 'trace-missing-events-gap',
      ruleId: 'TG-TRC-009',
      module: 'TRACE',
      severity: 'WARNING',
      title: `Missing events or trace capture gap detected (${missingEventGapCount})`,
      line: droppedMarkerLines[0]?.line ?? firstGapLine,
      evidence: gapDescriptions.slice(0, 2).join('; '),
      implication:
        'Missing samples or ring-buffer drops hide intermediate deadline misses and invalidate continuity assumptions in real-time jitter audits.',
      remediation:
        'Increase tracelogger kernel buffer size (`tracelogger -k <kb> -n <iters>`) or slogger2 buffer size (`slogger2 -s 4096k`) to avoid dropped events.',
    });
  }

  // Unit consistency validation
  if (tsUnitsSeen.size > 1 || latUnitsSeen.size > 1) {
    const parts: string[] = [];
    if (tsUnitsSeen.size > 1) parts.push(`timestamps mix [${Array.from(tsUnitsSeen).join(', ')}]`);
    if (latUnitsSeen.size > 1) parts.push(`latencies mix [${Array.from(latUnitsSeen).join(', ')}]`);
    addFinding({
      id: 'trace-mixed-units',
      ruleId: 'TG-TRC-006',
      module: 'TRACE',
      severity: 'INFO',
      title: `Mixed time units normalized (${parts.join('; ')})`,
      evidence: `${parts.join(' and ')} — converted deterministically to ms (timeline) and us (metrics).`,
      implication:
        'Mixing seconds, milliseconds, microseconds, and nanoseconds in one stream increases manual inspection error risk.',
      remediation:
        'Standardize exporters to uniform units (e.g., seconds `0.000000s` for timestamps and `us` for latency) using the Normalized Log Diff.',
    });
  }

  if (missingLatUnitLines.length > 0) {
    addFinding({
      id: 'trace-missing-lat-unit',
      ruleId: 'TG-TRC-006B',
      module: 'TRACE',
      severity: 'WARNING',
      title: `Ambiguous unitless latency values excluded (${missingLatUnitLines.length} line${missingLatUnitLines.length > 1 ? 's' : ''})`,
      line: missingLatUnitLines[0],
      evidence: `Line(s) ${missingLatUnitLines.slice(0, 5).join(', ')}: lat=<number> omitted unit suffix (us/ms/ns/s).`,
      implication:
        'Unitless numbers cannot be safely interpreted (1500 could be 1.5 ms or 1.5 s); TIMEGUARD excludes ambiguous records rather than guessing.',
      remediation:
        'Append explicit units (`us`, `ms`, `ns`, or `s`) to every `lat=` field.',
    });
  }

  // Report malformed / incomplete records
  const structuralMalformed = malformedRecords.filter(
    (m) => !m.reason.includes('missing a unit') && !m.reason.includes('missing leading timestamp')
  );
  if (structuralMalformed.length > 0) {
    const first = structuralMalformed[0];
    addFinding({
      id: 'trace-malformed-records',
      ruleId: 'TG-TRC-011',
      module: 'TRACE',
      severity: 'WARNING',
      title: `${structuralMalformed.length} malformed or incomplete trace record${structuralMalformed.length > 1 ? 's' : ''} detected`,
      line: first.line,
      evidence: `Line ${first.line}: ${first.reason}`,
      implication:
        'Records missing valid `lat=` / `state=` or containing invalid priority/state values are excluded from percentile and jitter math so they do not inject synthetic defaults or zeros.',
      remediation:
        'Verify log producer formatting matches `<ts><s|ms|us|ns> [CPUx] <COMM|THREAD|INT|SLOG2> <proc> prio=<0-255> state=<STATE> lat=<n><us|ms>`.',
    });
  }

  // 2. Chronological Explicit-Timestamp Valid-Latency Events for Bursts, Spikes, and Sequential Jitter
  const validLatencyEvents = events.filter((e) => e.hasValidLatency);
  const chronologicalExplicitValid = validLatencyEvents
    .filter((e) => e.hasExplicitTimestamp)
    .sort((a, b) => a.timestampMs - b.timestampMs || a.line - b.line);

  // Detect IPC blocking bursts partitioned per (CPU, process, thread) so unrelated CPU/thread events never merge or split bursts
  const bursts: TraceBurst[] = [];
  const threadStreams = new Map<string, TraceEvent[]>();
  for (const ev of chronologicalExplicitValid) {
    const streamKey = `${ev.cpu}|${ev.process}|${ev.thread}`;
    const list = threadStreams.get(streamKey) ?? [];
    list.push(ev);
    threadStreams.set(streamKey, list);
  }

  for (const streamEvents of threadStreams.values()) {
    let currentIpcBurst: TraceEvent[] = [];

    const flushIpcBurst = () => {
      if (
        currentIpcBurst.length >= 2 ||
        (currentIpcBurst.length === 1 && currentIpcBurst[0].latencyUs > deadlineThresholdUs)
      ) {
        const burstState =
          currentIpcBurst[0].state === 'SEND-BLOCKED' ? 'SEND-BLOCKED' : 'REPLY-BLOCKED';
        if (burstState === 'REPLY-BLOCKED') {
          currentIpcBurst.forEach((ev) => {
            ev.isReplyBlockedBurst = true;
          });
        }
        const peak = Math.max(...currentIpcBurst.map((e) => e.latencyUs));
        bursts.push({
          id: '',
          kind: 'ipc_block',
          state: burstState,
          line: currentIpcBurst[0].line,
          startMs: currentIpcBurst[0].timestampMs,
          endMs: currentIpcBurst[currentIpcBurst.length - 1].timestampMs,
          count: currentIpcBurst.length,
          peakLatencyUs: peak,
          process: currentIpcBurst[0].process,
          target: currentIpcBurst[0].target ?? 'unknown',
        });
      }
      currentIpcBurst = [];
    };

    for (const ev of streamEvents) {
      if (ev.state === 'REPLY-BLOCKED' || ev.state === 'SEND-BLOCKED') {
        const curTarget = currentIpcBurst[0]?.target ?? 'unknown';
        const nextTarget = ev.target ?? 'unknown';
        if (
          currentIpcBurst.length > 0 &&
          (currentIpcBurst[0].state !== ev.state || curTarget !== nextTarget)
        ) {
          flushIpcBurst();
        }
        currentIpcBurst.push(ev);
      } else {
        flushIpcBurst();
      }
    }
    flushIpcBurst();
  }

  bursts.sort((a, b) => a.startMs - b.startMs || (a.line ?? 0) - (b.line ?? 0));
  bursts.forEach((b, idx) => {
    b.id = `burst-${idx + 1}`;
  });

  // Distinguish Isolated Latency Spikes vs Sustained Deadline-Miss Bursts over explicit-timestamp events
  let sustainedBurstCount = 0;
  const sustainedDeadlineRuns: TraceEvent[][] = [];
  const isolatedSpikes: TraceEvent[] = [];
  let currentMissRun: TraceEvent[] = [];

  const flushMissRun = () => {
    if (currentMissRun.length >= 2) {
      sustainedBurstCount++;
      currentMissRun.forEach((ev) => {
        ev.isSustainedBurst = true;
      });
      sustainedDeadlineRuns.push([...currentMissRun]);
    } else if (currentMissRun.length === 1) {
      currentMissRun[0].isIsolatedSpike = true;
      isolatedSpikes.push(currentMissRun[0]);
    }
    currentMissRun = [];
  };

  for (const ev of chronologicalExplicitValid) {
    if (ev.isDeadlineMiss) {
      currentMissRun.push(ev);
    } else {
      flushMissRun();
    }
  }
  flushMissRun();

  // Percentile, dispersion, and sequential jitter math over valid latencies
  const sortedLatencies = validLatencyEvents.map((e) => e.latencyUs).sort((a, b) => a - b);
  const sampleCount = sortedLatencies.length;
  const p50Us = nearestRankPercentile(sortedLatencies, 50);
  const p95Us = nearestRankPercentile(sortedLatencies, 95);
  const p99Us = nearestRankPercentile(sortedLatencies, 99);
  const maxUs = sampleCount > 0 ? sortedLatencies[sampleCount - 1] : 0;
  const minUs = sampleCount > 0 ? sortedLatencies[0] : 0;
  const meanUs =
    sampleCount > 0
      ? Math.round(sortedLatencies.reduce((acc, v) => acc + v, 0) / sampleCount)
      : 0;
  const jitterUs = Math.max(0, p99Us - p50Us);
  const peakToPeakJitterUs = Math.max(0, maxUs - minUs);

  let sequentialDiffSum = 0;
  for (let i = 1; i < chronologicalExplicitValid.length; i++) {
    sequentialDiffSum += Math.abs(
      chronologicalExplicitValid[i].latencyUs - chronologicalExplicitValid[i - 1].latencyUs
    );
  }
  const sequentialJitterUs =
    chronologicalExplicitValid.length >= 2
      ? Math.round(sequentialDiffSum / (chronologicalExplicitValid.length - 1))
      : 0;

  const replyBlockedCount = validLatencyEvents.filter((e) => e.state === 'REPLY-BLOCKED').length;
  const sendBlockedCount = validLatencyEvents.filter((e) => e.state === 'SEND-BLOCKED').length;
  const deadlineMissCount = validLatencyEvents.filter((e) => e.isDeadlineMiss).length;
  const isolatedSpikeCount = isolatedSpikes.length;
  const deadlineLabel = formatDeadlineMsLabel(effectiveDeadlineMs);

  // Emit IPC Burst findings (TG-TRC-001)
  bursts.forEach((b) => {
    const isSendBlocked = b.state === 'SEND-BLOCKED';
    const exceedsDeadline = b.peakLatencyUs > deadlineThresholdUs;
    addFinding({
      id: `trace-${b.id}`,
      ruleId: 'TG-TRC-001',
      module: 'TRACE',
      severity: exceedsDeadline ? 'CRITICAL' : 'WARNING',
      line: b.line,
      title: exceedsDeadline
        ? isSendBlocked
          ? `${b.count > 1 ? 'SEND-BLOCKED burst' : 'IPC SEND-BLOCKED stall'} in ${b.process} waiting on ${b.target}`
          : `${b.count > 1 ? 'REPLY-BLOCKED burst' : 'IPC blocking stall'} in ${b.process} waiting on ${b.target}`
        : `${b.state ?? 'REPLY-BLOCKED'} pattern within deadline in ${b.process} waiting on ${b.target}`,
      evidence: `${b.count} ${b.state ?? 'REPLY-BLOCKED'} sample${b.count > 1 ? 's' : ''} (${b.startMs.toFixed(2)}ms–${b.endMs.toFixed(2)}ms), peak ${(b.peakLatencyUs / 1000).toFixed(2)}ms (${b.peakLatencyUs}us vs ${deadlineThresholdUs}us budget)`,
      implication: exceedsDeadline
        ? isSendBlocked
          ? `${b.process} remained SEND-BLOCKED waiting in the channel queue for ${b.target} to call MsgReceive(), causing tail latency to exceed the ${deadlineLabel}ms deadline budget.`
          : `${b.process} remained REPLY-BLOCKED waiting for ${b.target} to complete IPC/MsgReply(), causing tail latency to exceed the ${deadlineLabel}ms deadline budget.`
        : isSendBlocked
          ? `${b.process} queued repeatedly in SEND-BLOCKED waiting on ${b.target} (${b.count} consecutive samples), though peak wait (${(b.peakLatencyUs / 1000).toFixed(2)}ms) stayed within the ${deadlineLabel}ms deadline budget.`
          : `${b.process} blocked repeatedly in REPLY-BLOCKED waiting on ${b.target} (${b.count} consecutive samples), though peak wait (${(b.peakLatencyUs / 1000).toFixed(2)}ms) stayed within the ${deadlineLabel}ms deadline budget.`,
      remediation: isSendBlocked
        ? `Verify ${b.target} thread priority / channel MsgReceive() readiness (ensure _NTO_CHF_FIXED_PRIORITY is not disabling priority inheritance) and arm TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY).`
        : `Decouple ${b.process} from ${b.target} via a bounded SPSC ring buffer + coalesced MsgSendPulse() watermark (avoiding raw pulse-queue overflow) or arm one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY).`,
    });
  });

  // Emit Sustained Deadline-Miss Burst findings (TG-TRC-004)
  sustainedDeadlineRuns.forEach((run, idx) => {
    const startMs = run[0].timestampMs;
    const endMs = run[run.length - 1].timestampMs;
    const peakUs = Math.max(...run.map((r) => r.latencyUs));
    const procs = Array.from(new Set(run.map((r) => r.process))).join(', ');
    addFinding({
      id: `trace-sustained-burst-${idx + 1}`,
      ruleId: 'TG-TRC-004',
      module: 'TRACE',
      severity: 'CRITICAL',
      line: run[0].line,
      title: `Sustained deadline-miss burst (${run.length} consecutive samples > ${deadlineLabel}ms)`,
      evidence: `${run.length} consecutive misses (${startMs.toFixed(2)}ms–${endMs.toFixed(2)}ms) across [${procs}], peak ${(peakUs / 1000).toFixed(2)}ms (${peakUs}us).`,
      implication:
        'Consecutive multi-cycle deadline overruns indicate sustained CPU saturation, blocked IPC chains, or unisolated background I/O rather than a single transient outlier.',
      remediation:
        'Check CPU saturation (`pidin` / `tracelogger` on target), offload blocking syscalls from high-priority control threads, and verify `TimerTimeout()` fallback recovery.',
    });
  });

  // Emit Isolated Latency Spike finding (TG-TRC-005)
  if (isolatedSpikes.length > 0) {
    const peakSpike = Math.max(...isolatedSpikes.map((s) => s.latencyUs));
    const sampleLabels = isolatedSpikes
      .slice(0, 3)
      .map((s) => `${s.process}@${s.timestampMs.toFixed(2)}ms=${s.latencyUs}us (${s.state})`)
      .join('; ');
    addFinding({
      id: 'trace-isolated-spikes',
      ruleId: 'TG-TRC-005',
      module: 'TRACE',
      severity: 'WARNING',
      line: isolatedSpikes[0].line,
      title: `Isolated latency spike${isolatedSpikes.length > 1 ? 's' : ''} (${isolatedSpikes.length} non-consecutive deadline miss${isolatedSpikes.length > 1 ? 'es' : ''})`,
      evidence: `${sampleLabels}${isolatedSpikes.length > 3 ? ` (+${isolatedSpikes.length - 3} more)` : ''}; peak ${peakSpike}us vs ${deadlineThresholdUs}us budget.`,
      implication:
        'Isolated single-cycle spikes recover on the immediately following cycle, pointing to transient mutex contention, interrupt preemption, or cache/page-fault jitter rather than sustained overload.',
      remediation:
        'Lock memory with `mlockall(MCL_CURRENT | MCL_FUTURE)`, pin RT threads with `ThreadCtl(_NTO_TCTL_RUNMASK, ...)`, and audit lock hold times.',
    });
  }

  // Emit Mutex & Condvar Contention Spike findings separately (TG-TRC-002), attributing peak metrics to the actual peak event
  const mutexSpikes = validLatencyEvents.filter(
    (e) => e.state === 'MUTEX' && e.isDeadlineMiss
  );
  if (mutexSpikes.length > 0) {
    const peakMutex = mutexSpikes.reduce(
      (best, cur) => (cur.latencyUs > best.latencyUs ? cur : best),
      mutexSpikes[0]
    );
    addFinding({
      id: 'trace-mutex-spike',
      ruleId: 'TG-TRC-002',
      module: 'TRACE',
      severity: 'CRITICAL',
      line: peakMutex.line,
      title: `Mutex contention deadline miss (${mutexSpikes.length} MUTEX event${mutexSpikes.length > 1 ? 's' : ''})`,
      evidence: `Peak MUTEX wait ${(peakMutex.latencyUs / 1000).toFixed(2)}ms (${peakMutex.latencyUs}us) on ${peakMutex.target ?? 'shared mutex'} (${peakMutex.process}, line ${peakMutex.line})`,
      implication:
        'Contended mutex waits in high-priority control loops indicate missing PTHREAD_PRIO_INHERIT priority inheritance or overly long critical sections held by lower-priority threads.',
      remediation:
        `Initialize ${peakMutex.target ?? 'the shared mutex'} with pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) (checking return codes), shorten critical sections, or switch to lock-free double buffering.`,
    });
  }

  const condvarSpikes = validLatencyEvents.filter(
    (e) => e.state === 'CONDVAR' && e.isDeadlineMiss
  );
  if (condvarSpikes.length > 0) {
    const peakCondvar = condvarSpikes.reduce(
      (best, cur) => (cur.latencyUs > best.latencyUs ? cur : best),
      condvarSpikes[0]
    );
    addFinding({
      id: 'trace-condvar-spike',
      ruleId: 'TG-TRC-002',
      module: 'TRACE',
      severity: 'CRITICAL',
      line: peakCondvar.line,
      title: `Condition-variable wait deadline miss (${condvarSpikes.length} CONDVAR event${condvarSpikes.length > 1 ? 's' : ''})`,
      evidence: `Peak CONDVAR wait ${(peakCondvar.latencyUs / 1000).toFixed(2)}ms (${peakCondvar.latencyUs}us) on ${peakCondvar.target ?? 'shared condvar'} (${peakCondvar.process}, line ${peakCondvar.line})`,
      implication:
        'Unbounded pthread_cond_wait() stalls depend on when the producer/I/O thread signals the condition variable; mutex PTHREAD_PRIO_INHERIT does not boost an unknown or I/O-blocked signaler.',
      remediation:
        `Bound waits on ${peakCondvar.target ?? 'the condition variable'} with pthread_cond_timedwait() using CLOCK_MONOTONIC, decouple slow I/O from the signaling path, or replace synchronous waits with an SPSC ring buffer + MsgSendPulse().`,
    });
  }

  // Emit P99 Tail Breach finding (TG-TRC-003)
  if (sampleCount > 0 && p99Us > deadlineThresholdUs) {
    addFinding({
      id: 'trace-p99-breach',
      ruleId: 'TG-TRC-003',
      module: 'TRACE',
      severity: 'WARNING',
      title: `P99 tail latency (${(p99Us / 1000).toFixed(2)}ms) exceeds ${deadlineLabel}ms deadline`,
      evidence: `Nearest-Rank P50=${p50Us}us, P95=${p95Us}us, P99=${p99Us}us, Tail Jitter(P99-P50)=${jitterUs}us`,
      implication:
        'Even when median execution is within budget, 99th-percentile tail latency breaches deterministic worst-case control loop assumptions.',
      remediation:
        'Isolate critical threads via CPU affinity (ThreadCtl _NTO_TCTL_RUNMASK) and eliminate unbounded synchronous I/O from RT execution paths.',
    });
  }

  // 3. Build Normalized Log Stream + Mathematical Before/After Diff (never fabricates latencies or states)
  const needsNormalization =
    outOfOrderCount > 0 ||
    tsUnitsSeen.size > 1 ||
    latUnitsSeen.size > 1 ||
    (tsUnitsSeen.size === 1 && !tsUnitsSeen.has('s')) ||
    (latUnitsSeen.size === 1 && !latUnitsSeen.has('us')) ||
    malformedRecords.length > 0;

  let normalizedLogs = rawLogs;
  const normalizationSummary: string[] = [];

  if (needsNormalization && (events.length > 0 || malformedRecords.length > 0)) {
    const outLines: string[] = [];
    for (const rawLine of lines) {
      const t = rawLine.trim();
      if (t.startsWith('#')) outLines.push(rawLine);
    }

    const emittedSkippedLines = new Set<number>();

    const sortedExplicit = [...explicitEvents].sort(
      (a, b) => a.timestampMs - b.timestampMs || a.line - b.line
    );

    for (const ev of sortedExplicit) {
      const tsSecStr = `${(ev.timestampMs / 1000).toFixed(6)}s`;
      const latUsStr = `${ev.latencyUs}us`;
      const procKindMatch = ev.rawLine.match(/\b(COMM|THREAD|INT|SLOG2)\s+([^\s]+)/i);
      const kind = procKindMatch ? procKindMatch[1].toUpperCase() : 'COMM';
      const procToken = procKindMatch ? procKindMatch[2] : ev.process;
      const targetPart = ev.target ? ` target=${ev.target}` : '';
      outLines.push(
        `${tsSecStr} [CPU${ev.cpu}] ${kind} ${procToken} prio=${ev.priority} state=${ev.state} lat=${latUsStr}${targetPart}`
      );
    }

    for (const ev of events) {
      if (!ev.hasExplicitTimestamp) {
        emittedSkippedLines.add(ev.line);
        outLines.push(`# [TIMEGUARD-MISSING-TS line ${ev.line}] ${ev.rawLine}`);
      }
    }

    for (const mal of malformedRecords) {
      if (
        !mal.reason.includes('missing leading timestamp') &&
        !emittedSkippedLines.has(mal.line)
      ) {
        emittedSkippedLines.add(mal.line);
        outLines.push(`# [TIMEGUARD-SKIPPED line ${mal.line}: ${mal.reason}] ${mal.rawLine}`);
      }
    }

    normalizedLogs = outLines.join('\n') + (rawLogs.endsWith('\n') ? '\n' : '');

    if (outOfOrderCount > 0) {
      normalizationSummary.push(
        `Chronologically sorted ${explicitEvents.length} explicit-timestamp records (${outOfOrderCount} inversion(s) resolved).`
      );
    }
    if (tsUnitsSeen.size > 1 || (tsUnitsSeen.size === 1 && !tsUnitsSeen.has('s'))) {
      normalizationSummary.push('Normalized mixed/non-standard timestamps to canonical seconds (0.000000s).');
    }
    if (latUnitsSeen.size > 1 || (latUnitsSeen.size === 1 && !latUnitsSeen.has('us'))) {
      normalizationSummary.push('Converted latencies uniformly to microseconds (us) without altering measured values.');
    }
    if (malformedRecords.length > 0) {
      normalizationSummary.push(
        `Preserved & annotated ${emittedSkippedLines.size} malformed/incomplete record(s) as comments without fabricating latencies or states.`
      );
    }
  }

  const normalizationDiff = computeLineDiff(rawLogs, normalizedLogs);

  // 4. Explainable Target Remediation Code Examples
  const remediationExamples = buildTraceRemediationExamples(findings);

  return {
    detectedFormat,
    formatLabel,
    events,
    malformedRecords,
    findings,
    counts: computeDiagnosticCounts(findings),
    metrics: {
      sampleCount,
      parsedLineCount: events.length,
      malformedCount: malformedRecords.length,
      p50Us,
      p95Us,
      p99Us,
      maxUs,
      minUs,
      meanUs,
      jitterUs,
      peakToPeakJitterUs,
      sequentialJitterUs,
      percentileMethod: PERCENTILE_METHOD_DOC,
      jitterDefinition: JITTER_DEFINITION_DOC,
      replyBlockedCount,
      sendBlockedCount,
      deadlineMissCount,
      isolatedSpikeCount,
      sustainedBurstCount,
      outOfOrderCount,
      duplicateTimestampCount,
      missingTimestampCount,
      missingEventGapCount,
      deadlineThresholdUs,
    },
    bursts,
    normalizedLogs,
    normalizationSummary,
    normalizationDiff,
    remediationExamples,
  };
}

function buildTraceRemediationExamples(findings: DiagnosticFinding[]): TraceRemediationExample[] {
  const examples: TraceRemediationExample[] = [];
  const rules = new Set(findings.map((f) => f.ruleId));

  const ipcFindings = findings.filter((f) => f.ruleId === 'TG-TRC-001');
  const hasSendBlocked = ipcFindings.some((f) => f.title.includes('SEND-BLOCKED'));
  const hasReplyBlocked = ipcFindings.some((f) => !f.title.includes('SEND-BLOCKED'));
  const hasSustainedBurst = rules.has('TG-TRC-004');
  const hasMutexSpike = findings.some((f) => f.id === 'trace-mutex-spike');
  const hasCondvarSpike = findings.some((f) => f.id === 'trace-condvar-spike');

  if (hasReplyBlocked) {
    examples.push({
      id: 'ex-trc-ipc-decouple',
      ruleId: 'TG-TRC-001',
      title: 'Decouple Synchronous REPLY-BLOCKED Logging & Bound MsgSend()',
      beforeCode: `// BEFORE: High-priority thread blocks in REPLY-BLOCKED on slow I/O server
MsgSend(telemetry_coid, &pose_pkt, sizeof(pose_pkt), NULL, 0);`,
      afterCode: `// AFTER (illustrative host template — verify with qcc on QNX SDP 8.0):
if (spsc_ring_push(&g_telem_ring, &pose_pkt) != 0) {
    atomic_fetch_add_explicit(&g_telem_drops, 1U, memory_order_relaxed);
} else if (!atomic_flag_test_and_set_explicit(&g_pulse_pending, memory_order_acq_rel)) {
    if (MsgSendPulse(telemetry_coid, 15, PULSE_CODE_DRAIN_RING, g_telem_ring.write_seq) == -1) {
        atomic_flag_clear_explicit(&g_pulse_pending, memory_order_release);
        handle_pulse_error(errno);
    }
}
// Consumer clears g_pulse_pending via atomic_flag_clear_explicit(..., memory_order_release) before draining.
uint64_t ns = 1500000ULL;
if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL) == -1) {
    enter_safe_fallback(errno);
} else if (MsgSend(sensor_coid, &req, sizeof(req), &resp, sizeof(resp)) == -1) {
    enter_safe_fallback(errno);
}`,
      explanation:
        'Moving variable telemetry payloads into a bounded SPSC ring buffer avoids REPLY-BLOCKED stalls from slow flash/network I/O while checking MsgSendPulse(), TimerTimeout(), and MsgSend() return codes (illustrative C pattern; compile/verify on QNX SDP 8.0 target).',
    });
  }

  if (hasSendBlocked) {
    examples.push({
      id: 'ex-trc-send-blocked',
      ruleId: 'TG-TRC-001',
      title: 'Eliminate SEND-BLOCKED Channel Queue Stalls & Bound Send Phase',
      beforeCode: `// BEFORE: Server channel disables PI or stalls before calling MsgReceive()
int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
MsgSend(srv_coid, &cmd, sizeof(cmd), &ack, sizeof(ack));`,
      afterCode: `// AFTER (illustrative host template — verify with qcc on QNX SDP 8.0):
int chid = ChannelCreate(_NTO_CHF_UNBLOCK); // Keep native priority inheritance enabled
if (chid == -1) { handle_channel_error(errno); }

uint64_t ns = 1500000ULL;
if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL) == -1) {
    enter_safe_fallback(errno);
} else if (MsgSend(srv_coid, &cmd, sizeof(cmd), &ack, sizeof(ack)) == -1) {
    enter_safe_fallback(errno); // Handles ETIMEDOUT during SEND-blocked or REPLY-blocked wait
}`,
      explanation:
        'SEND-BLOCKED waits occur before the server enters MsgReceive(). Preserving native priority inheritance (avoiding _NTO_CHF_FIXED_PRIORITY), sizing server worker readiness, and checking TimerTimeout()/MsgSend() errors bounds client queue latency.',
    });
  }

  if (hasSustainedBurst && !hasReplyBlocked && !hasSendBlocked) {
    examples.push({
      id: 'ex-trc-sustained-cpu',
      ruleId: 'TG-TRC-004',
      title: 'Contain Sustained Deadline-Miss Bursts & Check Scheduling Overload',
      beforeCode: `// BEFORE: Unbounded blocking call or overloaded RT loop runs past consecutive deadlines
run_blocking_step(&state);`,
      afterCode: `// AFTER (illustrative host template — verify on QNX SDP 8.0 target):
struct timespec start_ts, end_ts;
if (clock_gettime(CLOCK_MONOTONIC, &start_ts) == -1) { handle_clock_error(errno); }
if (run_bounded_rt_step(&state) != 0) {
    enter_degraded_safe_mode();
}
if (clock_gettime(CLOCK_MONOTONIC, &end_ts) == 0) {
    record_cycle_budget(&start_ts, &end_ts);
}`,
      explanation:
        'Consecutive deadline misses without IPC blocking point to CPU saturation, lock/condvar delays, or unisolated background load. Verify actual CPU utilization with pidin / tracelogger on QNX SDP 8.0 target.',
    });
  }

  if (hasMutexSpike) {
    examples.push({
      id: 'ex-trc-mutex-pi',
      ruleId: 'TG-TRC-002',
      title: 'Eliminate MUTEX Contention Spikes with PTHREAD_PRIO_INHERIT',
      beforeCode: `// BEFORE: Default mutex lacks priority inheritance protocol
pthread_mutex_init(&calib_table_mtx, NULL);`,
      afterCode: `// AFTER (illustrative host template — check return codes & destroy attr):
pthread_mutexattr_t attr;
if (pthread_mutexattr_init(&attr) != EOK) { handle_mutex_init_error(); }
if (pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) != EOK ||
    pthread_mutex_init(&calib_table_mtx, &attr) != EOK) {
    (void)pthread_mutexattr_destroy(&attr);
    handle_mutex_init_error();
}
(void)pthread_mutexattr_destroy(&attr);`,
      explanation:
        'Enables kernel priority inheritance when a lower-priority holder owns calib_table_mtx while checking attribute/init return values and releasing pthread_mutexattr_t.',
    });
  }

  if (hasCondvarSpike) {
    examples.push({
      id: 'ex-trc-condvar-timed',
      ruleId: 'TG-TRC-002',
      title: 'Bound CONDVAR Waits with CLOCK_MONOTONIC & Decouple Signaling',
      beforeCode: `// BEFORE: Unbounded pthread_cond_wait() stalls RT thread if signaler is delayed
pthread_mutex_lock(&sync_mtx);
while (!data_ready) { pthread_cond_wait(&sync_cv, &sync_mtx); }
pthread_mutex_unlock(&sync_mtx);`,
      afterCode: `// AFTER (illustrative host template — verify with qcc on QNX SDP 8.0):
pthread_condattr_t cattr;
if (pthread_condattr_init(&cattr) != EOK ||
    pthread_condattr_setclock(&cattr, CLOCK_MONOTONIC) != EOK ||
    pthread_cond_init(&sync_cv, &cattr) != EOK) {
    (void)pthread_condattr_destroy(&cattr);
    handle_cond_init_error();
}
(void)pthread_condattr_destroy(&cattr);

struct timespec abs_dl;
if (clock_gettime(CLOCK_MONOTONIC, &abs_dl) == 0) {
    add_ns(&abs_dl, 1500000ULL);
    int wrc = pthread_cond_timedwait(&sync_cv, &sync_mtx, &abs_dl);
    if (wrc == ETIMEDOUT) { enter_safe_fallback(ETIMEDOUT); }
}`,
      explanation:
        'Condition variable waits do not inherit priority onto an unrelated or I/O-blocked signaler. Use CLOCK_MONOTONIC pthread_cond_timedwait() with timeout recovery or move signaling out of slow I/O paths.',
    });
  }

  if (rules.has('TG-TRC-003') || rules.has('TG-TRC-005')) {
    examples.push({
      id: 'ex-trc-affinity-mlock',
      ruleId: rules.has('TG-TRC-003') ? 'TG-TRC-003' : 'TG-TRC-005',
      title: 'Pin Critical Control Thread & Lock Memory to Reduce Tail Jitter',
      beforeCode: `// BEFORE: RT thread migrates across cores and may fault pages under load
pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);`,
      afterCode: `// AFTER (illustrative host template — check return codes & secpol abilities):
if (mlockall(MCL_CURRENT | MCL_FUTURE) == -1) {
    handle_rt_setup_error(errno);
}
unsigned runmask = 0x01U; // Target-specific CPU mask placeholder
if (ThreadCtl(_NTO_TCTL_RUNMASK, (void *)(uintptr_t)runmask) == -1) {
    handle_rt_setup_error(errno);
}
if (pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp) != EOK) {
    handle_rt_setup_error(errno);
}`,
      explanation:
        'CPU core isolation and mlockall() reduce cross-core cache migration and page-fault jitter when permitted by secpol abilities (mem_lock, runmask); verify return values and target latency with tracelogger.',
    });
  }

  if (rules.has('TG-TRC-009')) {
    examples.push({
      id: 'ex-trc-buffer-drops',
      ruleId: 'TG-TRC-009',
      title: 'Prevent tracelogger / slogger2 Ring-Buffer Event Drops',
      beforeCode: `# BEFORE: Small default buffers drop events during burst activity
slogger2 &
tracelogger -n 2000 -f /tmp/capture.kev`,
      afterCode: `# AFTER (illustrative QNX SDP 8.0 target commands — verify buffer sizing on target):
slogger2 -s 4096k -U 101:101 &
tracelogger -k 4096 -s 10 -f /dev/shmem/capture.kev`,
      explanation:
        'Writing to /dev/shmem with expanded kernel buffers reduces dropped events during high-frequency interrupt or IPC bursts; exact buffer flags and memory budget must be verified on QNX SDP 8.0 target hardware.',
    });
  }

  return examples;
}
