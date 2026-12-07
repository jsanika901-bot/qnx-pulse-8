import { ChangeEvent, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Download, Info, RefreshCw, ShieldCheck, Upload, Wand2, X } from 'lucide-react';
import { TRACE_PRESETS } from '../data/presets';
import { DiagnosticSeverity, TraceAnalysisResult, TraceEvent } from '../types/qnx';
import { FindingsList } from './FindingsList';
import { MAX_TRACE_LINES } from '../engines/traceAnalyzer';

export const MAX_UPLOAD_TRACE_BYTES = 2 * 1024 * 1024; // 2 MiB browser upload cap
export const MAX_UPLOAD_TRACE_LINES = 20_000;
const MAX_RENDERED_DIFF_LINES = 1000;
const MAX_RENDERED_EVENTS = 1000;

export function validateTraceUploadFile(fileName: string, byteSize: number): string | null {
  if (byteSize > MAX_UPLOAD_TRACE_BYTES) {
    return `Upload rejected: "${fileName}" is ${(byteSize / (1024 * 1024)).toFixed(2)} MiB, exceeding the ${(MAX_UPLOAD_TRACE_BYTES / (1024 * 1024)).toFixed(1)} MiB browser trace upload limit. Slice the capture or run qnx_pulse_cli.py locally.`;
  }
  return null;
}

export function validateTraceTextSize(text: string): string | null {
  const lineCount = text.split(/\r?\n/).length;
  if (lineCount > MAX_UPLOAD_TRACE_LINES) {
    return `Upload rejected: trace contains ${lineCount.toLocaleString()} lines, exceeding the ${MAX_UPLOAD_TRACE_LINES.toLocaleString()} line browser limit (engine hard limit: ${MAX_TRACE_LINES.toLocaleString()}).`;
  }
  return null;
}

export function resolveTraceExportSlug(
  selectedPresetId: string,
  logText: string,
  uploadedFileName: string | null
): string {
  const activePreset = TRACE_PRESETS.find((p) => p.id === selectedPresetId);
  if (activePreset && logText === activePreset.logs) {
    return activePreset.id;
  }
  if (uploadedFileName) {
    const cleanStem = uploadedFileName
      .replace(/\.[^/.]+$/, '')
      .replace(/[^a-zA-Z0-9_-]+/g, '-')
      .replace(/^-+|-+$/g, '');
    return cleanStem || 'uploaded-trace';
  }
  return 'custom-trace';
}

export function computeTraceChartGeometry(analysis: TraceAnalysisResult) {
  const width = 880;
  const height = 260;
  const padL = 58;
  const padR = 24;
  const padT = 24;
  const padB = 34;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const plotRight = width - padR;

  const validEvents = [...analysis.events]
    .filter((ev) => ev.hasValidLatency && ev.hasExplicitTimestamp)
    .sort((a, b) => a.timestampMs - b.timestampMs || a.line - b.line);

  const maxLat = Math.max(
    analysis.metrics.deadlineThresholdUs * 1.25,
    analysis.metrics.maxUs * 1.1,
    1000
  );

  const minTs =
    validEvents.length > 0 ? Math.min(...validEvents.map((ev) => ev.timestampMs)) : 0;
  const rawMaxTs =
    validEvents.length > 0 ? Math.max(...validEvents.map((ev) => ev.timestampMs)) : 0;
  const hasTimestampSpan = validEvents.length > 1 && rawMaxTs > minTs;
  const maxTs = hasTimestampSpan ? rawMaxTs : minTs;

  const toX = (ts: number) =>
    hasTimestampSpan
      ? padL + ((ts - minTs) / (maxTs - minTs)) * plotW
      : padL + plotW / 2;
  const toY = (latUs: number) => padT + plotH - (latUs / maxLat) * plotH;

  const points = validEvents.map((ev) => ({
    ev,
    x: toX(ev.timestampMs),
    y: toY(ev.latencyUs),
  }));

  const polyline = points.map((p) => `${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const deadlineY = toY(analysis.metrics.deadlineThresholdUs);

  const minBandW = Math.min(12, plotW);
  const burstBands = analysis.bursts.map((b) => {
    const startX = toX(b.startMs);
    const endX = toX(b.endMs);
    const rawX1 = Math.min(startX, endX) - 6;
    const rawX2 = Math.max(startX, endX) + 6;
    let x1 = Math.max(padL, rawX1);
    let x2 = Math.min(plotRight, rawX2);
    if (x2 - x1 < minBandW) {
      const center = Math.max(
        padL + minBandW / 2,
        Math.min(plotRight - minBandW / 2, (startX + endX) / 2)
      );
      x1 = Math.max(padL, center - minBandW / 2);
      x2 = Math.min(plotRight, x1 + minBandW);
    }
    return {
      id: b.id,
      state: b.state,
      x: x1,
      width: Math.max(0, x2 - x1),
    };
  });

  return {
    width,
    height,
    padL,
    padR,
    padT,
    padB,
    plotW,
    plotH,
    plotRight,
    maxLat,
    minTs,
    maxTs,
    hasTimestampSpan,
    pointCount: validEvents.length,
    toX,
    toY,
    points,
    polyline,
    deadlineY,
    burstBands,
  };
}

export function buildTraceReportJsonPayload(
  analysis: TraceAnalysisResult,
  exportSlug: string
) {
  return {
    tool: 'QNX-PULSE 8.0 / TIMEGUARD Trace & Log Anomaly Analyzer',
    disclaimer:
      'Host static & statistical trace analysis only. Does not represent native QNX .kev binary execution or target hardware timing certification.',
    sourceSlug: exportSlug,
    detectedFormat: analysis.detectedFormat,
    formatLabel: analysis.formatLabel,
    metrics: analysis.metrics,
    counts: analysis.counts,
    bursts: analysis.bursts,
    malformedRecords: analysis.malformedRecords,
    findings: analysis.findings,
    normalizationSummary: analysis.normalizationSummary,
    remediationExamples: analysis.remediationExamples,
  };
}

interface TraceAnalyzerModuleProps {
  logText: string;
  onChangeLogText: (next: string) => void;
  selectedPresetId: string;
  onSelectPreset: (presetId: string) => void;
  deadlineMs: number;
  onChangeDeadlineMs: (ms: number) => void;
  analysis: TraceAnalysisResult;
  onAskAdvisor: (question: string) => void;
}

export function TraceAnalyzerModule({
  logText,
  onChangeLogText,
  selectedPresetId,
  onSelectPreset,
  deadlineMs,
  onChangeDeadlineMs,
  analysis,
  onAskAdvisor,
}: TraceAnalyzerModuleProps) {
  const [stateFilter, setStateFilter] = useState<'ALL' | 'ANOMALY' | 'REPLY-BLOCKED' | 'SEND-BLOCKED' | 'MUTEX'>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | DiagnosticSeverity>('ALL');
  const [logViewMode, setLogViewMode] = useState<'raw' | 'diff' | 'examples'>('raw');
  const [hoveredEvent, setHoveredEvent] = useState<TraceEvent | null>(null);
  const [uploadedFileName, setUploadedFileName] = useState<string | null>(null);
  const [uploadError, setUploadError] = useState<string | null>(null);

  // Reset stale hoveredEvent whenever input log, preset, or deadline changes
  useEffect(() => {
    setHoveredEvent(null);
  }, [logText, selectedPresetId, deadlineMs]);

  const activeHoveredEvent = useMemo(() => {
    if (!hoveredEvent) return null;
    return (
      analysis.events.find(
        (ev) =>
          ev.index === hoveredEvent.index &&
          ev.line === hoveredEvent.line &&
          ev.rawLine === hoveredEvent.rawLine
      ) ?? null
    );
  }, [hoveredEvent, analysis.events]);

  const exportSlug = useMemo(
    () => resolveTraceExportSlug(selectedPresetId, logText, uploadedFileName),
    [selectedPresetId, logText, uploadedFileName]
  );

  const burstStartLines = useMemo(
    () => new Set(analysis.bursts.map((b) => b.line).filter((l): l is number => l !== undefined)),
    [analysis.bursts]
  );

  const filteredEvents = useMemo(() => {
    return analysis.events.filter((ev) => {
      if (stateFilter === 'ANOMALY') {
        return (
          ev.isDeadlineMiss ||
          ev.isReplyBlockedBurst ||
          (ev.state === 'SEND-BLOCKED' &&
            analysis.bursts.some(
              (b) =>
                b.state === 'SEND-BLOCKED' &&
                ev.hasExplicitTimestamp &&
                ev.timestampMs >= b.startMs &&
                ev.timestampMs <= b.endMs &&
                ev.process === b.process
            )) ||
          burstStartLines.has(ev.line)
        );
      }
      if (stateFilter === 'REPLY-BLOCKED') return ev.state === 'REPLY-BLOCKED';
      if (stateFilter === 'SEND-BLOCKED') return ev.state === 'SEND-BLOCKED';
      if (stateFilter === 'MUTEX') return ev.state === 'MUTEX' || ev.state === 'CONDVAR';
      return true;
    });
  }, [analysis.events, analysis.bursts, burstStartLines, stateFilter]);

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'ALL') return analysis.findings;
    return analysis.findings.filter((f) => f.severity === severityFilter);
  }, [analysis.findings, severityFilter]);

  const handleFileUpload = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;

    const sizeErr = validateTraceUploadFile(file.name, file.size);
    if (sizeErr) {
      setUploadError(sizeErr);
      return;
    }

    const text = await file.text();
    const lineErr = validateTraceTextSize(text);
    if (lineErr) {
      setUploadError(lineErr);
      return;
    }

    setUploadError(null);
    setUploadedFileName(file.name);
    onChangeLogText(text);
  };

  const handleDownloadNormalized = () => {
    const blob = new Blob([analysis.normalizedLogs], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `timeguard-normalized-${exportSlug}.log`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleExportReportJson = () => {
    const payload = buildTraceReportJsonPayload(analysis, exportSlug);
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `timeguard-trace-report-${exportSlug}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  // Chart Geometry (explicit-timestamp valid-latency events, sorted chronologically)
  const chart = useMemo(() => computeTraceChartGeometry(analysis), [analysis]);

  const { metrics } = analysis;
  const { critical, warning, info, total } = analysis.counts;
  const deadlineMsFormatted =
    metrics.deadlineThresholdUs >= 10
      ? (metrics.deadlineThresholdUs / 1000).toFixed(2)
      : (metrics.deadlineThresholdUs / 1000).toFixed(4);

  const visibleEvents = filteredEvents.slice(0, MAX_RENDERED_EVENTS);
  const visibleDiff = analysis.normalizationDiff.slice(0, MAX_RENDERED_DIFF_LINES);

  const buildAdvisorQuestion = () => {
    if (analysis.detectedFormat === 'native_kev_binary') {
      return 'Explain why binary .kev captures require QNX SDP 8.0 traceprinter decoding and how to export normalized timing records safely.';
    }
    if (analysis.findings.length === 0) {
      return 'Review this nominal QNX-PULSE trace stream and explain what still remains unverified until target hardware tracelogger profiling.';
    }
    const rules = Array.from(new Set(analysis.findings.map((f) => f.ruleId))).join(', ');
    return `Diagnose the root cause and target QNX SDP 8.0 remediation steps for detected findings (${rules}) with P99=${(metrics.p99Us / 1000).toFixed(2)}ms vs ${deadlineMsFormatted}ms deadline.`;
  };

  return (
    <div className="space-y-6">
      {/* Header & Presets */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div>
          <h2 className="text-xl font-semibold text-slate-100 tracking-tight">
            03. TIMEGUARD Trace & Log Anomaly Analyzer
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Host statistical analyzer for structured <code className="text-slate-300">QNX-PULSE</code> text logs (Nearest-Rank P50/P95/P99, defined jitter, timestamp integrity, and isolated spike vs. burst classification).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {TRACE_PRESETS.map((preset) => {
            const active = selectedPresetId === preset.id && !uploadedFileName;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  setUploadedFileName(null);
                  setUploadError(null);
                  onSelectPreset(preset.id);
                }}
                className={`px-3 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-[#00D4FF]/15 text-[#00D4FF] border-[#00D4FF]/50'
                    : 'bg-[#0D141F] text-slate-300 border-slate-800 hover:border-slate-700 hover:text-slate-100'
                }`}
              >
                {preset.name}
              </button>
            );
          })}

          <label className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0D141F] text-slate-200 border border-slate-700 rounded-md hover:border-[#00D4FF] transition-colors cursor-pointer whitespace-nowrap shrink-0">
            <Upload className="w-3.5 h-3.5 text-[#00D4FF]" />
            <span>Upload .log</span>
            <input
              type="file"
              accept=".log,.txt,.kev"
              onChange={handleFileUpload}
              className="sr-only"
            />
          </label>

          <button
            type="button"
            onClick={handleExportReportJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#00D4FF] text-[#060A0F] rounded-md hover:bg-[#33DDFF] transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {/* Upload Guard Error Banner */}
      {uploadError && (
        <div
          role="alert"
          className="flex items-start justify-between gap-3 px-4 py-3 bg-[#EF4444]/10 border border-[#EF4444]/40 rounded-lg text-xs text-[#FCA5A5]"
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0 mt-0.5" />
            <span>{uploadError}</span>
          </div>
          <button
            type="button"
            onClick={() => setUploadError(null)}
            aria-label="Dismiss upload error"
            className="text-slate-400 hover:text-slate-100 cursor-pointer shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Format Provenance & Mathematical Definition Banner */}
      <div className="flex items-start gap-3 px-4 py-3 bg-[#0D141F] border border-slate-800/90 rounded-lg text-xs text-slate-300">
        <Info className="w-4 h-4 text-[#00D4FF] shrink-0 mt-0.5" />
        <div className="space-y-1 leading-relaxed">
          <p>
            <strong className="text-slate-100">Input Format Provenance:</strong>{' '}
            <span className="font-mono text-[#00D4FF]">{analysis.formatLabel}</span>
            {' · '}
            <span className="text-slate-400">
              Host statistical analysis only (does not execute or decode binary <code className="text-slate-300">.kev</code> captures directly; convert binary traces via <code className="text-slate-300">traceprinter</code> on QNX SDP 8.0).
            </span>
          </p>
          <p className="text-slate-400">
            <strong className="text-slate-200">Statistical Definitions &amp; Scope:</strong>{' '}
            {metrics.percentileMethod} {metrics.jitterDefinition} Measured target WCET, hardware timing verification, HIL, QNX Neutrino execution, QEMU boot, and <code className="text-slate-300">qcc</code> compilation are <strong className="text-slate-200">NOT VERIFIED</strong> (no ISO 26262 certification claimed).
          </p>
        </div>
      </div>

      {/* Percentile & Jitter KPI Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">P50 Median (NR)</p>
          <p className="text-lg font-mono font-semibold text-slate-100 mt-1 tabular-nums">
            {(metrics.p50Us / 1000).toFixed(2)} ms
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">{metrics.p50Us} us</p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">P95 Tail (NR)</p>
          <p
            className={`text-lg font-mono font-semibold mt-1 tabular-nums ${
              metrics.p95Us > metrics.deadlineThresholdUs ? 'text-[#F59E0B]' : 'text-slate-100'
            }`}
          >
            {(metrics.p95Us / 1000).toFixed(2)} ms
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">{metrics.p95Us} us</p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">P99 Tail (NR)</p>
          <p
            className={`text-lg font-mono font-semibold mt-1 tabular-nums ${
              metrics.p99Us > metrics.deadlineThresholdUs ? 'text-[#EF4444]' : 'text-[#10B981]'
            }`}
          >
            {(metrics.p99Us / 1000).toFixed(2)} ms
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">{metrics.p99Us} us</p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">Peak / Mean Latency</p>
          <p className="text-lg font-mono font-semibold text-slate-100 mt-1 tabular-nums">
            {(metrics.maxUs / 1000).toFixed(2)} ms
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
            min {metrics.minUs} · mean {metrics.meanUs} us
          </p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">Tail Jitter (P99 - P50)</p>
          <p
            className={`text-lg font-mono font-semibold mt-1 tabular-nums ${
              metrics.jitterUs > metrics.deadlineThresholdUs ? 'text-[#F59E0B]' : 'text-[#00D4FF]'
            }`}
          >
            {(metrics.jitterUs / 1000).toFixed(2)} ms
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
            {metrics.sampleCount} valid · seq {metrics.sequentialJitterUs} us
          </p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">Miss / Burst / Spike</p>
          <p className="text-lg font-mono font-semibold mt-1 tabular-nums">
            <span className={metrics.deadlineMissCount > 0 ? 'text-[#EF4444]' : 'text-[#10B981]'}>
              {metrics.deadlineMissCount}
            </span>
            <span className="text-slate-600 mx-1">/</span>
            <span className={metrics.sustainedBurstCount > 0 ? 'text-[#EF4444]' : 'text-slate-300'}>
              {metrics.sustainedBurstCount}B
            </span>
            <span className="text-slate-600 mx-1">/</span>
            <span className={metrics.isolatedSpikeCount > 0 ? 'text-[#F59E0B]' : 'text-slate-300'}>
              {metrics.isolatedSpikeCount}S
            </span>
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
            {metrics.replyBlockedCount} REPLY · {metrics.sendBlockedCount} SEND-BLK · {metrics.malformedCount} bad
          </p>
        </div>
      </div>

      {/* Latency & Jitter Anomaly Timeline Chart */}
      <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-4 px-4 py-3 border-b border-slate-800/80">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Latency & Jitter Anomaly Timeline
            </h3>
            <p className="text-xs text-slate-400">
              Shaded crimson/orange spans mark <code className="text-slate-300">REPLY-BLOCKED</code> / <code className="text-slate-300">SEND-BLOCKED</code> bursts; dashed horizontal threshold marks configured deadline budget.
              {metrics.missingTimestampCount > 0 && (
                <span className="text-[#F59E0B] ml-1.5">
                  ({metrics.missingTimestampCount} missing-timestamp record{metrics.missingTimestampCount > 1 ? 's' : ''} excluded from timeline)
                </span>
              )}
            </p>
          </div>

          <div className="flex items-center gap-3">
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <span>Deadline (ms):</span>
              <input
                type="number"
                step="any"
                min="0.001"
                max="1000"
                value={deadlineMs}
                onChange={(e) => {
                  const val = parseFloat(e.target.value);
                  if (Number.isFinite(val) && val > 0 && Math.round(val * 1_000_000) >= 1) {
                    onChangeDeadlineMs(val);
                  }
                }}
                className="w-24 px-2.5 py-1 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 tabular-nums focus:outline-none focus:border-[#00D4FF]"
              />
            </label>
          </div>
        </div>

        <div className="p-4 bg-[#060A0F] overflow-x-auto">
          {chart.points.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-400">
              No valid timestamped latency samples parsed. Paste a structured QNX-PULSE trace stream below or select a preset.
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${chart.width} ${chart.height}`}
              className="w-full min-w-[640px] h-auto"
              role="img"
              aria-label="TIMEGUARD Latency and Jitter Anomaly Timeline"
            >
              {/* Horizontal Grid Lines */}
              {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
                const latVal = Math.round(chart.maxLat * ratio);
                const y = chart.toY(latVal);
                return (
                  <g key={ratio}>
                    <line
                      x1={chart.padL}
                      y1={y}
                      x2={chart.plotRight}
                      y2={y}
                      stroke="#162030"
                      strokeWidth="1"
                    />
                    <text
                      x={chart.padL - 8}
                      y={y + 3}
                      textAnchor="end"
                      fill="#64748B"
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {(latVal / 1000).toFixed(1)}ms
                    </text>
                  </g>
                );
              })}

              {/* Clamped Burst Highlight Bands */}
              {chart.burstBands.map((b) => (
                <rect
                  key={b.id}
                  x={b.x}
                  y={chart.padT}
                  width={b.width}
                  height={chart.plotH}
                  fill={b.state === 'SEND-BLOCKED' ? '#FB923C' : '#EF4444'}
                  fillOpacity="0.14"
                />
              ))}

              {/* Deadline Threshold Line */}
              <line
                x1={chart.padL}
                y1={chart.deadlineY}
                x2={chart.plotRight}
                y2={chart.deadlineY}
                stroke="#EF4444"
                strokeWidth="1.5"
                strokeDasharray="6 4"
              />
              <text
                x={chart.plotRight}
                y={chart.deadlineY - 6}
                textAnchor="end"
                fill="#EF4444"
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                Deadline {deadlineMsFormatted}ms
              </text>

              {/* Latency Polyline */}
              <polyline
                fill="none"
                stroke="#00D4FF"
                strokeWidth="1.8"
                points={chart.polyline}
              />

              {/* Sample Dots */}
              {chart.points.map(({ ev, x, y }) => {
                const isActive = activeHoveredEvent?.index === ev.index;
                const fill =
                  ev.state === 'REPLY-BLOCKED'
                    ? '#EF4444'
                    : ev.state === 'SEND-BLOCKED'
                    ? '#FB923C'
                    : ev.isDeadlineMiss
                    ? '#EF4444'
                    : ev.state === 'MUTEX' || ev.state === 'CONDVAR'
                    ? '#F59E0B'
                    : '#00D4FF';
                return (
                  <circle
                    key={ev.index}
                    cx={x}
                    cy={y}
                    r={isActive ? 6 : 4}
                    fill={fill}
                    stroke="#060A0F"
                    strokeWidth="1.5"
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredEvent(ev)}
                    onClick={() => setHoveredEvent(ev)}
                  />
                );
              })}

              {/* X-axis endpoints (honest labels without synthetic offset for identical timestamps) */}
              {chart.hasTimestampSpan ? (
                <>
                  <text
                    x={chart.padL}
                    y={chart.height - 8}
                    fill="#64748B"
                    fontSize="10"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {chart.minTs.toFixed(2)}ms
                  </text>
                  <text
                    x={chart.plotRight}
                    y={chart.height - 8}
                    textAnchor="end"
                    fill="#64748B"
                    fontSize="10"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {chart.maxTs.toFixed(2)}ms
                  </text>
                </>
              ) : (
                <text
                  x={chart.padL + chart.plotW / 2}
                  y={chart.height - 8}
                  textAnchor="middle"
                  fill="#64748B"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {chart.minTs.toFixed(2)}ms ({chart.pointCount === 1 ? 'single sample' : 'identical timestamps'})
                </text>
              )}
            </svg>
          )}
        </div>

        {/* Hovered Event Readout Bar */}
        <div className="px-4 py-2.5 border-t border-slate-800/80 bg-[#0D141F] text-xs font-mono text-slate-300 flex flex-wrap items-center justify-between gap-2">
          {activeHoveredEvent ? (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[#00D4FF] tabular-nums">{activeHoveredEvent.timestampLabel}</span>
                <span className="text-slate-600">·</span>
                <span>CPU{activeHoveredEvent.cpu}</span>
                <span className="text-slate-600">·</span>
                <span className="text-slate-100">{activeHoveredEvent.process}</span>
                <span className="text-slate-600">·</span>
                <span>Prio {activeHoveredEvent.priority}</span>
                <span className="text-slate-600">·</span>
                <span
                  className={
                    activeHoveredEvent.state === 'REPLY-BLOCKED'
                      ? 'text-[#EF4444]'
                      : activeHoveredEvent.state === 'SEND-BLOCKED'
                      ? 'text-[#FB923C]'
                      : activeHoveredEvent.state === 'MUTEX' || activeHoveredEvent.state === 'CONDVAR'
                      ? 'text-[#F59E0B]'
                      : 'text-[#10B981]'
                  }
                >
                  {activeHoveredEvent.state}
                </span>
                {activeHoveredEvent.target && (
                  <>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">target={activeHoveredEvent.target}</span>
                  </>
                )}
              </div>
              <span className="font-semibold text-slate-100 tabular-nums">
                lat={activeHoveredEvent.latencyUs} us ({(activeHoveredEvent.latencyUs / 1000).toFixed(2)} ms)
              </span>
            </>
          ) : (
            <span className="text-slate-500">
              Hover or click any sample node on the timeline to inspect thread state and target blocking.
            </span>
          )}
        </div>
      </div>

      {/* Bottom Split: Parsed Event Table + Raw Log / Diff / Remediation Examples + Findings */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 space-y-6">
          {/* Event Table */}
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-800/80">
              <h3 className="text-sm font-semibold text-slate-100">
                Captured Events ({filteredEvents.length})
              </h3>
              <div className="flex items-center gap-1 p-1 bg-[#060A0F] rounded border border-slate-800">
                {(['ALL', 'ANOMALY', 'REPLY-BLOCKED', 'SEND-BLOCKED', 'MUTEX'] as const).map((f) => (
                  <button
                    key={f}
                    type="button"
                    onClick={() => setStateFilter(f)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      stateFilter === f
                        ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {f === 'ALL' ? 'All' : f}
                  </button>
                ))}
              </div>
            </div>

            {filteredEvents.length > MAX_RENDERED_EVENTS && (
              <div className="px-4 py-2 bg-[#060A0F] border-b border-slate-800 text-[11px] text-[#F59E0B]">
                Displaying first {MAX_RENDERED_EVENTS.toLocaleString()} of {filteredEvents.length.toLocaleString()} captured events to keep browser scrolling responsive.
              </div>
            )}

            <div className="max-h-[360px] overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="sticky top-0 bg-[#0D141F] border-b border-slate-800 text-slate-400">
                  <tr>
                    <th className="py-2.5 px-3 font-medium">Time</th>
                    <th className="py-2.5 px-3 font-medium">Process</th>
                    <th className="py-2.5 px-3 font-medium">State</th>
                    <th className="py-2.5 px-3 font-medium">Target</th>
                    <th className="py-2.5 px-3 font-medium text-right">Prio</th>
                    <th className="py-2.5 px-3 font-medium text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {visibleEvents.map((ev) => (
                    <tr
                      key={ev.index}
                      onClick={() => setHoveredEvent(ev)}
                      className="hover:bg-slate-800/35 cursor-pointer"
                    >
                      <td className="py-2 px-3 text-slate-300 tabular-nums">{ev.timestampLabel}</td>
                      <td className="py-2 px-3 text-slate-100">{ev.process}</td>
                      <td
                        className={`py-2 px-3 font-medium ${
                          ev.state === 'REPLY-BLOCKED'
                            ? 'text-[#EF4444]'
                            : ev.state === 'SEND-BLOCKED'
                            ? 'text-[#FB923C]'
                            : ev.state === 'MUTEX' || ev.state === 'CONDVAR'
                            ? 'text-[#F59E0B]'
                            : 'text-[#10B981]'
                        }`}
                      >
                        {ev.state}
                      </td>
                      <td className="py-2 px-3 text-slate-400">{ev.target ?? '—'}</td>
                      <td className="py-2 px-3 text-right text-slate-300 tabular-nums">
                        {ev.priority}
                      </td>
                      <td
                        className={`py-2 px-3 text-right font-semibold tabular-nums ${
                          ev.isDeadlineMiss ? 'text-[#EF4444]' : 'text-slate-200'
                        }`}
                      >
                        {ev.hasValidLatency ? `${ev.latencyUs} us` : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Raw Log Stream / Normalized Diff / QNX Remediation Examples */}
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-slate-800/80">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060A0F] rounded-md border border-slate-800">
                <button
                  type="button"
                  onClick={() => setLogViewMode('raw')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    logViewMode === 'raw'
                      ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Raw Log Stream
                </button>
                <button
                  type="button"
                  onClick={() => setLogViewMode('diff')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    logViewMode === 'diff'
                      ? 'bg-[#F59E0B]/15 text-[#F59E0B]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Normalized Diff ({analysis.normalizationSummary.length})
                </button>
                <button
                  type="button"
                  onClick={() => setLogViewMode('examples')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    logViewMode === 'examples'
                      ? 'bg-[#10B981]/15 text-[#10B981]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  QNX Fix Examples ({analysis.remediationExamples.length})
                </button>
              </div>

              <button
                type="button"
                onClick={handleDownloadNormalized}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium bg-[#060A0F] text-slate-200 border border-slate-700 rounded hover:border-[#00D4FF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 text-[#00D4FF]" />
                Download Normalized .log
              </button>
            </div>

            {logViewMode === 'raw' ? (
              <textarea
                value={logText}
                onChange={(e) => {
                  setUploadError(null);
                  onChangeLogText(e.target.value);
                }}
                spellCheck={false}
                aria-label="Raw QNX trace log input"
                className="code-editor w-full h-56 p-4 bg-[#060A0F] text-xs leading-6 text-slate-200 focus:outline-none resize-y font-mono whitespace-pre overflow-x-auto"
              />
            ) : logViewMode === 'diff' ? (
              <div className="bg-[#060A0F]">
                <div className="px-4 py-2.5 bg-[#0D141F] border-b border-slate-800 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-slate-300">
                      {analysis.normalizationSummary.length > 0
                        ? `${analysis.normalizationSummary.length} log normalization step(s) (measured latencies unchanged)`
                        : 'Log timestamps and units are already canonical; no normalization edits needed.'}
                    </span>
                    {analysis.normalizationSummary.length > 0 && (
                      <button
                        type="button"
                        onClick={() => {
                          onChangeLogText(analysis.normalizedLogs);
                          setLogViewMode('raw');
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-[#10B981] text-[#060A0F] rounded hover:bg-[#34D399] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        Apply Normalized Log
                      </button>
                    )}
                  </div>
                  {analysis.normalizationSummary.length > 0 && (
                    <ul className="space-y-1 text-[11px] text-slate-400 border-t border-slate-800/70 pt-2">
                      {analysis.normalizationSummary.map((item, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className="text-[#10B981] font-mono shrink-0">[{idx + 1}]</span>
                          <span>{item}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {analysis.normalizationDiff.length > MAX_RENDERED_DIFF_LINES && (
                    <p className="text-[11px] text-[#F59E0B] border-t border-slate-800/70 pt-2">
                      Previewing first {MAX_RENDERED_DIFF_LINES.toLocaleString()} of {analysis.normalizationDiff.length.toLocaleString()} diff lines; use &ldquo;Download Normalized .log&rdquo; for the complete output.
                    </p>
                  )}
                </div>
                <div className="max-h-60 overflow-auto font-mono text-xs leading-6">
                  {visibleDiff.map((d, idx) => (
                    <div
                      key={idx}
                      className={`flex px-3 ${
                        d.type === 'removed'
                          ? 'bg-[#EF4444]/12 text-[#FCA5A5]'
                          : d.type === 'added'
                          ? 'bg-[#10B981]/12 text-[#6EE7B7]'
                          : 'text-slate-400'
                      }`}
                    >
                      <span className="w-8 shrink-0 text-right pr-2 select-none text-slate-600 tabular-nums">
                        {d.oldLine ?? ''}
                      </span>
                      <span className="w-8 shrink-0 text-right pr-2 select-none text-slate-600 tabular-nums">
                        {d.newLine ?? ''}
                      </span>
                      <span className="w-4 shrink-0 select-none font-semibold">
                        {d.type === 'removed' ? '-' : d.type === 'added' ? '+' : ' '}
                      </span>
                      <span className="whitespace-pre">{d.content}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : (
              <div className="p-4 bg-[#060A0F] space-y-4 max-h-72 overflow-auto">
                {analysis.remediationExamples.length === 0 ? (
                  <div className="flex items-center gap-2 text-xs text-[#10B981]">
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                    <span>No runtime trace remediation patterns triggered for the current input.</span>
                  </div>
                ) : (
                  analysis.remediationExamples.map((ex) => (
                    <div
                      key={ex.id}
                      className="border border-slate-800 rounded-md bg-[#0D141F] p-3 space-y-2"
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold text-slate-100">{ex.title}</span>
                        <span className="font-mono text-[#00D4FF]">{ex.ruleId}</span>
                      </div>
                      <p className="text-[11px] text-slate-400 leading-relaxed">{ex.explanation}</p>
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-[11px]">
                        <pre className="p-2.5 rounded bg-[#060A0F] border border-[#EF4444]/30 text-[#FCA5A5] overflow-x-auto">
                          {ex.beforeCode}
                        </pre>
                        <pre className="p-2.5 rounded bg-[#060A0F] border border-[#10B981]/30 text-[#6EE7B7] overflow-x-auto">
                          {ex.afterCode}
                        </pre>
                      </div>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </div>

        {/* Right: Findings */}
        <div className="xl:col-span-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              TIMEGUARD Trace Anomaly Findings ({total})
            </h3>
            <button
              type="button"
              onClick={() => onAskAdvisor(buildAdvisorQuestion())}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-[#00D4FF] hover:underline cursor-pointer"
            >
              <Wand2 className="w-3.5 h-3.5" />
              Ask Gemini Advisor
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D141F] border border-slate-800/90 rounded-md w-fit">
            {(
              [
                { id: 'ALL', label: `All (${total})` },
                { id: 'CRITICAL', label: `Critical (${critical})` },
                { id: 'WARNING', label: `Warning (${warning})` },
                { id: 'INFO', label: `Info (${info})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSeverityFilter(tab.id)}
                className={`px-2.5 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer tabular-nums ${
                  severityFilter === tab.id
                    ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <FindingsList
            findings={filteredFindings}
            emptyMessage={
              severityFilter === 'ALL'
                ? 'Latency percentiles and IPC blocking states remain within the configured deadline budget.'
                : `No ${severityFilter} findings in this trace stream.`
            }
          />
        </div>
      </div>
    </div>
  );
}
