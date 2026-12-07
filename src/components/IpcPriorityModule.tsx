import { useMemo, useState } from 'react';
import { AlertOctagon, ArrowRight, CheckCircle2, Info, RefreshCw, ShieldCheck, Wand2 } from 'lucide-react';
import { IPC_PRESETS } from '../data/presets';
import {
  DiagnosticCounts,
  DiagnosticFinding,
  DiagnosticSeverity,
  IpcAnalysisResult,
  IpcEdge,
  IpcThreadNode,
} from '../types/qnx';
import { FindingsList } from './FindingsList';

interface IpcPriorityModuleProps {
  code: string;
  onChangeCode: (next: string) => void;
  selectedPresetId: string;
  onSelectPreset: (presetId: string) => void;
  analysis: IpcAnalysisResult;
  onAskAdvisor: (question: string) => void;
}

interface AppliedIpcBaseline {
  appliedCode: string;
  sourceCounts: DiagnosticCounts;
  sourceFindings: DiagnosticFinding[];
}

function computeResolvedIpcFindings(
  sourceFindings: DiagnosticFinding[],
  remainingFindings: DiagnosticFinding[]
): DiagnosticFinding[] {
  const remainingBucket = new Map<string, number>();
  for (const f of remainingFindings) {
    const key = `${f.ruleId}::${f.title}`;
    remainingBucket.set(key, (remainingBucket.get(key) ?? 0) + 1);
  }
  const resolved: DiagnosticFinding[] = [];
  for (const f of sourceFindings) {
    const key = `${f.ruleId}::${f.title}`;
    const count = remainingBucket.get(key) ?? 0;
    if (count > 0) {
      remainingBucket.set(key, count - 1);
    } else {
      resolved.push(f);
    }
  }
  return resolved;
}

export function IpcPriorityModule({
  code,
  onChangeCode,
  selectedPresetId,
  onSelectPreset,
  analysis,
  onAskAdvisor,
}: IpcPriorityModuleProps) {
  const [selectedThreadId, setSelectedThreadId] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);
  const [remediatedHighlightedLine, setRemediatedHighlightedLine] = useState<number | null>(null);
  const [viewMode, setViewMode] = useState<'editor' | 'diff' | 'remediated'>('editor');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | DiagnosticSeverity>('ALL');
  const [remediationBaseline, setRemediationBaseline] = useState<AppliedIpcBaseline | null>(null);

  const activeBaseline =
    remediationBaseline && remediationBaseline.appliedCode === code ? remediationBaseline : null;

  const isRemediatedPreview = viewMode === 'remediated' && Boolean(analysis.remediatedMetrics);
  const rem = analysis.remediatedMetrics;

  const displayedThreads = isRemediatedPreview && rem ? rem.threads : analysis.threads;
  const displayedEdges = isRemediatedPreview && rem ? rem.edges : analysis.edges;
  const displayedFindings = isRemediatedPreview && rem ? rem.findings : analysis.findings;
  const displayedCounts = isRemediatedPreview && rem ? rem.counts : analysis.counts;
  const displayedPrimitives =
    isRemediatedPreview && rem ? rem.detectedPrimitives : analysis.detectedPrimitives;

  const comparisonSourceCounts = isRemediatedPreview
    ? analysis.counts
    : activeBaseline
    ? activeBaseline.sourceCounts
    : null;

  const resolvedSourceFindings = useMemo(() => {
    if (isRemediatedPreview && rem) {
      return computeResolvedIpcFindings(analysis.findings, rem.findings);
    }
    if (activeBaseline) {
      return computeResolvedIpcFindings(activeBaseline.sourceFindings, analysis.findings);
    }
    return [];
  }, [isRemediatedPreview, rem, activeBaseline, analysis.findings]);

  const selectedThread: IpcThreadNode | undefined = useMemo(
    () => displayedThreads.find((t) => t.id === selectedThreadId) ?? displayedThreads[0],
    [displayedThreads, selectedThreadId]
  );

  const selectedEdge: IpcEdge | undefined = useMemo(
    () => displayedEdges.find((e) => e.id === selectedEdgeId),
    [displayedEdges, selectedEdgeId]
  );

  // Compute SVG layout coordinates for the Thread Priority & IPC Dependency Map
  const svgLayout = useMemo(() => {
    const width = 680;
    const height = Math.max(360, displayedThreads.length * 88 + 60);
    const padTop = 36;
    const usableH = height - 72;

    const nodes = displayedThreads.map((t, idx) => {
      // Position vertically by priority (255 top -> 1 bottom), spaced cleanly to prevent overlap
      const prioRatio = 1 - (t.basePriority - 1) / 254;
      const idealY = padTop + prioRatio * usableH;
      const laneY =
        displayedThreads.length > 1
          ? padTop + (idx / (displayedThreads.length - 1)) * usableH
          : padTop + usableH / 2;
      const y = Math.round(idealY * 0.45 + laneY * 0.55);
      // Stagger X slightly across columns for clear IPC routing curves
      const colOffset = idx % 2 === 0 ? 110 : 350;
      return {
        ...t,
        x: colOffset,
        y,
        w: 220,
        h: 64,
      };
    });

    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    return { width, height, nodes, nodeMap };
  }, [displayedThreads]);

  const {
    critical: criticalCount,
    warning: warningCount,
    info: infoCount,
    total: totalFindings,
  } = displayedCounts;

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'ALL') return displayedFindings;
    return displayedFindings.filter((f) => f.severity === severityFilter);
  }, [displayedFindings, severityFilter]);

  const handleApplyRemediated = () => {
    setRemediationBaseline({
      appliedCode: analysis.remediatedCode,
      sourceCounts: analysis.counts,
      sourceFindings: analysis.findings,
    });
    setHighlightedLine(null);
    setRemediatedHighlightedLine(null);
    onChangeCode(analysis.remediatedCode);
    setViewMode('editor');
  };

  return (
    <div className="space-y-6">
      {/* Header & Presets */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div>
          <h2 className="text-xl font-semibold text-slate-100 tracking-tight">
            02. Real-Time IPC & Thread Priority Visualizer (1–255)
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Models QNX Neutrino native priority inheritance during synchronous <code className="text-slate-300">MsgSend()</code> and detects unbounded timeouts, non-inheriting mutexes, and missing <code className="text-slate-300">MsgReply()</code> paths.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {IPC_PRESETS.map((preset) => {
            const active = selectedPresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => {
                  onSelectPreset(preset.id);
                  setSelectedThreadId(null);
                  setSelectedEdgeId(null);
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
        </div>
      </div>

      {/* QNX Priority Inheritance Semantics Notice */}
      <div className="flex items-start gap-3 px-4 py-3 bg-[#0D141F] border border-slate-800/90 rounded-lg text-xs text-slate-300">
        <Info className="w-4 h-4 text-[#00D4FF] shrink-0 mt-0.5" />
        <p className="leading-relaxed">
          <strong className="text-slate-100">QNX Neutrino Priority Inheritance Semantics:</strong>{' '}
          Unless <code className="text-[#00D4FF]">_NTO_CHF_FIXED_PRIORITY</code> is passed to{' '}
          <code className="text-slate-200">ChannelCreate()</code>, synchronous{' '}
          <code className="text-slate-200">MsgSend()</code> automatically propagates priority transitively through nested server chains. Real hazards occur when one-shot{' '}
          <code className="text-slate-200">TimerTimeout()</code> is omitted (leaving{' '}
          <code className="text-slate-200">SEND-blocked</code> queue wait or{' '}
          <code className="text-slate-200">REPLY-blocked</code> server wait unbounded), non-inheriting mutexes/condvars break the PI chain, or high-priority RT loops block on slow I/O servers.
        </p>
      </div>

      {/* Main Split: Dependency Map + C/C++ Editor */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Interactive Dependency Map */}
        <div className="xl:col-span-7 space-y-4">
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-slate-800/80">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Thread Priority & IPC Dependency Map
                </h3>
                <p className="text-xs text-slate-400">
                  Click any thread node or IPC arrow to inspect priority-inheritance propagation and blocking bounds.
                </p>
              </div>
              <div className="flex items-center gap-3 text-xs text-slate-400 font-mono tabular-nums">
                <span>{displayedThreads.length} Threads</span>
                <span aria-hidden="true">·</span>
                <span>{displayedEdges.length} IPC Paths</span>
                <span aria-hidden="true">·</span>
                <span className={criticalCount > 0 ? 'text-[#EF4444]' : 'text-[#10B981]'}>
                  {criticalCount} Crit / {warningCount} Warn / {infoCount} Info ({totalFindings} Total)
                </span>
              </div>
            </div>

            <div className="p-4 bg-[#060A0F] overflow-x-auto">
              <svg
                viewBox={`0 0 ${svgLayout.width} ${svgLayout.height}`}
                className="w-full min-w-[540px] h-auto select-none"
                role="img"
                aria-label="QNX Neutrino Thread Priority and IPC Dependency Graph"
              >
                <defs>
                  <marker
                    id="arrow-cyan"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#00D4FF" />
                  </marker>
                  <marker
                    id="arrow-crimson"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#EF4444" />
                  </marker>
                  <marker
                    id="arrow-emerald"
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#10B981" />
                  </marker>
                </defs>

                {/* Priority Scale Axis */}
                <line x1="46" y1="24" x2="46" y2={svgLayout.height - 24} stroke="#1E293B" strokeWidth="1" />
                <text x="10" y="34" fill="#64748B" fontSize="10" fontFamily="JetBrains Mono, monospace">
                  P255
                </text>
                <text
                  x="10"
                  y={Math.round(svgLayout.height / 2)}
                  fill="#64748B"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  P128
                </text>
                <text
                  x="16"
                  y={svgLayout.height - 24}
                  fill="#64748B"
                  fontSize="10"
                  fontFamily="JetBrains Mono, monospace"
                >
                  P1
                </text>

                {/* Edges */}
                {displayedEdges.map((edge, idx) => {
                  const from = svgLayout.nodeMap.get(edge.fromId);
                  const to = svgLayout.nodeMap.get(edge.toId);
                  if (!from || !to) return null;

                  const startX = from.x + from.w / 2;
                  const startY = from.y + from.h;
                  const endX = to.x + to.w / 2;
                  const endY = to.y;

                  const curveOffset = (idx % 2 === 0 ? 1 : -1) * 48;
                  const midX = (startX + endX) / 2 + curveOffset;
                  const midY = (startY + endY) / 2;

                  const isSelected = selectedEdgeId === edge.id;
                  const color = edge.isBottleneck
                    ? '#EF4444'
                    : edge.mechanism === 'MsgSendPulse'
                    ? '#10B981'
                    : '#00D4FF';
                  const marker = edge.isBottleneck
                    ? 'url(#arrow-crimson)'
                    : edge.mechanism === 'MsgSendPulse'
                    ? 'url(#arrow-emerald)'
                    : 'url(#arrow-cyan)';

                  const labelText =
                    edge.mechanism === 'MsgSendPulse'
                      ? 'MsgSendPulse (Async)'
                      : edge.inheritsPriority && edge.inheritedPriority
                      ? `${edge.mechanism} · PI → P${edge.inheritedPriority}`
                      : `${edge.mechanism} · NO PI`;

                  return (
                    <g
                      key={edge.id}
                      onClick={() => setSelectedEdgeId(edge.id)}
                      className="cursor-pointer"
                    >
                      <path
                        d={`M ${startX} ${startY} Q ${midX} ${midY} ${endX} ${endY - 4}`}
                        fill="none"
                        stroke={color}
                        strokeWidth={isSelected ? 3 : 2}
                        strokeDasharray={edge.mechanism === 'MsgSendPulse' ? '5 4' : undefined}
                        markerEnd={marker}
                        opacity={isSelected ? 1 : 0.85}
                      />
                      <rect
                        x={midX - 72}
                        y={midY - 10}
                        width="144"
                        height="20"
                        rx="4"
                        fill="#0D141F"
                        stroke={color}
                        strokeOpacity="0.45"
                      />
                      <text
                        x={midX}
                        y={midY + 3}
                        textAnchor="middle"
                        fill={color}
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {labelText}
                      </text>
                    </g>
                  );
                })}

                {/* Thread Nodes */}
                {svgLayout.nodes.map((node) => {
                  const isSelected = selectedThread?.id === node.id;
                  const hasHazard =
                    node.mutexIssues.length > 0 ||
                    node.channelFlags.includes('_NTO_CHF_FIXED_PRIORITY') ||
                    displayedEdges.some((e) => e.fromId === node.id && e.isBottleneck);

                  const borderStroke = isSelected
                    ? '#00D4FF'
                    : hasHazard
                    ? '#EF4444'
                    : '#334155';

                  const prioElevated = node.effectivePriority > node.basePriority;

                  return (
                    <g
                      key={node.id}
                      onClick={() => {
                        setSelectedThreadId(node.id);
                        setSelectedEdgeId(null);
                      }}
                      className="cursor-pointer"
                    >
                      <rect
                        x={node.x}
                        y={node.y}
                        width={node.w}
                        height={node.h}
                        rx="6"
                        fill="#0D141F"
                        stroke={borderStroke}
                        strokeWidth={isSelected ? 2 : 1.2}
                      />
                      <text
                        x={node.x + 12}
                        y={node.y + 22}
                        fill="#F1F5F9"
                        fontSize="12"
                        fontWeight="600"
                        fontFamily="Manrope, sans-serif"
                      >
                        {node.name}
                      </text>
                      <text
                        x={node.x + 12}
                        y={node.y + 42}
                        fill="#94A3B8"
                        fontSize="10.5"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        Prio {node.basePriority}
                        {prioElevated ? ` → PI ${node.effectivePriority}` : ''} · {node.policy}
                      </text>
                      <text
                        x={node.x + node.w - 12}
                        y={node.y + 22}
                        textAnchor="end"
                        fill={hasHazard ? '#EF4444' : '#10B981'}
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {hasHazard ? 'HAZARD' : node.role.toUpperCase()}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Selected Node / Edge Inspection Strip */}
            {(selectedEdge || selectedThread) && (
              <div className="px-4 py-3 border-t border-slate-800/80 bg-[#0D141F] text-xs">
                {selectedEdge ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-slate-200">
                      <span className="font-mono font-semibold text-[#00D4FF]">
                        {selectedEdge.fromId}
                      </span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
                      <span className="font-mono font-semibold text-[#00D4FF]">
                        {selectedEdge.toId}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono">{selectedEdge.mechanism}</span>
                      <span className="text-slate-600">·</span>
                      <span
                        className={
                          selectedEdge.hasTimeout ? 'text-[#10B981]' : 'text-[#EF4444]'
                        }
                      >
                        {selectedEdge.hasTimeout ? 'Bounded Timeout' : 'Unbounded Wait'}
                      </span>
                    </div>
                    {selectedEdge.reason && (
                      <span className="text-[#EF4444] font-medium">{selectedEdge.reason}</span>
                    )}
                  </div>
                ) : selectedThread ? (
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-slate-200">
                      <span className="font-semibold">{selectedThread.name}</span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono tabular-nums">
                        Base Prio {selectedThread.basePriority}
                        {selectedThread.effectivePriority > selectedThread.basePriority
                          ? ` / Effective PI Prio ${selectedThread.effectivePriority}`
                          : ''}
                      </span>
                      <span className="text-slate-600">·</span>
                      <span className="font-mono text-slate-400">{selectedThread.policy}</span>
                      {selectedThread.usesTimeout ? (
                        <span className="inline-flex items-center gap-1 text-[#10B981]">
                          <CheckCircle2 className="w-3.5 h-3.5" /> TimerTimeout Armed
                        </span>
                      ) : selectedThread.role !== 'server' ? (
                        <span className="inline-flex items-center gap-1 text-[#F59E0B]">
                          <AlertOctagon className="w-3.5 h-3.5" /> No TimerTimeout
                        </span>
                      ) : null}
                      {selectedThread.channelFlags.length > 0 && (
                        <>
                          <span className="text-slate-600">·</span>
                          <span
                            className={`font-mono ${
                              selectedThread.channelFlags.includes('_NTO_CHF_FIXED_PRIORITY')
                                ? 'text-[#EF4444]'
                                : 'text-slate-400'
                            }`}
                          >
                            {selectedThread.channelFlags.join(', ')}
                          </span>
                        </>
                      )}
                    </div>
                    {selectedThread.mutexIssues.length > 0 && (
                      <span className="text-[#EF4444]">
                        {selectedThread.mutexIssues.join('; ')}
                      </span>
                    )}
                  </div>
                ) : null}
              </div>
            )}
          </div>

          {/* Diagnostic Findings */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                {isRemediatedPreview
                  ? `Remaining Findings in Remediated C/C++ (${totalFindings})`
                  : activeBaseline
                  ? `Remaining Findings in Applied C/C++ (${totalFindings})`
                  : `TIMEGUARD IPC & Scheduling Findings (${totalFindings})`}
              </h3>
              <button
                type="button"
                onClick={() =>
                  onAskAdvisor(
                    'Analyze this QNX Neutrino IPC code for transitive priority inheritance, SEND/REPLY-blocked TimerTimeout bounds, PTHREAD_PRIO_INHERIT mutexes, and MsgReceive rcvid handling.'
                  )
                }
                className="inline-flex items-center gap-1.5 text-xs font-medium text-[#00D4FF] hover:underline cursor-pointer"
              >
                <Wand2 className="w-3.5 h-3.5" />
                Ask Gemini Advisor
              </button>
            </div>

            {comparisonSourceCounts && (
              <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-3 space-y-2 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono tabular-nums">
                  <span className="text-slate-400">
                    Original Source: <strong className="text-slate-200">{comparisonSourceCounts.total}</strong> ({comparisonSourceCounts.critical}C/{comparisonSourceCounts.warning}W/{comparisonSourceCounts.info}I)
                  </span>
                  <span className="text-[#10B981]">
                    Resolved: <strong>{resolvedSourceFindings.length}</strong>
                  </span>
                  <span className="text-[#00D4FF]">
                    Remaining: <strong>{totalFindings}</strong> ({criticalCount}C/{warningCount}W/{infoCount}I)
                  </span>
                </div>
                {resolvedSourceFindings.length > 0 && (
                  <details className="text-[11px] text-slate-400 border-t border-slate-800/70 pt-2">
                    <summary className="cursor-pointer text-slate-300 hover:text-slate-100 select-none">
                      View {resolvedSourceFindings.length} resolved original source findings (not active in remediated C/C++)
                    </summary>
                    <ul className="mt-2 space-y-1 max-h-40 overflow-y-auto pr-1">
                      {resolvedSourceFindings.map((f, idx) => (
                        <li key={`${f.id}-${idx}`} className="flex items-start gap-2">
                          <span className="font-mono text-[#10B981] shrink-0">[RESOLVED]</span>
                          <span>
                            <span className="font-mono text-slate-300">{f.ruleId}</span>: {f.title}
                            {f.line ? ` (source line ${f.line})` : ''}
                          </span>
                        </li>
                      ))}
                    </ul>
                  </details>
                )}
                <p className="text-[11px] text-[#F59E0B] border-t border-slate-800/70 pt-2">
                  Verification notice: QNX SDP 8.0 target compilation (<code className="text-slate-200">qcc</code>), Neutrino runtime behavior, and hardware/HIL timing remain <strong>NOT VERIFIED</strong>.
                </p>
              </div>
            )}

            <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0D141F] border border-slate-800/90 rounded-md w-fit">
              {(
                [
                  { id: 'ALL', label: `All (${totalFindings})` },
                  { id: 'CRITICAL', label: `Critical (${criticalCount})` },
                  { id: 'WARNING', label: `Warning (${warningCount})` },
                  { id: 'INFO', label: `Info (${infoCount})` },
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
                  ? comparisonSourceCounts
                    ? 'No unresolved static findings remain in the remediated C/C++ (QNX SDP 8.0 qcc compilation, Neutrino runtime behavior, and HIL timing remain NOT VERIFIED).'
                    : 'All MsgSend() calls are bounded with TimerTimeout() and priority inheritance chains are intact.'
                  : `No ${severityFilter} findings in this IPC source.`
              }
              onSelectLine={(line) => {
                if (isRemediatedPreview) {
                  setRemediatedHighlightedLine(line);
                } else {
                  setViewMode('editor');
                  setHighlightedLine(line);
                }
              }}
            />
          </div>
        </div>

        {/* Right: Monospace C/C++ Editor / Diff / Remediated Example + Primitive Matrix */}
        <div className="xl:col-span-5 space-y-6">
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-slate-800/80">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060A0F] rounded-md border border-slate-800">
                <button
                  type="button"
                  onClick={() => setViewMode('editor')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    viewMode === 'editor'
                      ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  C/C++ Source
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('diff')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    viewMode === 'diff'
                      ? 'bg-[#F59E0B]/15 text-[#F59E0B]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Before/After Diff ({analysis.remediationSummary.length})
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('remediated')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    viewMode === 'remediated'
                      ? 'bg-[#10B981]/15 text-[#10B981]'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Remediated C/C++
                </button>
              </div>
              {viewMode === 'editor' && highlightedLine !== null && (
                <button
                  type="button"
                  onClick={() => setHighlightedLine(null)}
                  className="text-xs font-mono text-[#00D4FF] hover:underline cursor-pointer"
                >
                  Line {highlightedLine} (Clear)
                </button>
              )}
              {viewMode === 'remediated' && remediatedHighlightedLine !== null && (
                <button
                  type="button"
                  onClick={() => setRemediatedHighlightedLine(null)}
                  className="text-xs font-mono text-[#00D4FF] hover:underline cursor-pointer"
                >
                  Line {remediatedHighlightedLine} (Clear)
                </button>
              )}
            </div>

            {viewMode === 'editor' ? (
              <div className="flex max-h-[480px] overflow-auto bg-[#060A0F]">
                <div
                  aria-hidden="true"
                  className="py-4 px-3 text-right font-mono text-xs leading-6 text-slate-600 select-none border-r border-slate-800/80 bg-[#080D14] tabular-nums"
                >
                  {code.split(/\r?\n/).map((_, idx) => (
                    <div
                      key={idx}
                      className={
                        highlightedLine === idx + 1 ? 'text-[#00D4FF] font-semibold' : undefined
                      }
                    >
                      {idx + 1}
                    </div>
                  ))}
                </div>
                <textarea
                  value={code}
                  onChange={(e) => onChangeCode(e.target.value)}
                  spellCheck={false}
                  aria-label="QNX Neutrino C/C++ IPC Code Editor"
                  className="code-editor w-full min-h-[460px] p-4 bg-transparent text-xs leading-6 text-slate-200 focus:outline-none resize-none font-mono whitespace-pre overflow-x-auto"
                />
              </div>
            ) : viewMode === 'diff' ? (
              <div className="bg-[#060A0F]">
                <div className="px-4 py-2.5 bg-[#0D141F] border-b border-slate-800 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-xs text-slate-300">
                      {analysis.remediationSummary.length > 0
                        ? `${analysis.remediationSummary.length} static QNX IPC changes proposed (target qcc compilation & HIL timing NOT VERIFIED)`
                        : 'No IPC code remediation edits required.'}
                    </span>
                    {analysis.remediationSummary.length > 0 && (
                      <button
                        type="button"
                        onClick={handleApplyRemediated}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-[#10B981] text-[#060A0F] rounded hover:bg-[#34D399] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                      >
                        <RefreshCw className="w-3.5 h-3.5" />
                        Apply to Editor
                      </button>
                    )}
                  </div>
                  {analysis.remediationSummary.length > 0 && (
                    <ul className="space-y-1 text-[11px] text-slate-400 border-t border-slate-800/70 pt-2">
                      {analysis.remediationSummary.map((item, idx) => (
                        <li key={idx} className="flex items-start gap-2">
                          <span className="text-[#10B981] font-mono shrink-0">[{idx + 1}]</span>
                          <span>{item}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="max-h-[440px] overflow-auto font-mono text-xs leading-6">
                  {analysis.remediationDiff.map((d, idx) => (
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
              <div className="bg-[#060A0F]">
                <div
                  className={`flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 border-b ${
                    criticalCount > 0 || warningCount > 0
                      ? 'bg-[#F59E0B]/10 border-[#F59E0B]/25'
                      : 'bg-[#10B981]/10 border-[#10B981]/25'
                  }`}
                >
                  <div
                    className={`flex items-center gap-2 text-xs ${
                      criticalCount > 0 || warningCount > 0 ? 'text-[#F59E0B]' : 'text-[#10B981]'
                    }`}
                  >
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                    <span>
                      Static QNX IPC Remediation Preview ({criticalCount} Crit · {warningCount} Warn · {infoCount} Info remaining — target qcc compilation, runtime &amp; HIL timing NOT VERIFIED)
                    </span>
                  </div>
                  {analysis.remediationSummary.length > 0 && (
                    <button
                      type="button"
                      onClick={handleApplyRemediated}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-[#10B981] text-[#060A0F] rounded hover:bg-[#34D399] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Apply to Editor
                    </button>
                  )}
                </div>
                <div className="flex max-h-[440px] overflow-auto font-mono text-xs leading-6">
                  <div
                    aria-hidden="true"
                    className="py-4 px-3 text-right text-slate-600 select-none border-r border-slate-800/80 bg-[#080D14] tabular-nums"
                  >
                    {analysis.remediatedCode.split(/\r?\n/).map((_, idx) => (
                      <div
                        key={idx}
                        className={
                          remediatedHighlightedLine === idx + 1
                            ? 'text-[#00D4FF] font-semibold'
                            : undefined
                        }
                      >
                        {idx + 1}
                      </div>
                    ))}
                  </div>
                  <pre className="p-4 text-slate-200 whitespace-pre">
                    {analysis.remediatedCode}
                  </pre>
                </div>
              </div>
            )}
          </div>

          {/* Detected Neutrino Primitives Table */}
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                Detected Neutrino Kernel & POSIX Primitives{' '}
                <span className="text-xs font-mono text-[#00D4FF]">
                  ({isRemediatedPreview
                    ? 'From Remediated C/C++'
                    : activeBaseline
                    ? 'From Applied Remediated C/C++'
                    : 'From Source C/C++'})
                </span>
              </h3>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800/80 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Primitive</th>
                    <th className="py-2.5 px-4 font-medium text-right">Calls</th>
                    <th className="py-2.5 px-4 font-medium text-right">Lines</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {displayedPrimitives.map((p) => (
                    <tr key={p.primitive} className="hover:bg-slate-800/25">
                      <td className="py-2 px-4 text-slate-200">{p.primitive}</td>
                      <td className="py-2 px-4 text-right text-[#00D4FF] tabular-nums">
                        {p.count}
                      </td>
                      <td className="py-2 px-4 text-right text-slate-400 tabular-nums">
                        {p.lines.join(', ')}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
