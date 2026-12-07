import { useMemo, useState } from 'react';
import { Download, RefreshCw, ShieldCheck, Wand2 } from 'lucide-react';
import { IFS_PRESETS } from '../data/presets';
import {
  DiagnosticCounts,
  DiagnosticFinding,
  DiagnosticSeverity,
  IfsAnalysisResult,
} from '../types/qnx';
import { FindingsList } from './FindingsList';

interface IfsBuildfileModuleProps {
  buildText: string;
  onChangeBuildText: (next: string) => void;
  selectedPresetId: string;
  onSelectPreset: (presetId: string) => void;
  preferProductionKernel: boolean;
  onToggleProductionKernel: (val: boolean) => void;
  analysis: IfsAnalysisResult;
  onAskAdvisor: (question: string) => void;
}

interface AppliedRemediationBaseline {
  appliedText: string;
  sourceCounts: DiagnosticCounts;
  sourceFindings: DiagnosticFinding[];
}

function computeResolvedFindings(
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

export function IfsBuildfileModule({
  buildText,
  onChangeBuildText,
  selectedPresetId,
  onSelectPreset,
  preferProductionKernel,
  onToggleProductionKernel,
  analysis,
  onAskAdvisor,
}: IfsBuildfileModuleProps) {
  const [viewMode, setViewMode] = useState<'editor' | 'diff' | 'remediated'>('editor');
  const [highlightedLine, setHighlightedLine] = useState<number | null>(null);
  const [remediatedHighlightedLine, setRemediatedHighlightedLine] = useState<number | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'ALL' | DiagnosticSeverity>('ALL');
  const [remediationBaseline, setRemediationBaseline] =
    useState<AppliedRemediationBaseline | null>(null);

  const activeBaseline =
    remediationBaseline && remediationBaseline.appliedText === buildText
      ? remediationBaseline
      : null;

  const isRemediatedPreview = viewMode === 'remediated' && Boolean(analysis.remediatedMetrics);
  const rem = analysis.remediatedMetrics;

  const displayedArch = isRemediatedPreview && rem ? rem.arch : analysis.arch;
  const displayedKernelVariant =
    isRemediatedPreview && rem ? rem.kernelVariant : analysis.kernelVariant;
  const displayedHasSlogger2 = isRemediatedPreview && rem ? rem.hasSlogger2 : analysis.hasSlogger2;
  const displayedHasWaitforSlog2 =
    isRemediatedPreview && rem ? rem.hasWaitforSlog2 : analysis.hasWaitforSlog2;
  const displayedHasSlog2Dependency =
    isRemediatedPreview && rem ? rem.hasSlog2Dependency : analysis.hasSlog2Dependency;
  const displayedHasSecpol = isRemediatedPreview && rem ? rem.hasSecpol : analysis.hasSecpol;
  const displayedCompressed = isRemediatedPreview && rem ? rem.compressed : analysis.compressed;
  const displayedDirectivesCount =
    isRemediatedPreview && rem ? rem.directivesParsedCount : analysis.directivesParsed.length;

  const displayedCounts = isRemediatedPreview && rem ? rem.counts : analysis.counts;
  const displayedFindings = isRemediatedPreview && rem ? rem.findings : analysis.findings;
  const displayedFootprint =
    isRemediatedPreview && rem ? rem.footprintBreakdown : analysis.footprintBreakdown;
  const displayedTotalItems = displayedFootprint.reduce((acc, row) => acc + row.itemCount, 0);
  const displayedCompressedKiB =
    isRemediatedPreview && rem ? rem.compressedEstimatedKiB : analysis.compressedEstimatedKiB;
  const displayedCompressedMiB =
    isRemediatedPreview && rem ? rem.compressedEstimatedMiB : analysis.compressedEstimatedMiB;
  const displayedCompressedMB =
    isRemediatedPreview && rem ? rem.compressedEstimatedMB : analysis.compressedEstimatedMB;

  const comparisonSourceCounts = isRemediatedPreview
    ? analysis.counts
    : activeBaseline
    ? activeBaseline.sourceCounts
    : null;

  const resolvedSourceFindings = useMemo(() => {
    if (isRemediatedPreview && rem) {
      return computeResolvedFindings(analysis.findings, rem.findings);
    }
    if (activeBaseline) {
      return computeResolvedFindings(activeBaseline.sourceFindings, analysis.findings);
    }
    return [];
  }, [isRemediatedPreview, rem, activeBaseline, analysis.findings]);

  // Always derived directly from the exact rendered diagnostic array
  const { critical, warning, info, total } = displayedCounts;

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'ALL') return displayedFindings;
    return displayedFindings.filter((f) => f.severity === severityFilter);
  }, [displayedFindings, severityFilter]);

  const handleDownloadRemediated = () => {
    const filename = `remediated-${analysis.arch === 'unknown' ? 'qnx8' : analysis.arch}.build`;
    const blob = new Blob([analysis.remediatedContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleApplyRemediated = () => {
    setRemediationBaseline({
      appliedText: analysis.remediatedContent,
      sourceCounts: analysis.counts,
      sourceFindings: analysis.findings,
    });
    setHighlightedLine(null);
    setRemediatedHighlightedLine(null);
    onChangeBuildText(analysis.remediatedContent);
    setViewMode('editor');
  };

  return (
    <div className="space-y-6">
      {/* Module Header & Preset Selector */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div>
          <h2 className="text-xl font-semibold text-slate-100 tracking-tight">
            01. IFS Buildfile Intelligence
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Static QNX SDP 8.0 <code className="text-slate-300">.build</code> / <code className="text-slate-300">mkifs</code> parser for <code className="text-slate-300">slogger2</code> boot synchronization, <code className="text-slate-300">io-sock</code> <code className="text-slate-300">if_up (-p/-l/IP)</code> readiness, <code className="text-slate-300">secpol</code> scoping, default <code className="text-slate-300">mkifs</code> stripping (<code className="text-slate-300">[+raw]</code>), and bootstrap <code className="text-slate-300">[+keeplinked]</code>.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {IFS_PRESETS.map((preset) => {
            const active = selectedPresetId === preset.id;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => onSelectPreset(preset.id)}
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

      {/* Telemetry Summary Strip */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">Target Architecture</p>
          <p className="text-lg font-mono font-semibold text-slate-100 mt-1 tabular-nums">
            {displayedArch}
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono">{displayedKernelVariant}</p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">slogger2 Synchronization</p>
          <p
            className={`text-lg font-mono font-semibold mt-1 ${
              displayedHasWaitforSlog2 || !displayedHasSlogger2 || !displayedHasSlog2Dependency
                ? 'text-[#10B981]'
                : 'text-[#EF4444]'
            }`}
          >
            {displayedHasWaitforSlog2
              ? 'Synchronized'
              : !displayedHasSlogger2
              ? 'No slogger2'
              : displayedHasSlog2Dependency
              ? 'Race Risk'
              : 'No slog2 Dep'}
          </p>
          <p className="text-xs text-slate-500 mt-0.5">
            {displayedHasWaitforSlog2
              ? 'waitfor /dev/slog2 present'
              : displayedHasSlog2Dependency
              ? 'libslog2.so dep without waitfor'
              : 'No libslog2.so dependency found'}
          </p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">Security Enforcement</p>
          <p
            className={`text-lg font-mono font-semibold mt-1 ${
              displayedHasSecpol ? 'text-[#10B981]' : 'text-[#F59E0B]'
            }`}
          >
            {displayedHasSecpol ? 'secpol Staged' : 'UID=0 Legacy'}
          </p>
          <p className="text-xs text-slate-500 mt-0.5">
            {displayedHasSecpol
              ? 'Target syntax/perms NOT VERIFIED'
              : 'Unscoped root privileges'}
          </p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4">
          <p className="text-xs text-slate-400">
            {isRemediatedPreview
              ? `Remediated Findings (${total})`
              : activeBaseline
              ? `Remaining Findings (${total})`
              : `IFS Diagnostics (${total} Total)`}
          </p>
          <p className="text-sm font-mono font-semibold text-slate-100 mt-1.5 tabular-nums">
            <span className={critical > 0 ? 'text-[#EF4444]' : 'text-[#10B981]'}>
              {critical} Crit
            </span>
            <span className="text-slate-600 mx-1.5">/</span>
            <span className={warning > 0 ? 'text-[#F59E0B]' : 'text-slate-400'}>
              {warning} Warn
            </span>
            <span className="text-slate-600 mx-1.5">/</span>
            <span className="text-[#00D4FF]">{info} Info</span>
          </p>
          <p className="text-xs text-slate-500 mt-1 tabular-nums">
            {displayedDirectivesCount} directives parsed
          </p>
        </div>

        <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4 col-span-2 md:col-span-1">
          <p className="text-xs text-[#F59E0B] font-medium">
            Heuristic Footprint {isRemediatedPreview ? '(Remediated)' : '(Host Est.)'}
          </p>
          <p className="text-lg font-mono font-semibold text-slate-100 mt-1 tabular-nums">
            {displayedCompressedMiB.toFixed(2)} MiB
          </p>
          <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
            {displayedCompressedMB.toFixed(2)} MB (dec) · Heuristic only, not mkifs -v
          </p>
        </div>
      </div>

      {/* Main Two-Column Workspace */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Buildfile Editor / Diff / Remediated Preview */}
        <div className="xl:col-span-7 bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-800/80">
            <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060A0F] rounded-md border border-slate-800">
              <button
                type="button"
                onClick={() => setViewMode('editor')}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  viewMode === 'editor'
                    ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Source .build Editor
              </button>
              <button
                type="button"
                onClick={() => setViewMode('diff')}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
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
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  viewMode === 'remediated'
                    ? 'bg-[#10B981]/15 text-[#10B981]'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                Remediated .build
              </button>
            </div>

            <div className="flex items-center gap-2">
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={preferProductionKernel}
                  onChange={(e) => onToggleProductionKernel(e.target.checked)}
                  className="accent-[#00D4FF] rounded"
                />
                <span>Enforce procnto-smp</span>
              </label>
              <button
                type="button"
                onClick={handleDownloadRemediated}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#00D4FF] text-[#060A0F] rounded hover:bg-[#33DDFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Download .build
              </button>
            </div>
          </div>

          {viewMode === 'editor' ? (
            <div className="relative">
              {highlightedLine !== null && (
                <div className="flex items-center justify-between px-4 py-1.5 bg-[#00D4FF]/10 border-b border-[#00D4FF]/30 text-xs font-mono text-[#00D4FF]">
                  <span>Inspecting directive at line {highlightedLine}</span>
                  <button
                    type="button"
                    onClick={() => setHighlightedLine(null)}
                    className="hover:underline cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              )}
              <div className="flex max-h-[540px] overflow-auto bg-[#060A0F]">
                <div
                  aria-hidden="true"
                  className="py-4 px-3 text-right font-mono text-xs leading-6 text-slate-600 select-none border-r border-slate-800/80 bg-[#080D14] tabular-nums"
                >
                  {buildText.split(/\r?\n/).map((_, idx) => (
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
                  value={buildText}
                  onChange={(e) => onChangeBuildText(e.target.value)}
                  spellCheck={false}
                  aria-label="QNX 8.0 IFS Buildfile Editor"
                  className="code-editor w-full min-h-[520px] p-4 bg-transparent text-xs leading-6 text-slate-200 focus:outline-none resize-none font-mono whitespace-pre overflow-x-auto"
                />
              </div>
            </div>
          ) : viewMode === 'diff' ? (
            <div className="bg-[#060A0F]">
              <div className="px-4 py-2.5 bg-[#0D141F] border-b border-slate-800 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="text-xs text-slate-300">
                    {analysis.remediationSummary.length > 0
                      ? `${analysis.remediationSummary.length} context-aware host edits proposed (uncompiled — verify with mkifs -v & secpolcompile)`
                      : 'No automatic edits required; buildfile directives preserved.'}
                  </div>
                  {analysis.remediationSummary.length > 0 && (
                    <button
                      type="button"
                      onClick={handleApplyRemediated}
                      className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium bg-[#10B981] text-[#060A0F] rounded hover:bg-[#34D399] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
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
              <div className="max-h-[500px] overflow-auto font-mono text-xs leading-6">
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
              <div className="px-4 py-2.5 bg-[#10B981]/10 border-b border-[#10B981]/25 space-y-1.5">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-2 text-xs text-[#10B981]">
                    <ShieldCheck className="w-4 h-4 shrink-0" />
                    <span>
                      Static Host Remediation Preview (Not compiled by mkifs — validate with mkifs -v on QNX SDP 8.0)
                    </span>
                  </div>
                  {analysis.remediationSummary.length > 0 && (
                    <button
                      type="button"
                      onClick={handleApplyRemediated}
                      className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium bg-[#10B981] text-[#060A0F] rounded hover:bg-[#34D399] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      Apply to Editor
                    </button>
                  )}
                </div>
                {displayedHasSecpol && (
                  <p className="text-[11px] text-[#F59E0B]">
                    NOT VERIFIED: <code className="text-slate-200">secpolpush</code> /{' '}
                    <code className="text-slate-200">secpol.bin</code> target policy syntax, permissions,{' '}
                    <code className="text-slate-200">if_up</code> interface placeholders, and boot behavior remain unverified until tested with QNX SDP 8.0 tools (<code className="text-slate-200">secpolcompile</code>, <code className="text-slate-200">mkifs -v</code>, target boot).
                  </p>
                )}
              </div>
              {remediatedHighlightedLine !== null && (
                <div className="flex items-center justify-between px-4 py-1.5 bg-[#00D4FF]/10 border-b border-[#00D4FF]/30 text-xs font-mono text-[#00D4FF]">
                  <span>Inspecting remediated line {remediatedHighlightedLine}</span>
                  <button
                    type="button"
                    onClick={() => setRemediatedHighlightedLine(null)}
                    className="hover:underline cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              )}
              <div className="flex max-h-[480px] overflow-auto bg-[#060A0F] font-mono text-xs leading-6">
                <div
                  aria-hidden="true"
                  className="py-4 px-3 text-right text-slate-600 select-none border-r border-slate-800/80 bg-[#080D14] tabular-nums"
                >
                  {analysis.remediatedContent.split(/\r?\n/).map((_, idx) => (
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
                <pre className="p-4 text-slate-200 whitespace-pre overflow-x-auto flex-1">
                  {analysis.remediatedContent}
                </pre>
              </div>
            </div>
          )}
        </div>

        {/* Right: Findings + Heuristic Footprint Table */}
        <div className="xl:col-span-5 space-y-6">
          {/* Heuristic Footprint Estimate Breakdown */}
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800/80 flex items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  Heuristic Host Footprint Estimate{' '}
                  <span className="text-xs font-mono text-[#F59E0B]">
                    ({isRemediatedPreview
                      ? 'From Remediated .build'
                      : activeBaseline
                      ? 'From Applied Remediated .build'
                      : 'From Source .build'})
                  </span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Heuristic estimate only, not <code className="text-slate-300">mkifs -v</code> measurements. Binary MiB (1024 KiB) shown alongside decimal MB (1000 KB).
                </p>
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800/80 text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Subsystem</th>
                    <th className="py-2.5 px-4 font-medium text-right">Items</th>
                    <th className="py-2.5 px-4 font-medium text-right">Heuristic KiB</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {displayedFootprint.map((row) => (
                    <tr key={row.category} className="hover:bg-slate-800/25">
                      <td className="py-2.5 px-4">
                        <p className="font-medium text-slate-200">{row.category}</p>
                        <p className="text-slate-500 mt-0.5">{row.notes}</p>
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono text-slate-300 tabular-nums">
                        {row.itemCount}
                      </td>
                      <td className="py-2.5 px-4 text-right font-mono text-slate-100 tabular-nums">
                        {row.estimatedKiB.toLocaleString()} KiB
                      </td>
                    </tr>
                  ))}
                </tbody>
                <tfoot>
                  <tr className="border-t border-slate-700 bg-[#060A0F]/60 font-mono">
                    <td className="py-2.5 px-4 text-slate-300">
                      Heuristic Total ({displayedCompressed ? '[+compress] active' : 'Uncompressed'})
                    </td>
                    <td className="py-2.5 px-4 text-right text-slate-300 tabular-nums">
                      {displayedTotalItems}
                    </td>
                    <td className="py-2.5 px-4 text-right font-semibold text-[#00D4FF] tabular-nums">
                      {displayedCompressedKiB.toLocaleString()} KiB
                      <div className="text-[11px] text-slate-400 font-normal">
                        {displayedCompressedMiB.toFixed(2)} MiB / {displayedCompressedMB.toFixed(2)} MB
                      </div>
                    </td>
                  </tr>
                </tfoot>
              </table>
            </div>
          </div>

          {/* Diagnostic Findings with Severity Filter */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                {isRemediatedPreview
                  ? `Remaining Findings in Remediated .build (${total})`
                  : activeBaseline
                  ? `Remaining Findings in Remediated File (${total})`
                  : `TIMEGUARD Buildfile Diagnostics (${total})`}
              </h3>
              <button
                type="button"
                onClick={() =>
                  onAskAdvisor(
                    'Audit this QNX 8.0 IFS buildfile for slogger2 dependencies, io-sock if_up (-p/-l/IP) readiness, secpol scoping, default mkifs stripping ([+raw]), and [+keeplinked] host debugging settings.'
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
                    Remaining: <strong>{total}</strong> ({critical}C/{warning}W/{info}I)
                  </span>
                </div>
                {resolvedSourceFindings.length > 0 && (
                  <details className="text-[11px] text-slate-400 border-t border-slate-800/70 pt-2">
                    <summary className="cursor-pointer text-slate-300 hover:text-slate-100 select-none">
                      View {resolvedSourceFindings.length} resolved original source findings (not active in remediated .build)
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
                {displayedHasSecpol && (
                  <p className="text-[11px] text-[#F59E0B] border-t border-slate-800/70 pt-2">
                    Verification notice: <code className="text-slate-200">secpolpush</code> &amp;{' '}
                    <code className="text-slate-200">secpol.bin</code> staging preserved, but target policy syntax, permissions, and boot behavior remain{' '}
                    <strong>NOT VERIFIED</strong> until tested with QNX SDP 8.0 tools (<code className="text-slate-200">secpolcompile</code>, <code className="text-slate-200">mkifs -v</code>, target boot).
                  </p>
                )}
              </div>
            )}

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
                  ? comparisonSourceCounts
                    ? 'No unresolved findings remain in the remediated .build (target secpolpush, secpol.bin permissions, if_up placeholders, and boot behavior remain NOT VERIFIED until tested with QNX SDP 8.0 tools).'
                    : 'All parsed directives satisfy QNX SDP 8.0 boot-ordering and secpol rules.'
                  : `No ${severityFilter} findings in this IFS buildfile.`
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
      </div>
    </div>
  );
}
