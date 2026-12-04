import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from 'lucide-react';
import { DiagnosticFinding } from '../types/qnx';

interface FindingsListProps {
  findings: DiagnosticFinding[];
  emptyMessage?: string;
  onSelectLine?: (line: number) => void;
}

export function FindingsList({
  findings,
  emptyMessage = 'No deterministic hazards detected in the active input.',
  onSelectLine,
}: FindingsListProps) {
  if (findings.length === 0) {
    return (
      <div className="flex items-center gap-3 p-5 border border-emerald-500/25 bg-[#0D141F] rounded-lg">
        <CheckCircle2 className="w-5 h-5 text-[#10B981] shrink-0" />
        <div>
          <p className="text-sm font-medium text-slate-100">TIMEGUARD Static Check Nominal</p>
          <p className="text-xs text-slate-400 mt-0.5">{emptyMessage}</p>
        </div>
      </div>
    );
  }

  return (
    <div className="border border-slate-800/90 bg-[#0D141F] rounded-lg divide-y divide-slate-800/80">
      {findings.map((f) => {
        const isCrit = f.severity === 'CRITICAL';
        const isWarn = f.severity === 'WARNING';

        return (
          <div key={f.id} className="p-4 space-y-2.5">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="flex items-center gap-2.5 min-w-0">
                {isCrit ? (
                  <AlertOctagon className="w-4 h-4 text-[#EF4444] shrink-0" />
                ) : isWarn ? (
                  <AlertTriangle className="w-4 h-4 text-[#F59E0B] shrink-0" />
                ) : (
                  <Info className="w-4 h-4 text-[#00D4FF] shrink-0" />
                )}
                <span
                  className={`text-xs font-mono font-semibold tabular-nums ${
                    isCrit
                      ? 'text-[#EF4444]'
                      : isWarn
                      ? 'text-[#F59E0B]'
                      : 'text-[#00D4FF]'
                  }`}
                >
                  {f.severity}
                </span>
                <span className="text-slate-600" aria-hidden="true">
                  ·
                </span>
                <span className="text-xs font-mono text-slate-400 tabular-nums">{f.ruleId}</span>
                {f.line !== undefined && (
                  <>
                    <span className="text-slate-600" aria-hidden="true">
                      ·
                    </span>
                    {onSelectLine ? (
                      <button
                        type="button"
                        onClick={() => onSelectLine(f.line!)}
                        className="text-xs font-mono text-[#00D4FF] hover:underline tabular-nums cursor-pointer"
                      >
                        Line {f.line}
                      </button>
                    ) : (
                      <span className="text-xs font-mono text-slate-400 tabular-nums">
                        Line {f.line}
                      </span>
                    )}
                  </>
                )}
              </div>
            </div>

            <h4 className="text-sm font-semibold text-slate-100 leading-snug">{f.title}</h4>

            <div className="grid grid-cols-1 gap-2 text-xs leading-relaxed">
              <div className="font-mono text-slate-300 bg-[#060A0F] border border-slate-800/80 rounded px-3 py-2 overflow-x-auto">
                <span className="text-slate-500 select-none mr-2">Evidence:</span>
                {f.evidence}
              </div>
              <p className="text-slate-300">
                <span className="font-semibold text-slate-400 mr-1.5">Implication:</span>
                {f.implication}
              </p>
              <p className="text-slate-200">
                <span className="font-semibold text-[#10B981] mr-1.5">Remediation:</span>
                {f.remediation}
              </p>
            </div>
          </div>
        );
      })}
    </div>
  );
}
