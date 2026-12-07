import { useState } from 'react';
import { AlertCircle, Cpu, Send, ShieldAlert, Terminal } from 'lucide-react';
import { ActiveTab, AdvisorStructuredResponse } from '../types/qnx';

interface AdvisorPanelProps {
  activeFocus: ActiveTab;
  activeSourceLabel?: string;
  response: AdvisorStructuredResponse | null;
  loading: boolean;
  errorMsg: string | null;
  offlineOnly: boolean;
  onToggleOfflineOnly: (val: boolean) => void;
  onRunAdvisor: (question: string) => void;
}

export function AdvisorPanel({
  activeFocus,
  activeSourceLabel,
  response,
  loading,
  errorMsg,
  offlineOnly,
  onToggleOfflineOnly,
  onRunAdvisor,
}: AdvisorPanelProps) {
  const [question, setQuestion] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    onRunAdvisor(
      question.trim() ||
        `Audit the active ${activeFocus.toUpperCase()} diagnostics and recommend deterministic QNX SDP 8.0 fixes.`
    );
  };

  return (
    <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-800/80">
        <div className="flex items-center gap-2.5">
          <Cpu className="w-4 h-4 text-[#00D4FF] shrink-0" />
          <div>
            <h3 className="text-sm font-semibold text-slate-100">
              Gemini Engineering Advisor
            </h3>
            <p className="text-xs text-slate-400">
              Model: <code className="text-slate-300">{response?.model ?? 'gemini-2.5-flash'}</code>
              {activeSourceLabel ? ` · Source: ${activeSourceLabel}` : ''} · Format: Deterministic Evidence → Implication → Fix
            </p>
          </div>
        </div>

        <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={offlineOnly}
            onChange={(e) => onToggleOfflineOnly(e.target.checked)}
            className="accent-[#00D4FF]"
          />
          <span>Offline Deterministic Mode</span>
        </label>
      </div>

      <div className="p-4 space-y-4">
        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            placeholder={`Ask about active ${activeFocus.toUpperCase()} findings (e.g., why is priority inheritance stalled?)`}
            className="flex-1 px-3 py-2 bg-[#060A0F] border border-slate-800 rounded text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-[#00D4FF]"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium bg-[#00D4FF] text-[#060A0F] rounded hover:bg-[#33DDFF] disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Send className="w-3.5 h-3.5" />
            {loading ? 'Analyzing...' : offlineOnly ? 'Run Offline Engine' : 'Run Advisor'}
          </button>
        </form>

        {errorMsg && (
          <div className="flex items-start gap-2.5 p-3 bg-[#F59E0B]/10 border border-[#F59E0B]/30 rounded text-xs text-[#F59E0B]">
            <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            <div>
              <p className="font-semibold">Gemini API Unavailable — Using Deterministic Offline Fallback</p>
              <p className="text-slate-300 mt-0.5">{errorMsg}</p>
            </div>
          </div>
        )}

        {loading && (
          <div className="p-4 bg-[#060A0F] border border-slate-800/80 rounded space-y-2.5 animate-pulse">
            <div className="h-3 bg-slate-800 rounded w-1/3" />
            <div className="h-3 bg-slate-800 rounded w-full" />
            <div className="h-3 bg-slate-800 rounded w-5/6" />
          </div>
        )}

        {!loading && response && (
          <div className="bg-[#060A0F] border border-slate-800/80 rounded-lg divide-y divide-slate-800/80">
            <div className="px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400 font-mono">
              <span className="flex items-center gap-2">
                {response.mode === 'gemini' ? (
                  <>
                    <Terminal className="w-3.5 h-3.5 text-[#00D4FF]" />
                    <span className="text-[#00D4FF]">{response.model ?? 'gemini-2.5-flash'}</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-3.5 h-3.5 text-[#F59E0B]" />
                    <span className="text-[#F59E0B]">TIMEGUARD Offline Deterministic Engine</span>
                  </>
                )}
              </span>
              <span className="tabular-nums">
                {new Date(response.generatedAt).toLocaleTimeString()}
              </span>
            </div>

            <div className="p-4 space-y-3 text-xs leading-relaxed">
              <div>
                <p className="font-mono font-semibold text-[#00D4FF] mb-1">
                  1. Deterministic Evidence
                </p>
                <p className="text-slate-200">{response.deterministicEvidence}</p>
              </div>
              <div>
                <p className="font-mono font-semibold text-[#F59E0B] mb-1">
                  2. Engineering Implication
                </p>
                <p className="text-slate-300">{response.engineeringImplication}</p>
              </div>
              <div>
                <p className="font-mono font-semibold text-[#10B981] mb-1">
                  3. Suggested Fix
                </p>
                <p className="text-slate-200 font-mono whitespace-pre-wrap">
                  {response.suggestedFix}
                </p>
              </div>
            </div>
          </div>
        )}

        {!loading && !response && (
          <div className="p-4 bg-[#060A0F] border border-slate-800/80 rounded text-xs text-slate-400">
            Run the Engineering Advisor to synthesize active TIMEGUARD findings from your IFS buildfile, IPC dependency graph, and trace logs into a structured root-cause report.
          </div>
        )}
      </div>
    </div>
  );
}
