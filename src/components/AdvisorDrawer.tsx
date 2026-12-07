import { X } from 'lucide-react';
import { ActiveTab, AdvisorStructuredResponse } from '../types/qnx';
import { AdvisorPanel } from './AdvisorPanel';

interface AdvisorDrawerProps {
  open: boolean;
  onClose: () => void;
  activeFocus: ActiveTab;
  activeSourceLabel?: string;
  response: AdvisorStructuredResponse | null;
  loading: boolean;
  errorMsg: string | null;
  offlineOnly: boolean;
  onToggleOfflineOnly: (val: boolean) => void;
  onRunAdvisor: (question: string) => void;
}

export function AdvisorDrawer({
  open,
  onClose,
  activeFocus,
  activeSourceLabel,
  response,
  loading,
  errorMsg,
  offlineOnly,
  onToggleOfflineOnly,
  onRunAdvisor,
}: AdvisorDrawerProps) {
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/70"
      role="dialog"
      aria-modal="true"
      aria-label="Gemini Engineering Advisor"
    >
      <div className="w-full max-w-xl h-full bg-[#060A0F] border-l border-slate-800 flex flex-col overflow-hidden">
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800 bg-[#0D141F]">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Engineering Advisor Workspace
            </h2>
            <p className="text-xs text-slate-400">
              Contextual QNX SDP 8.0 analysis · Active focus: {activeFocus.toUpperCase()}
              {activeSourceLabel ? ` · ${activeSourceLabel}` : ''}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Engineering Advisor"
            className="p-2 text-slate-400 hover:text-slate-100 rounded hover:bg-slate-800/60 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 overflow-y-auto flex-1">
          <AdvisorPanel
            activeFocus={activeFocus}
            activeSourceLabel={activeSourceLabel}
            response={response}
            loading={loading}
            errorMsg={errorMsg}
            offlineOnly={offlineOnly}
            onToggleOfflineOnly={onToggleOfflineOnly}
            onRunAdvisor={onRunAdvisor}
          />
        </div>
      </div>
    </div>
  );
}
