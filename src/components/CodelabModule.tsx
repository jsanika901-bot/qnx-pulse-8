import { useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  CheckCircle2,
  HelpCircle,
  Info,
  ShieldCheck,
} from 'lucide-react';
import { CODELAB_LESSONS } from '../data/codelabLessons';
import { validateCodelabLessons } from '../engines/codelabValidator';
import { ActiveTab, CodelabLesson, CodelabValidationResult } from '../types/qnx';
import { FindingsList } from './FindingsList';

interface CodelabModuleProps {
  onLoadIfsIntoWorkbench: (presetId: string) => void;
  onLoadIpcIntoWorkbench: (presetId: string) => void;
  onLoadTraceIntoWorkbench: (presetId: string) => void;
  onNavigateTab: (tab: ActiveTab) => void;
  validation?: CodelabValidationResult;
  activeIdx?: number;
  onChangeActiveIdx?: (idx: number) => void;
  selectedAnswers?: Record<string, number>;
  onSelectAnswer?: (lessonId: string, optionIdx: number) => void;
}

export function CodelabModule({
  onLoadIfsIntoWorkbench,
  onLoadIpcIntoWorkbench,
  onLoadTraceIntoWorkbench,
  validation,
  activeIdx: controlledIdx,
  onChangeActiveIdx,
  selectedAnswers: controlledAnswers,
  onSelectAnswer,
}: CodelabModuleProps) {
  const [localIdx, setLocalIdx] = useState(0);
  const [localAnswers, setLocalAnswers] = useState<Record<string, number>>({});

  const activeIdx = controlledIdx ?? localIdx;
  const setActiveIdx = (updater: number | ((prev: number) => number)) => {
    const next = typeof updater === 'function' ? updater(activeIdx) : updater;
    if (onChangeActiveIdx) onChangeActiveIdx(next);
    else setLocalIdx(next);
  };

  const selectedAnswers = controlledAnswers ?? localAnswers;
  const selectAnswer = (lessonId: string, optionIdx: number) => {
    if (onSelectAnswer) onSelectAnswer(lessonId, optionIdx);
    else setLocalAnswers((prev) => ({ ...prev, [lessonId]: optionIdx }));
  };

  const lessons: CodelabLesson[] = CODELAB_LESSONS;
  const effectiveValidation = useMemo(
    () => validation ?? validateCodelabLessons(lessons),
    [validation, lessons]
  );

  const safeIdx = Math.min(Math.max(activeIdx, 0), lessons.length - 1);
  const lesson = lessons[safeIdx];
  const lessonValidation =
    effectiveValidation.lessons.find((l) => l.lessonId === lesson.id) ??
    effectiveValidation.lessons[safeIdx];
  const chosen = selectedAnswers[lesson.id];

  const completedCount = lessons.filter(
    (item) => selectedAnswers[item.id] === item.correctOptionIdx
  ).length;

  const runWorkbenchTarget = (target: CodelabLesson['workbenchTarget']) => {
    if (target.module === 'ifs') {
      onLoadIfsIntoWorkbench(target.presetId);
    } else if (target.module === 'ipc') {
      onLoadIpcIntoWorkbench(target.presetId);
    } else {
      onLoadTraceIntoWorkbench(target.presetId);
    }
  };

  return (
    <div className="space-y-6">
      <div className="pb-4 border-b border-slate-800/80 flex flex-wrap items-end justify-between gap-4">
        <div>
          <h2 className="text-xl font-semibold text-slate-100 tracking-tight">
            05. Interactive QNX 8.0 Codelab
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Hands-on walkthrough of QNX SDP 8.0 IFS boot ordering,{' '}
            <code className="text-slate-300">secpol</code> source vs compiled policy, Neutrino IPC
            priority inheritance, and trace diagnostics.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs font-mono tabular-nums">
          <span className="px-2.5 py-1 rounded bg-[#0D141F] border border-slate-800 text-slate-300">
            Progress {completedCount}/{lessons.length}
          </span>
          <span
            className={`px-2.5 py-1 rounded bg-[#0D141F] border border-slate-800 ${
              effectiveValidation.counts.total === 0 ? 'text-[#10B981]' : 'text-[#F59E0B]'
            }`}
          >
            TIMEGUARD Audit: {effectiveValidation.counts.critical} Crit ·{' '}
            {effectiveValidation.counts.warning} Warn · {effectiveValidation.counts.info} Info
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Step Selector Sidebar */}
        <div className="lg:col-span-4 bg-[#0D141F] border border-slate-800/90 rounded-lg divide-y divide-slate-800/80">
          {lessons.map((item, idx) => {
            const active = idx === safeIdx;
            const answeredCorrect = selectedAnswers[item.id] === item.correctOptionIdx;
            const itemCheck = effectiveValidation.lessons.find((v) => v.lessonId === item.id);
            const hasWarningOrCrit = (itemCheck?.counts.total ?? 0) > 0;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveIdx(idx)}
                className={`w-full text-left p-4 transition-colors cursor-pointer ${
                  active ? 'bg-[#00D4FF]/10' : 'hover:bg-slate-800/30'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`text-xs font-mono font-semibold ${
                      active ? 'text-[#00D4FF]' : 'text-slate-400'
                    }`}
                  >
                    Step {item.number}
                  </span>
                  <div className="flex items-center gap-2 shrink-0">
                    {!hasWarningOrCrit && (
                      <span className="text-[10px] font-mono text-[#10B981]">VERIFIED</span>
                    )}
                    {answeredCorrect && (
                      <CheckCircle2 className="w-4 h-4 text-[#10B981] shrink-0" />
                    )}
                  </div>
                </div>
                <p
                  className={`text-sm font-medium mt-1 ${
                    active ? 'text-slate-100' : 'text-slate-300'
                  }`}
                >
                  {item.title}
                </p>
              </button>
            );
          })}
        </div>

        {/* Active Lesson Content */}
        <div className="lg:col-span-8 bg-[#0D141F] border border-slate-800/90 rounded-lg p-6 space-y-6">
          <div className="flex flex-wrap items-start justify-between gap-4 pb-4 border-b border-slate-800/80">
            <div>
              <p className="text-xs font-mono text-[#00D4FF]">
                Module {lesson.number} of {String(lessons.length).padStart(2, '0')}
              </p>
              <h3 className="text-lg font-semibold text-slate-100 mt-1">{lesson.title}</h3>
              <p className="text-sm text-slate-400 mt-1">{lesson.objective}</p>
            </div>
            <button
              type="button"
              onClick={() => runWorkbenchTarget(lesson.workbenchTarget)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-[#00D4FF] text-[#060A0F] rounded hover:bg-[#33DDFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>{lesson.workbenchTarget.label}</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <div className="space-y-3 text-sm text-slate-300 leading-relaxed">
            {lesson.explanation.map((para, i) => (
              <p key={i}>{para}</p>
            ))}
          </div>

          <pre className="p-4 bg-[#060A0F] border border-slate-800/80 rounded-lg text-xs font-mono leading-6 text-slate-200 overflow-x-auto">
            {lesson.codeSnippet}
          </pre>

          {/* Explicit Placeholders & Target Assumptions */}
          <div className="p-4 bg-[#060A0F] border border-slate-800/80 rounded-lg space-y-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#F59E0B]">
              <Info className="w-4 h-4 shrink-0" />
              <span>Target Placeholders &amp; Verification Assumptions</span>
            </div>
            <ul className="space-y-1 text-xs text-slate-300 list-disc pl-5">
              {lesson.placeholdersAndAssumptions.map((note, idx) => (
                <li key={idx}>{note}</li>
              ))}
            </ul>
          </div>

          {/* Interactive Comprehension Check */}
          <div className="p-4 bg-[#060A0F] border border-slate-800/80 rounded-lg space-y-3">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
              <HelpCircle className="w-4 h-4 text-[#00D4FF] shrink-0" />
              <span>Knowledge Verification</span>
            </div>
            <p className="text-sm text-slate-100 font-medium">{lesson.checkQuestion}</p>

            <div className="space-y-2">
              {lesson.checkOptions.map((opt, idx) => {
                const isSelected = chosen === idx;
                const isCorrect = idx === lesson.correctOptionIdx;
                let style =
                  'bg-[#0D141F] border-slate-800 text-slate-300 hover:border-slate-600';
                if (chosen !== undefined) {
                  if (isSelected && isCorrect) {
                    style = 'bg-[#10B981]/15 border-[#10B981]/60 text-[#10B981]';
                  } else if (isSelected && !isCorrect) {
                    style = 'bg-[#EF4444]/15 border-[#EF4444]/60 text-[#EF4444]';
                  } else if (isCorrect) {
                    style = 'bg-[#10B981]/10 border-[#10B981]/40 text-slate-200';
                  }
                }
                return (
                  <button
                    key={idx}
                    type="button"
                    onClick={() => selectAnswer(lesson.id, idx)}
                    className={`w-full text-left px-3.5 py-2.5 text-xs rounded border transition-colors cursor-pointer ${style}`}
                  >
                    {opt}
                  </button>
                );
              })}
            </div>

            {chosen !== undefined && (
              <p
                className={`text-xs font-medium ${
                  chosen === lesson.correctOptionIdx ? 'text-[#10B981]' : 'text-[#F59E0B]'
                }`}
              >
                {chosen === lesson.correctOptionIdx
                  ? lesson.checkFeedback
                  : 'Not quite — review the highlighted QNX Neutrino behavior above and try again.'}
              </p>
            )}
          </div>

          {/* Deterministic Lesson Technical Audit */}
          {lessonValidation && (
            <div className="p-4 bg-[#060A0F] border border-slate-800/80 rounded-lg space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-semibold text-slate-200">
                  <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0" />
                  <span>TIMEGUARD Lesson Technical Verification</span>
                </div>
                <span className="text-xs font-mono text-slate-400 tabular-nums">
                  {lessonValidation.counts.critical} Crit · {lessonValidation.counts.warning} Warn ·{' '}
                  {lessonValidation.counts.info} Info
                </span>
              </div>

              {lessonValidation.passedChecks.length > 0 && (
                <ul className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-xs text-slate-300">
                  {lessonValidation.passedChecks.map((check, i) => (
                    <li key={i} className="flex items-start gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#10B981] shrink-0 mt-0.5" />
                      <span>{check}</span>
                    </li>
                  ))}
                </ul>
              )}

              {lessonValidation.findings.length > 0 && (
                <FindingsList findings={lessonValidation.findings} />
              )}
            </div>
          )}

          {/* Lesson Step Navigation */}
          <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
            <button
              type="button"
              disabled={safeIdx === 0}
              onClick={() => setActiveIdx((i) => Math.max(0, i - 1))}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-800 bg-[#060A0F] text-slate-300 hover:border-slate-600 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Previous Lesson</span>
            </button>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              {safeIdx + 1} / {lessons.length}
            </span>
            <button
              type="button"
              disabled={safeIdx === lessons.length - 1}
              onClick={() => setActiveIdx((i) => Math.min(lessons.length - 1, i + 1))}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border border-slate-800 bg-[#060A0F] text-slate-300 hover:border-slate-600 disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
            >
              <span>Next Lesson</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
