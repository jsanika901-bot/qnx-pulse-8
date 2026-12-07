import { useMemo, useState } from 'react';
import { AdvisorDrawer } from './components/AdvisorDrawer';
import { CodelabModule } from './components/CodelabModule';
import { IfsBuildfileModule } from './components/IfsBuildfileModule';
import { IpcPriorityModule } from './components/IpcPriorityModule';
import { ToolchainModule } from './components/ToolchainModule';
import { TraceAnalyzerModule } from './components/TraceAnalyzerModule';
import { CODELAB_LESSONS } from './data/codelabLessons';
import { IFS_PRESETS, IPC_PRESETS, TRACE_PRESETS } from './data/presets';
import { validateCodelabLessons } from './engines/codelabValidator';
import { aggregateCombinedFindings } from './engines/diffUtils';
import { analyzeIfsBuildfile } from './engines/ifsAnalyzer';
import { analyzeIpcCode } from './engines/ipcAnalyzer';
import { buildOfflineDeterministicAdvice } from './engines/offlineAdvisor';
import { analyzeToolchainBundle } from './engines/toolchainGenerator';
import { analyzeTraceLogs } from './engines/traceAnalyzer';
import { ActiveTab, AdvisorStructuredResponse, ToolchainConfig } from './types/qnx';

const NAV_ITEMS: { id: ActiveTab; label: string }[] = [
  { id: 'ifs', label: 'IFS Buildfile' },
  { id: 'ipc', label: 'IPC & Priority' },
  { id: 'trace', label: 'Trace Analyzer' },
  { id: 'toolchain', label: 'Toolchain CLI' },
  { id: 'codelab', label: 'Codelab' },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('ifs');

  // Module 1 state
  const [ifsPresetId, setIfsPresetId] = useState(IFS_PRESETS[0].id);
  const [buildText, setBuildText] = useState(IFS_PRESETS[0].content);
  const [preferProductionKernel, setPreferProductionKernel] = useState(true);

  // Module 2 state
  const [ipcPresetId, setIpcPresetId] = useState(IPC_PRESETS[0].id);
  const [ipcCode, setIpcCode] = useState(IPC_PRESETS[0].code);

  // Module 3 state
  const [tracePresetId, setTracePresetId] = useState(TRACE_PRESETS[0].id);
  const [traceLogText, setTraceLogText] = useState(TRACE_PRESETS[0].logs);
  const [deadlineMs, setDeadlineMs] = useState(TRACE_PRESETS[0].deadlineMs);

  // Module 4 state
  const [toolchainConfig, setToolchainConfig] = useState<ToolchainConfig>({
    arch: 'aarch64le',
    projectName: 'lidar_fusion_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    sourceFiles: ['src/main.c'],
    libraries: ['secpol', 'slog2'],
    linkMode: 'shared',
    protectExistingOutputs: true,
  });

  // Module 5 state (persisted across tab navigation & workbench launches)
  const [codelabActiveIdx, setCodelabActiveIdx] = useState(0);
  const [codelabAnswers, setCodelabAnswers] = useState<Record<string, number>>({});

  // Advisor state
  const [advisorOpen, setAdvisorOpen] = useState(false);
  const [advisorLoading, setAdvisorLoading] = useState(false);
  const [advisorError, setAdvisorError] = useState<string | null>(null);
  const [advisorResponse, setAdvisorResponse] = useState<AdvisorStructuredResponse | null>(null);
  const [offlineOnly, setOfflineOnly] = useState(false);

  // Real-time deterministic TIMEGUARD calculations
  const ifsAnalysis = useMemo(
    () => analyzeIfsBuildfile(buildText, { preferProductionKernel }),
    [buildText, preferProductionKernel]
  );

  const ipcAnalysis = useMemo(() => analyzeIpcCode(ipcCode), [ipcCode]);

  const traceAnalysis = useMemo(
    () => analyzeTraceLogs(traceLogText, deadlineMs),
    [traceLogText, deadlineMs]
  );

  const toolchainAnalysis = useMemo(
    () => analyzeToolchainBundle(toolchainConfig),
    [toolchainConfig]
  );

  const codelabAnalysis = useMemo(
    () => validateCodelabLessons(CODELAB_LESSONS),
    []
  );

  const globalDiagnostics = useMemo(
    () =>
      aggregateCombinedFindings(
        ifsAnalysis.findings,
        ipcAnalysis.findings,
        traceAnalysis.findings,
        toolchainAnalysis.findings,
        codelabAnalysis.findings
      ),
    [
      ifsAnalysis.findings,
      ipcAnalysis.findings,
      traceAnalysis.findings,
      toolchainAnalysis.findings,
      codelabAnalysis.findings,
    ]
  );

  const totalCritical = globalDiagnostics.counts.critical;
  const totalWarnings = globalDiagnostics.counts.warning;
  const totalInfo = globalDiagnostics.counts.info;
  const totalDiagnostics = globalDiagnostics.counts.total;

  const advisorFocus: ActiveTab = activeTab;

  const activeSourceLabel = useMemo(() => {
    if (activeTab === 'ifs') {
      const preset = IFS_PRESETS.find((p) => p.id === ifsPresetId);
      return preset && buildText === preset.content
        ? preset.name
        : `Custom .build Buffer (${ifsAnalysis.arch})`;
    }
    if (activeTab === 'ipc') {
      const preset = IPC_PRESETS.find((p) => p.id === ipcPresetId);
      return preset && ipcCode === preset.code ? preset.name : 'Custom C/C++ Buffer';
    }
    if (activeTab === 'trace') {
      const preset = TRACE_PRESETS.find((p) => p.id === tracePresetId);
      return preset && traceLogText === preset.logs
        ? `${preset.name} (deadline=${deadlineMs}ms)`
        : `Custom Trace Stream (${traceAnalysis.metrics.sampleCount} samples, deadline=${deadlineMs}ms)`;
    }
    if (activeTab === 'toolchain') {
      return `${toolchainConfig.projectName || 'qnx_app'} (${toolchainConfig.arch})`;
    }
    const activeLesson = CODELAB_LESSONS[codelabActiveIdx];
    return activeLesson
      ? `Lesson ${activeLesson.number}: ${activeLesson.title}`
      : 'Interactive QNX 8.0 Codelab';
  }, [
    activeTab,
    ifsPresetId,
    buildText,
    ifsAnalysis.arch,
    ipcPresetId,
    ipcCode,
    tracePresetId,
    traceLogText,
    deadlineMs,
    traceAnalysis.metrics.sampleCount,
    toolchainConfig.projectName,
    toolchainConfig.arch,
    codelabActiveIdx,
  ]);

  const handleSelectIfsPreset = (presetId: string) => {
    const preset = IFS_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setIfsPresetId(preset.id);
    setBuildText(preset.content);
  };

  const handleSelectIpcPreset = (presetId: string) => {
    const preset = IPC_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setIpcPresetId(preset.id);
    setIpcCode(preset.code);
  };

  const handleSelectTracePreset = (presetId: string) => {
    const preset = TRACE_PRESETS.find((p) => p.id === presetId);
    if (!preset) return;
    setTracePresetId(preset.id);
    setTraceLogText(preset.logs);
    setDeadlineMs(preset.deadlineMs);
  };

  const runAdvisor = async (question: string, openDrawer = false) => {
    if (openDrawer) setAdvisorOpen(true);
    setAdvisorLoading(true);
    setAdvisorError(null);

    const snapshot = {
      activeFocus: advisorFocus,
      activeSourceLabel,
      question,
      ifsResult: ifsAnalysis,
      ipcResult: ipcAnalysis,
      traceResult: traceAnalysis,
      toolchainResult: toolchainAnalysis,
      codelabResult: codelabAnalysis,
    };

    if (offlineOnly) {
      setAdvisorResponse(buildOfflineDeterministicAdvice(snapshot));
      setAdvisorLoading(false);
      return;
    }

    const severityRank = { CRITICAL: 0, WARNING: 1, INFO: 2 } as const;
    const topBySeverity = <T extends { severity: 'CRITICAL' | 'WARNING' | 'INFO' }>(
      arr: T[],
      limit = 12
    ) =>
      [...arr]
        .sort((a, b) => severityRank[a.severity] - severityRank[b.severity])
        .slice(0, limit);

    const activeLesson = CODELAB_LESSONS[codelabActiveIdx];
    const compactSummary = {
      activeSourceLabel,
      ifs: {
        arch: ifsAnalysis.arch,
        kernelVariant: ifsAnalysis.kernelVariant,
        hasWaitforSlog2: ifsAnalysis.hasWaitforSlog2,
        hasSlog2Dependency: ifsAnalysis.hasSlog2Dependency,
        hasSecpol: ifsAnalysis.hasSecpol,
        heuristicCompressedKiB: ifsAnalysis.compressedEstimatedKiB,
        heuristicCompressedMiB: Number(ifsAnalysis.compressedEstimatedMiB.toFixed(2)),
        heuristicCompressedMB: Number(ifsAnalysis.compressedEstimatedMB.toFixed(2)),
        counts: ifsAnalysis.counts,
        findings: topBySeverity(ifsAnalysis.findings, 12).map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          line: f.line,
          title: f.title,
          evidence: f.evidence,
        })),
      },
      ipc: {
        counts: ipcAnalysis.counts,
        threads: ipcAnalysis.threads.map((t) => ({
          name: t.name,
          basePrio: t.basePriority,
          effectivePrio: t.effectivePriority,
          policy: t.policy,
          usesTimeout: t.usesTimeout,
        })),
        findings: topBySeverity(ipcAnalysis.findings, 12).map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          line: f.line,
          title: f.title,
          evidence: f.evidence,
        })),
      },
      trace: {
        counts: traceAnalysis.counts,
        metrics: traceAnalysis.metrics,
        bursts: traceAnalysis.bursts,
        findings: topBySeverity(traceAnalysis.findings, 12).map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          line: f.line,
          title: f.title,
          evidence: f.evidence,
        })),
      },
      toolchain: {
        arch: toolchainAnalysis.config.arch,
        projectName: toolchainAnalysis.config.projectName,
        linkMode: toolchainAnalysis.config.linkMode,
        counts: toolchainAnalysis.counts,
        findings: topBySeverity(toolchainAnalysis.findings, 12).map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          title: f.title,
          evidence: f.evidence,
        })),
      },
      codelab: {
        activeLesson: activeLesson
          ? { id: activeLesson.id, number: activeLesson.number, title: activeLesson.title }
          : null,
        counts: codelabAnalysis.counts,
        findings: topBySeverity(codelabAnalysis.findings, 12).map((f) => ({
          ruleId: f.ruleId,
          severity: f.severity,
          title: f.title,
          evidence: f.evidence,
        })),
      },
    };

    try {
      const res = await fetch('/api/advisor', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          activeFocus: advisorFocus,
          question,
          summary: compactSummary,
        }),
      });

      const rawText = await res.text();
      let parsed: Record<string, unknown> | null = null;
      if (rawText) {
        try {
          const obj = JSON.parse(rawText);
          if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
            parsed = obj as Record<string, unknown>;
          }
        } catch {
          parsed = null;
        }
      }

      if (!res.ok) {
        const snippet = rawText.replace(/\s+/g, ' ').trim().slice(0, 120);
        const errMsg =
          typeof parsed?.error === 'string' && parsed.error.trim()
            ? parsed.error
            : snippet
            ? `HTTP ${res.status} from /api/advisor (${snippet})`
            : `HTTP ${res.status} from /api/advisor`;
        setAdvisorError(errMsg);
        setAdvisorResponse(buildOfflineDeterministicAdvice(snapshot, errMsg));
      } else if (
        !parsed ||
        typeof parsed.deterministicEvidence !== 'string' ||
        typeof parsed.engineeringImplication !== 'string' ||
        typeof parsed.suggestedFix !== 'string'
      ) {
        const errMsg = 'Advisor endpoint returned non-JSON or incomplete payload';
        setAdvisorError(errMsg);
        setAdvisorResponse(buildOfflineDeterministicAdvice(snapshot, errMsg));
      } else {
        setAdvisorResponse(parsed as unknown as AdvisorStructuredResponse);
      }
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Network error calling /api/advisor';
      setAdvisorError(msg);
      setAdvisorResponse(buildOfflineDeterministicAdvice(snapshot, msg));
    } finally {
      setAdvisorLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#060A0F] text-slate-100">
      {/* Top Bar Contract: 3 zones separated by gap-8 */}
      <header className="border-b border-slate-800/90 bg-[#0D141F]">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-3.5 flex items-center justify-between gap-8">
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('ifs');
            }}
            className="text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 font-display"
          >
            QNX-PULSE 8.0
          </a>

          <nav
            aria-label="Workbench Modules"
            className="hidden md:flex items-center gap-6 text-sm font-medium"
          >
            {NAV_ITEMS.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'text-[#00D4FF] border-[#00D4FF]'
                      : 'text-slate-400 border-transparent hover:text-slate-100 hover:border-slate-700'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={() => setAdvisorOpen(true)}
              className="px-4 py-2 text-xs font-semibold bg-[#00D4FF] text-[#060A0F] rounded-md hover:bg-[#33DDFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Engineering Advisor
            </button>
          </div>
        </div>

        {/* Mobile Navigation Strip */}
        <nav
          aria-label="Mobile Workbench Modules"
          className="md:hidden flex items-center gap-4 px-4 py-2.5 border-t border-slate-800/80 overflow-x-auto"
        >
          {NAV_ITEMS.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`py-1.5 text-xs font-medium whitespace-nowrap shrink-0 border-b-2 transition-colors cursor-pointer ${
                  active
                    ? 'text-[#00D4FF] border-[#00D4FF]'
                    : 'text-slate-400 border-transparent hover:text-slate-200'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </header>

      {/* Workspace Identity & Cross-Module Telemetry Sub-Strip */}
      <div className="border-b border-slate-800/70 bg-[#060A0F]">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-2 text-slate-400">
            <span className="font-medium text-slate-200">
              Analyze Deeper. Build Smarter. Trust Every Millisecond.
            </span>
            <span aria-hidden="true" className="text-slate-700">
              ·
            </span>
            <span>TIMEGUARD Deterministic Reliability Engine</span>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono tabular-nums text-slate-400">
            <span>IFS {ifsAnalysis.arch}</span>
            <span aria-hidden="true" className="text-slate-700">
              ·
            </span>
            <span className={totalCritical > 0 ? 'text-[#EF4444]' : 'text-[#10B981]'}>
              {totalCritical} Critical
            </span>
            <span aria-hidden="true" className="text-slate-700">
              ·
            </span>
            <span className={totalWarnings > 0 ? 'text-[#F59E0B]' : 'text-slate-300'}>
              {totalWarnings} Warnings
            </span>
            <span aria-hidden="true" className="text-slate-700">
              ·
            </span>
            <span className="text-[#00D4FF]">{totalInfo} Info</span>
            <span aria-hidden="true" className="text-slate-700">
              ·
            </span>
            <span>{totalDiagnostics} Total</span>
            <span aria-hidden="true" className="text-slate-700">
              ·
            </span>
            <span>Trace P99 {(traceAnalysis.metrics.p99Us / 1000).toFixed(2)} ms</span>
          </div>
        </div>
      </div>

      {/* Main Content Viewport */}
      <main className="flex-1 max-w-[1440px] w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === 'ifs' && (
          <IfsBuildfileModule
            buildText={buildText}
            onChangeBuildText={setBuildText}
            selectedPresetId={ifsPresetId}
            onSelectPreset={handleSelectIfsPreset}
            preferProductionKernel={preferProductionKernel}
            onToggleProductionKernel={setPreferProductionKernel}
            analysis={ifsAnalysis}
            onAskAdvisor={(q) => runAdvisor(q, true)}
          />
        )}

        {activeTab === 'ipc' && (
          <IpcPriorityModule
            code={ipcCode}
            onChangeCode={setIpcCode}
            selectedPresetId={ipcPresetId}
            onSelectPreset={handleSelectIpcPreset}
            analysis={ipcAnalysis}
            onAskAdvisor={(q) => runAdvisor(q, true)}
          />
        )}

        {activeTab === 'trace' && (
          <TraceAnalyzerModule
            logText={traceLogText}
            onChangeLogText={setTraceLogText}
            selectedPresetId={tracePresetId}
            onSelectPreset={handleSelectTracePreset}
            deadlineMs={deadlineMs}
            onChangeDeadlineMs={setDeadlineMs}
            analysis={traceAnalysis}
            onAskAdvisor={(q) => runAdvisor(q, true)}
          />
        )}

        {activeTab === 'toolchain' && (
          <ToolchainModule
            config={toolchainConfig}
            onChangeConfig={setToolchainConfig}
            bundleResult={toolchainAnalysis}
            advisorResponse={advisorResponse}
            advisorLoading={advisorLoading}
            advisorError={advisorError}
            offlineOnly={offlineOnly}
            onToggleOfflineOnly={setOfflineOnly}
            onRunAdvisor={(q) => runAdvisor(q, false)}
          />
        )}

        {activeTab === 'codelab' && (
          <CodelabModule
            onLoadIfsIntoWorkbench={(id) => {
              handleSelectIfsPreset(id);
              setActiveTab('ifs');
            }}
            onLoadIpcIntoWorkbench={(id) => {
              handleSelectIpcPreset(id);
              setActiveTab('ipc');
            }}
            onLoadTraceIntoWorkbench={(id) => {
              handleSelectTracePreset(id);
              setActiveTab('trace');
            }}
            onNavigateTab={setActiveTab}
            validation={codelabAnalysis}
            activeIdx={codelabActiveIdx}
            onChangeActiveIdx={setCodelabActiveIdx}
            selectedAnswers={codelabAnswers}
            onSelectAnswer={(lessonId, optionIdx) =>
              setCodelabAnswers((prev) => ({ ...prev, [lessonId]: optionIdx }))
            }
          />
        )}
      </main>

      {/* Transparent Engineering Integrity Footer */}
      <footer className="border-t border-slate-800/80 bg-[#0D141F]">
        <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-slate-400">
          <p className="leading-relaxed">
            Host Static &amp; Trace Diagnostic Tool (TIMEGUARD Engine): Distinguishes heuristic estimates from measured QNX SDP 8.0 target outputs. Target <code className="text-slate-300">qcc</code> compilation, QNX Neutrino execution, QEMU boot, WCET, hardware timing verification, and HIL remain <strong className="text-slate-300">NOT VERIFIED</strong>; does not claim ISO 26262 certification.
          </p>
          <span className="font-mono text-slate-500 whitespace-nowrap shrink-0">
            QNX SDP 8.0 Workbench
          </span>
        </div>
      </footer>

      {/* Slide-Over Engineering Advisor Drawer */}
      <AdvisorDrawer
        open={advisorOpen}
        onClose={() => setAdvisorOpen(false)}
        activeFocus={advisorFocus}
        activeSourceLabel={activeSourceLabel}
        response={advisorResponse}
        loading={advisorLoading}
        errorMsg={advisorError}
        offlineOnly={offlineOnly}
        onToggleOfflineOnly={setOfflineOnly}
        onRunAdvisor={(q) => runAdvisor(q, false)}
      />
    </div>
  );
}
