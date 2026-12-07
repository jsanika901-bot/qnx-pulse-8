import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Download, Info } from 'lucide-react';
import {
  AdvisorStructuredResponse,
  DiagnosticSeverity,
  QnxArch,
  ToolchainBundleResult,
  ToolchainConfig,
} from '../types/qnx';
import { AdvisorPanel } from './AdvisorPanel';
import { FindingsList } from './FindingsList';

interface ToolchainModuleProps {
  config: ToolchainConfig;
  onChangeConfig: (next: ToolchainConfig) => void;
  bundleResult: ToolchainBundleResult;
  advisorResponse: AdvisorStructuredResponse | null;
  advisorLoading: boolean;
  advisorError: string | null;
  offlineOnly: boolean;
  onToggleOfflineOnly: (val: boolean) => void;
  onRunAdvisor: (question: string) => void;
}

type ArtifactTab = 'makefile' | 'build' | 'secpol' | 'qemu' | 'cli';

export function ToolchainModule({
  config,
  onChangeConfig,
  bundleResult,
  advisorResponse,
  advisorLoading,
  advisorError,
  offlineOnly,
  onToggleOfflineOnly,
  onRunAdvisor,
}: ToolchainModuleProps) {
  const [activeArtifact, setActiveArtifact] = useState<ArtifactTab>('makefile');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | DiagnosticSeverity>('ALL');
  const [copied, setCopied] = useState(false);
  const [sourceFilesText, setSourceFilesText] = useState(
    (config.sourceFiles ?? ['src/main.c']).join(', ')
  );
  const [librariesText, setLibrariesText] = useState(
    (config.libraries ?? ['secpol', 'slog2']).join(', ')
  );

  useEffect(() => {
    const ext = (config.sourceFiles ?? ['src/main.c']).join(', ');
    const parsedLocal = sourceFilesText
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parsedLocal.join(', ') !== ext) {
      setSourceFilesText(ext);
    }
  }, [config.sourceFiles]);

  useEffect(() => {
    const ext = (config.libraries ?? ['secpol', 'slog2']).join(', ');
    const parsedLocal = librariesText
      .split(',')
      .map((l) => l.trim().replace(/^-l/, ''))
      .filter(Boolean);
    if (parsedLocal.join(', ') !== ext) {
      setLibrariesText(ext);
    }
  }, [config.libraries]);

  const artifacts = useMemo(
    () => ({
      makefile: {
        label: 'Makefile (qcc)',
        filename: bundleResult.artifacts.makefile.filename,
        content: bundleResult.artifacts.makefile.content,
      },
      build: {
        label: 'IFS .build Template',
        filename: bundleResult.artifacts.build.filename,
        content: bundleResult.artifacts.build.content,
      },
      secpol: {
        label: 'secpol Policy',
        filename: bundleResult.artifacts.secpol.filename.split('/').pop() || `${config.projectName}.secpol`,
        content: bundleResult.artifacts.secpol.content,
      },
      qemu: {
        label: 'QEMU Boot Command',
        filename: bundleResult.artifacts.qemu.filename,
        content: bundleResult.artifacts.qemu.content,
      },
      cli: {
        label: 'Host CI/CD CLI (Python)',
        filename: bundleResult.artifacts.cli.filename,
        content: bundleResult.artifacts.cli.content,
      },
    }),
    [bundleResult, config.projectName]
  );

  const current = artifacts[activeArtifact];
  const { critical, warning, info, total } = bundleResult.counts;

  const filteredFindings = useMemo(() => {
    if (severityFilter === 'ALL') return bundleResult.findings;
    return bundleResult.findings.filter((f) => f.severity === severityFilter);
  }, [bundleResult.findings, severityFilter]);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(current.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = (filename: string, content: string) => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800/80">
        <div>
          <h2 className="text-xl font-semibold text-slate-100 tracking-tight">
            04. QNX 8.0 Toolchain Generator & Host CLI Bundle
          </h2>
          <p className="text-sm text-slate-400 mt-1">
            Generates unverified QNX SDP 8.0 <code className="text-slate-300">qcc</code> Makefiles, consistent <code className="text-slate-300">.build</code> / <code className="text-slate-300">.secpol</code> staging artifacts, guarded QEMU launch scripts, and the standalone Python CI/CD CLI.
          </p>
        </div>

        <button
          type="button"
          onClick={() => handleDownload('qnx_pulse_cli.py', artifacts.cli.content)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-[#00D4FF] text-[#060A0F] rounded hover:bg-[#33DDFF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-3.5 h-3.5" />
          Download qnx_pulse_cli.py
        </button>
      </div>

      {/* Host Template & Bundle Consistency Notice */}
      <div className="flex items-start gap-3 px-4 py-3 bg-[#0D141F] border border-slate-800/90 rounded-lg text-xs text-slate-300">
        <Info className="w-4 h-4 text-[#00D4FF] shrink-0 mt-0.5" />
        <div className="space-y-1 leading-relaxed">
          <p>
            <strong className="text-slate-100">Host Generation Notice:</strong>{' '}
            All scripts and build configs are unverified host templates (requires sourcing <code className="text-slate-200">qnxsdp-env.sh</code> for <code className="text-slate-200">qcc</code>, <code className="text-slate-200">secpolcompile</code>, and <code className="text-slate-200">mkifs</code>). Existing outputs require <code className="text-[#00D4FF]">FORCE=1</code> before overwrite.
          </p>
          <p className="text-slate-400 font-mono">
            Bundle Paths: {bundleResult.bundlePaths.targetBinary} · {bundleResult.bundlePaths.secpolSource} → {bundleResult.bundlePaths.secpolBinary} · {bundleResult.bundlePaths.buildfile} → {bundleResult.bundlePaths.ifsImage}
          </p>
        </div>
      </div>

      {/* Configurator Bar */}
      <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg p-4 space-y-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Target Architecture</label>
            <select
              value={config.arch}
              onChange={(e) => onChangeConfig({ ...config, arch: e.target.value as QnxArch })}
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            >
              <option value="aarch64le">aarch64le (qcc -Vgcc_ntoaarch64le)</option>
              <option value="x86_64">x86_64 (qcc -Vgcc_ntox86_64)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Binary / Node Name</label>
            <input
              type="text"
              value={config.projectName}
              onChange={(e) =>
                onChangeConfig({
                  ...config,
                  projectName: e.target.value.replace(/[^a-zA-Z0-9_-]/g, ''),
                })
              }
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Kernel Variant</label>
            <select
              value={config.kernelVariant}
              onChange={(e) =>
                onChangeConfig({
                  ...config,
                  kernelVariant: e.target.value as ToolchainConfig['kernelVariant'],
                })
              }
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            >
              <option value="procnto-smp">procnto-smp (Production)</option>
              <option value="procnto-smp-instr">procnto-smp-instr (Trace)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">secpol Mode</label>
            <select
              value={config.secpolProfile}
              onChange={(e) =>
                onChangeConfig({
                  ...config,
                  secpolProfile: e.target.value as ToolchainConfig['secpolProfile'],
                })
              }
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            >
              <option value="secpol-strict">Strict Enforcement</option>
              <option value="secpol-permissive-dev">Permissive Learning</option>
              <option value="secpol-none">Disabled (No secpol)</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">Linking Mode</label>
            <select
              value={config.linkMode ?? 'shared'}
              onChange={(e) =>
                onChangeConfig({
                  ...config,
                  linkMode: e.target.value as ToolchainConfig['linkMode'],
                })
              }
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            >
              <option value="shared">Shared (.so dynamic)</option>
              <option value="mixed">Mixed (.a core + .so sys)</option>
              <option value="static">Static (-Wl,-Bstatic)</option>
            </select>
          </div>

          <div className="flex flex-col justify-end gap-2 pb-0.5">
            <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={config.enableHardening}
                onChange={(e) => onChangeConfig({ ...config, enableHardening: e.target.checked })}
                className="accent-[#00D4FF]"
              />
              <span>Stack &amp; Fortify Flags</span>
            </label>
            <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={config.protectExistingOutputs ?? true}
                onChange={(e) =>
                  onChangeConfig({ ...config, protectExistingOutputs: e.target.checked })
                }
                className="accent-[#00D4FF]"
              />
              <span>Protect Overwrite (FORCE=1)</span>
            </label>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-800/70">
          <div>
            <label className="block text-xs text-slate-400 mb-1.5">
              Source Files (comma-separated)
            </label>
            <input
              type="text"
              value={sourceFilesText}
              onChange={(e) => {
                const raw = e.target.value;
                setSourceFilesText(raw);
                onChangeConfig({
                  ...config,
                  sourceFiles: raw
                    .split(',')
                    .map((s) => s.trim())
                    .filter(Boolean),
                });
              }}
              placeholder="src/main.c, lib/ring_buffer.c"
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1.5">
              Target Libraries (-l names, comma-separated)
            </label>
            <input
              type="text"
              value={librariesText}
              onChange={(e) => {
                const raw = e.target.value;
                setLibrariesText(raw);
                onChangeConfig({
                  ...config,
                  libraries: raw
                    .split(',')
                    .map((l) => l.trim().replace(/^-l/, ''))
                    .filter(Boolean),
                });
              }}
              placeholder="secpol, slog2, socket"
              className="w-full px-3 py-2 bg-[#060A0F] border border-slate-700 rounded text-xs font-mono text-slate-100 focus:outline-none focus:border-[#00D4FF]"
            />
          </div>
        </div>
      </div>

      {/* Two-Column Split: Generated Artifacts + Toolchain Validation & Advisor */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-7 space-y-6">
          <div className="bg-[#0D141F] border border-slate-800/90 rounded-lg overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-800/80">
              <div className="flex flex-wrap items-center gap-1 p-1 bg-[#060A0F] rounded border border-slate-800">
                {(Object.keys(artifacts) as ArtifactTab[]).map((key) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setActiveArtifact(key)}
                    className={`px-2.5 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      activeArtifact === key
                        ? 'bg-[#00D4FF]/15 text-[#00D4FF]'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {artifacts[key].label}
                  </button>
                ))}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleCopy}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#060A0F] border border-slate-700 text-slate-200 rounded hover:border-[#00D4FF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-[#10B981]" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? 'Copied' : 'Copy'}
                </button>
                <button
                  type="button"
                  onClick={() => handleDownload(current.filename, current.content)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#060A0F] border border-slate-700 text-slate-200 rounded hover:border-[#00D4FF] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-[#00D4FF]" />
                  {current.filename}
                </button>
              </div>
            </div>

            <pre className="p-4 bg-[#060A0F] text-xs leading-6 font-mono text-slate-200 max-h-[540px] overflow-auto">
              {current.content}
            </pre>
          </div>
        </div>

        <div className="xl:col-span-5 space-y-6">
          <AdvisorPanel
            activeFocus="toolchain"
            activeSourceLabel={`${config.projectName || 'qnx_app'} (${config.arch})`}
            response={advisorResponse}
            loading={advisorLoading}
            errorMsg={advisorError}
            offlineOnly={offlineOnly}
            onToggleOfflineOnly={onToggleOfflineOnly}
            onRunAdvisor={onRunAdvisor}
          />

          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-100">
                TIMEGUARD Toolchain Bundle Checks ({total})
              </h3>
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
              emptyMessage="All toolchain bundle configurations, paths, and linking flags passed host checks."
            />
          </div>
        </div>
      </div>
    </div>
  );
}
