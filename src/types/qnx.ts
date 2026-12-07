export type QnxArch = 'aarch64le' | 'x86_64';

export type DiagnosticSeverity = 'CRITICAL' | 'WARNING' | 'INFO';

export interface DiagnosticCounts {
  critical: number;
  warning: number;
  info: number;
  total: number;
}

export interface DiagnosticFinding {
  id: string;
  ruleId: string;
  module: 'IFS' | 'IPC' | 'TRACE' | 'TOOLCHAIN' | 'CODELAB';
  severity: DiagnosticSeverity;
  title: string;
  line?: number;
  evidence: string;
  implication: string;
  remediation: string;
}

export interface FootprintCategory {
  category: string;
  estimatedKiB: number;
  itemCount: number;
  notes: string;
}

export interface DiffLine {
  type: 'context' | 'removed' | 'added';
  oldLine?: number;
  newLine?: number;
  content: string;
}

export interface IfsRemediatedMetrics {
  arch: QnxArch | 'unknown';
  kernelVariant: 'procnto-smp' | 'procnto-smp-instr' | 'unknown';
  hasSlogger2: boolean;
  hasWaitforSlog2: boolean;
  hasSlog2Dependency: boolean;
  hasIoSock: boolean;
  hasIfUpCheck: boolean;
  hasSecpol: boolean;
  compressed: boolean;
  hostKeeplinkedCount: number;
  bootstrapKeeplinkedCount?: number;
  appKeeplinkedCount?: number;
  unstrippedTargetCount: number;
  directivesParsedCount: number;
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
  footprintBreakdown: FootprintCategory[];
  totalEstimatedKiB: number;
  compressedEstimatedKiB: number;
  compressedEstimatedMiB: number;
  compressedEstimatedMB: number;
  rawEstimatedMiB: number;
  rawEstimatedMB: number;
}

export interface IfsAnalysisResult {
  arch: QnxArch | 'unknown';
  kernelVariant: 'procnto-smp' | 'procnto-smp-instr' | 'unknown';
  hasSlogger2: boolean;
  slogger2Line?: number;
  hasWaitforSlog2: boolean;
  hasSlog2Dependency: boolean;
  hasIoSock: boolean;
  hasIfUpCheck: boolean;
  hasSecpol: boolean;
  compressed: boolean;
  hostKeeplinkedCount: number;
  bootstrapKeeplinkedCount?: number;
  appKeeplinkedCount?: number;
  unstrippedTargetCount: number;
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
  footprintBreakdown: FootprintCategory[];
  totalEstimatedKiB: number;
  compressedEstimatedKiB: number;
  compressedEstimatedMiB: number;
  compressedEstimatedMB: number;
  rawEstimatedMiB: number;
  rawEstimatedMB: number;
  remediatedContent: string;
  remediationSummary: string[];
  remediationDiff: DiffLine[];
  remediatedMetrics?: IfsRemediatedMetrics;
  directivesParsed: {
    line: number;
    directive: string;
    attributes: string[];
    category: 'bootstrap' | 'driver' | 'service' | 'binary' | 'waitfor' | 'config';
  }[];
}

export interface IpcThreadNode {
  id: string;
  name: string;
  role: 'client' | 'server' | 'hybrid';
  basePriority: number;
  effectivePriority: number;
  policy: 'SCHED_FIFO' | 'SCHED_RR' | 'SCHED_SPORADIC' | 'SCHED_OTHER';
  line?: number;
  usesTimeout: boolean;
  channelFlags: string[];
  mutexIssues: string[];
}

export interface IpcEdge {
  id: string;
  fromId: string;
  toId: string;
  mechanism: 'MsgSend' | 'MsgSendPulse' | 'MsgReply';
  hasTimeout: boolean;
  inheritsPriority: boolean;
  inheritedPriority?: number;
  isBottleneck: boolean;
  reason?: string;
}

export interface IpcPrimitiveCount {
  primitive: string;
  count: number;
  lines: number[];
}

export interface IpcRemediatedMetrics {
  threads: IpcThreadNode[];
  edges: IpcEdge[];
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
  detectedPrimitives: IpcPrimitiveCount[];
}

export interface IpcAnalysisResult {
  threads: IpcThreadNode[];
  edges: IpcEdge[];
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
  detectedPrimitives: IpcPrimitiveCount[];
  priorityRangeMin: number;
  priorityRangeMax: number;
  remediatedCode: string;
  remediationSummary: string[];
  remediationDiff: DiffLine[];
  remediatedCounts?: DiagnosticCounts;
  remediatedMetrics?: IpcRemediatedMetrics;
}

export type TraceFormatKind =
  | 'qnx_pulse_text'
  | 'native_kev_binary'
  | 'traceprinter_unstructured'
  | 'unsupported'
  | 'empty';

export interface TraceEvent {
  index: number;
  line: number;
  timestampMs: number;
  hasExplicitTimestamp: boolean;
  timestampUnit?: 's' | 'ms' | 'us' | 'ns';
  timestampLabel: string;
  cpu: number;
  process: string;
  thread: string;
  priority: number;
  state: 'RUNNING' | 'READY' | 'REPLY-BLOCKED' | 'SEND-BLOCKED' | 'MUTEX' | 'CONDVAR' | 'SLOG2' | 'INT';
  latencyUs: number;
  hasValidLatency: boolean;
  latencyUnit?: 's' | 'ms' | 'us' | 'ns' | 'none';
  target?: string;
  isDeadlineMiss: boolean;
  isReplyBlockedBurst: boolean;
  isSustainedBurst: boolean;
  isIsolatedSpike: boolean;
  rawLine: string;
}

export interface TraceBurst {
  id: string;
  kind: 'ipc_block' | 'deadline_burst';
  state?: 'REPLY-BLOCKED' | 'SEND-BLOCKED';
  line?: number;
  startMs: number;
  endMs: number;
  count: number;
  peakLatencyUs: number;
  process: string;
  target: string;
}

export interface TraceMalformedRecord {
  line: number;
  kind: 'malformed' | 'incomplete' | 'unsupported';
  reason: string;
  rawLine: string;
}

export interface TraceRemediationExample {
  id: string;
  ruleId: string;
  title: string;
  beforeCode: string;
  afterCode: string;
  explanation: string;
}

export interface TraceAnalysisResult {
  detectedFormat: TraceFormatKind;
  formatLabel: string;
  events: TraceEvent[];
  malformedRecords: TraceMalformedRecord[];
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
  metrics: {
    sampleCount: number;
    parsedLineCount: number;
    malformedCount: number;
    p50Us: number;
    p95Us: number;
    p99Us: number;
    maxUs: number;
    minUs: number;
    meanUs: number;
    jitterUs: number;
    peakToPeakJitterUs: number;
    sequentialJitterUs: number;
    percentileMethod: string;
    jitterDefinition: string;
    replyBlockedCount: number;
    sendBlockedCount: number;
    deadlineMissCount: number;
    isolatedSpikeCount: number;
    sustainedBurstCount: number;
    outOfOrderCount: number;
    duplicateTimestampCount: number;
    missingTimestampCount: number;
    missingEventGapCount: number;
    deadlineThresholdUs: number;
  };
  bursts: TraceBurst[];
  normalizedLogs: string;
  normalizationSummary: string[];
  normalizationDiff: DiffLine[];
  remediationExamples: TraceRemediationExample[];
}

export interface AdvisorStructuredResponse {
  mode: 'gemini' | 'offline_fallback';
  model?: string;
  apiError?: string;
  deterministicEvidence: string;
  engineeringImplication: string;
  suggestedFix: string;
  generatedAt: string;
}

export interface ToolchainConfig {
  arch: QnxArch | string;
  projectName: string;
  kernelVariant: 'procnto-smp' | 'procnto-smp-instr' | string;
  secpolProfile: 'secpol-strict' | 'secpol-permissive-dev' | string;
  enableHardening: boolean;
  sourceFiles?: string[];
  libraries?: string[];
  linkMode?: 'shared' | 'static' | 'mixed';
  protectExistingOutputs?: boolean;
  buildRoot?: string;
}

export interface ToolchainBundleResult {
  config: Required<ToolchainConfig>;
  isSupportedArch: boolean;
  artifacts: {
    makefile: { filename: string; content: string };
    build: { filename: string; content: string };
    secpol: { filename: string; content: string };
    qemu: { filename: string; content: string };
    cli: { filename: string; content: string };
  };
  bundlePaths: {
    buildRoot: string;
    archBuildDir: string;
    targetBinary: string;
    strippedBinary: string;
    buildfile: string;
    secpolSource: string;
    secpolBinary: string;
    ifsImage: string;
    qemuScript: string;
  };
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
}

export interface CodelabLesson {
  id: string;
  number: string;
  topic: 'ifs' | 'secpol' | 'ipc' | 'priority' | 'trace';
  title: string;
  objective: string;
  explanation: string[];
  codeSnippet: string;
  placeholdersAndAssumptions: string[];
  checkQuestion: string;
  checkOptions: string[];
  correctOptionIdx: number;
  checkFeedback: string;
  workbenchTarget: {
    module: 'ifs' | 'ipc' | 'trace';
    presetId: string;
    label: string;
  };
}

export interface CodelabLessonValidation {
  lessonId: string;
  passedChecks: string[];
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
}

export interface CodelabValidationResult {
  lessons: CodelabLessonValidation[];
  findings: DiagnosticFinding[];
  counts: DiagnosticCounts;
}

export type ActiveTab = 'ifs' | 'ipc' | 'trace' | 'toolchain' | 'codelab';
