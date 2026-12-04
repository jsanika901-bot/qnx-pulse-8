import {
  DiagnosticFinding,
  IpcAnalysisResult,
  IpcEdge,
  IpcThreadNode,
} from '../types/qnx';
import { computeDiagnosticCounts, computeLineDiff } from './diffUtils';

const PRIMITIVES = [
  'ChannelCreate',
  'ConnectAttach',
  'MsgSend',
  'MsgSendv',
  'MsgSendPulse',
  'MsgReceive',
  'MsgReceivePulse',
  'MsgReply',
  'MsgError',
  'TimerTimeout',
  'pthread_setschedparam',
  'SCHED_FIFO',
  'SCHED_RR',
  'PTHREAD_PRIO_INHERIT',
  'pthread_mutexattr_setprotocol',
  'pthread_mutex_init',
  'pthread_mutex_lock',
  'pthread_cond_wait',
  'pthread_cond_timedwait',
  '_NTO_CHF_FIXED_PRIORITY',
];

function stripCommentsPreserveLines(code: string): string {
  // Replace block comments while keeping exact newline counts so line numbers stay 1:1
  const noBlock = code.replace(/\/\*[\s\S]*?\*\//g, (match) =>
    match.replace(/[^\n]/g, ' ')
  );
  // Strip line comments
  return noBlock.replace(/\/\/[^\n]*/g, '');
}

interface MutexInitInfo {
  initialized: boolean;
  hasPrioInherit: boolean;
  attrVar?: string;
  staticInit?: boolean;
  line: number;
}

export function analyzeIpcCode(code: string): IpcAnalysisResult {
  const lines = code.split(/\r?\n/);
  const cleanCode = stripCommentsPreserveLines(code);
  const cleanLines = cleanCode.split(/\r?\n/);

  const rawFindings: DiagnosticFinding[] = [];
  const threads: IpcThreadNode[] = [];
  const edges: IpcEdge[] = [];

  // Track primitive counts & line numbers (ignoring comments)
  const detectedPrimitives = PRIMITIVES.map((prim) => {
    const lineNums: number[] = [];
    const regex = new RegExp(`\\b${prim}\\b`);
    cleanLines.forEach((line, i) => {
      if (regex.test(line)) lineNums.push(i + 1);
    });
    return { primitive: prim, count: lineNums.length, lines: lineNums };
  }).filter((p) => p.count > 0);

  // Track per-attribute and per-mutex initialization accurately (NOT a global PTHREAD_PRIO_INHERIT boolean!)
  const attrProtocolMap = new Map<string, string>();
  const mutexInitMap = new Map<string, MutexInitInfo>();

  cleanLines.forEach((cLine, idx) => {
    const lineNum = idx + 1;
    // Detect pthread_mutexattr_setprotocol(&attr, PROTOCOL)
    const protoMatch = cLine.match(
      /\bpthread_mutexattr_setprotocol\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*,\s*([A-Z0-9_]+)\s*\)/
    );
    if (protoMatch) {
      attrProtocolMap.set(protoMatch[1], protoMatch[2]);
    }

    // Detect pthread_mutex_init(&mtx, &attr | NULL | 0)
    const initMatch = cLine.match(
      /\bpthread_mutex_init\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*,\s*(?:&\s*([a-zA-Z0-9_]+)|(NULL|0)|([a-zA-Z0-9_]+))\s*\)/
    );
    if (initMatch) {
      const mtxVar = initMatch[1];
      const attrVar = initMatch[2] || initMatch[4];
      const hasPi = Boolean(attrVar && attrProtocolMap.get(attrVar) === 'PTHREAD_PRIO_INHERIT');
      mutexInitMap.set(mtxVar, {
        initialized: true,
        hasPrioInherit: hasPi,
        attrVar: attrVar ?? 'NULL',
        line: lineNum,
      });
    }

    // Detect static PTHREAD_MUTEX_INITIALIZER (does NOT enable PTHREAD_PRIO_INHERIT in QNX)
    const staticMatch = cLine.match(/\b([a-zA-Z0-9_]+)\s*=\s*PTHREAD_MUTEX_INITIALIZER\b/);
    if (staticMatch) {
      mutexInitMap.set(staticMatch[1], {
        initialized: true,
        hasPrioInherit: false,
        staticInit: true,
        line: lineNum,
      });
    }
  });

  // Extract function / thread blocks
  interface RawThreadBlock {
    id: string;
    name: string;
    startLine: number;
    endLine: number;
    block: string;
    cleanBlock: string;
  }

  const rawBlocks: RawThreadBlock[] = [];
  const fnRegex = /^\s*(?:void\s*\*|static\s+void\s*\*|int|void)\s+([a-zA-Z0-9_]+)\s*\([^)]*\)\s*\{/;

  for (let i = 0; i < cleanLines.length; i++) {
    const match = cleanLines[i].match(fnRegex);
    if (match) {
      const fnName = match[1];
      let depth = 0;
      let endIdx = i;
      for (let j = i; j < cleanLines.length; j++) {
        for (const ch of cleanLines[j]) {
          if (ch === '{') depth++;
          else if (ch === '}') depth--;
        }
        endIdx = j;
        if (depth === 0 && j > i) break;
      }

      const cleanBlock = cleanLines.slice(i, endIdx + 1).join('\n');
      const isInitHelper =
        (/^(init|setup)/i.test(fnName) || /_init$/i.test(fnName)) &&
        !/\b(MsgReceive|MsgSend|MsgReceivePulse|ChannelCreate|ConnectAttach|pthread_setschedparam)\b/.test(
          cleanBlock
        );
      if (isInitHelper) continue;

      const prevLine = i > 0 ? lines[i - 1] : '';
      const commentMatch = prevLine.match(/Thread:\s*([A-Za-z0-9_]+)/);
      const displayName = commentMatch ? commentMatch[1] : fnName;

      rawBlocks.push({
        id: fnName,
        name: displayName,
        startLine: i + 1,
        endLine: endIdx + 1,
        block: lines.slice(i, endIdx + 1).join('\n'),
        cleanBlock,
      });
    }
  }

  // Fallback if snippet lacks function signatures
  if (rawBlocks.length === 0 && cleanCode.trim().length > 0) {
    rawBlocks.push({
      id: 'main_thread',
      name: 'Analyzed_Snippet',
      startLine: 1,
      endLine: lines.length,
      block: code,
      cleanBlock: cleanCode,
    });
  }

  // Map channel variables to owning thread & ChannelCreate flags
  const channelOwnerMap = new Map<string, string>();
  const channelFixedMap = new Map<string, boolean>();
  const coidTargetMap = new Map<string, string>();

  for (const rb of rawBlocks) {
    const chMatches = [...rb.cleanBlock.matchAll(/([a-zA-Z0-9_]+)\s*=\s*ChannelCreate\s*\(([^)]*)\)/g)];
    for (const m of chMatches) {
      channelOwnerMap.set(m[1], rb.id);
      channelFixedMap.set(m[1], /\b_NTO_CHF_FIXED_PRIORITY\b/.test(m[2]));
    }
  }

  // Build thread nodes & per-thread metadata
  const threadReceiveVars = new Map<string, string>();
  const threadHasSlowIo = new Map<string, { line: number; call: string }>();

  for (const rb of rawBlocks) {
    const prioMatch = rb.cleanBlock.match(/\.sched_priority\s*=\s*(\d+)/);
    const prevComment = rb.startLine > 1 ? lines[rb.startLine - 2] : '';
    const commentPrio = prevComment.match(/prio\s*=\s*(\d+)/);
    const basePriority = prioMatch
      ? Math.min(255, Math.max(1, parseInt(prioMatch[1], 10)))
      : commentPrio
      ? Math.min(255, Math.max(1, parseInt(commentPrio[1], 10)))
      : 64;

    let policy: IpcThreadNode['policy'] = 'SCHED_OTHER';
    if (/\bSCHED_FIFO\b/.test(rb.cleanBlock)) policy = 'SCHED_FIFO';
    else if (/\bSCHED_RR\b/.test(rb.cleanBlock)) policy = 'SCHED_RR';
    else if (/\bSCHED_SPORADIC\b/.test(rb.cleanBlock)) policy = 'SCHED_SPORADIC';

    const isServer = /\b(MsgReceive|MsgReceivePulse|ChannelCreate)\b/.test(rb.cleanBlock);
    const isClient = /\b(MsgSend|MsgSendv|MsgSendPulse|ConnectAttach)\b/.test(rb.cleanBlock);
    const role: IpcThreadNode['role'] =
      isServer && isClient ? 'hybrid' : isServer ? 'server' : 'client';

    const usesTimeout = /\bTimerTimeout\b/.test(rb.cleanBlock);
    const channelFlags: string[] = [];
    if (/\b_NTO_CHF_FIXED_PRIORITY\b/.test(rb.cleanBlock)) channelFlags.push('_NTO_CHF_FIXED_PRIORITY');
    if (/\b_NTO_CHF_DISCONNECT\b/.test(rb.cleanBlock)) channelFlags.push('_NTO_CHF_DISCONNECT');

    const mutexIssues: string[] = [];

    // Per-mutex PTHREAD_PRIO_INHERIT check
    const lockMatches = [
      ...rb.cleanBlock.matchAll(
        /\bpthread_mutex_(?:lock|timedlock)\s*\(\s*&?\s*([a-zA-Z0-9_]+)\b/g
      ),
    ];
    const checkedMutexes = new Set<string>();
    for (const lm of lockMatches) {
      const mtxVar = lm[1];
      if (checkedMutexes.has(mtxVar)) continue;
      checkedMutexes.add(mtxVar);
      const initInfo = mutexInitMap.get(mtxVar);
      if (!initInfo || !initInfo.hasPrioInherit) {
        const issueDesc = !initInfo
          ? `Mutex "${mtxVar}" locked without pthread_mutexattr_setprotocol(..., PTHREAD_PRIO_INHERIT) + pthread_mutex_init()`
          : initInfo.staticInit
          ? `Mutex "${mtxVar}" uses PTHREAD_MUTEX_INITIALIZER (lacks PTHREAD_PRIO_INHERIT)`
          : `Mutex "${mtxVar}" initialized with "${initInfo.attrVar ?? 'NULL'}" without PTHREAD_PRIO_INHERIT`;
        mutexIssues.push(issueDesc);
      }
    }

    if (/\bpthread_cond_(?:wait|timedwait)\b/.test(rb.cleanBlock)) {
      mutexIssues.push('Condition variable wait inside thread (no kernel priority inheritance)');
    }

    // Track ConnectAttach targets inside this thread
    const coidMatches = [
      ...rb.cleanBlock.matchAll(
        /([a-zA-Z0-9_]+)\s*=\s*ConnectAttach\s*\([^,]+,[^,]+,\s*([a-zA-Z0-9_]+)/g
      ),
    ];
    for (const cm of coidMatches) {
      const targetThreadId = channelOwnerMap.get(cm[2]);
      if (targetThreadId) {
        coidTargetMap.set(`${rb.id}:${cm[1]}`, targetThreadId);
      }
    }

    // Track rcvid variable if MsgReceive is used
    const rcvMatch = rb.cleanBlock.match(/([a-zA-Z0-9_]+)\s*=\s*MsgReceive\s*\(/);
    if (rcvMatch) {
      threadReceiveVars.set(rb.id, rcvMatch[1]);
    }

    threads.push({
      id: rb.id,
      name: rb.name,
      role,
      basePriority,
      effectivePriority: basePriority,
      policy,
      line: rb.startLine,
      usesTimeout,
      channelFlags,
      mutexIssues,
    });
  }

  const threadMap = new Map(threads.map((t) => [t.id, t]));

  // Pass 1: Analyze per-path MsgSend / TimerTimeout, mutexes, condvars, MsgReceive loops, and build IPC edges
  for (const rb of rawBlocks) {
    const cleanBlockLines = rb.cleanBlock.split('\n');
    const origBlockLines = rb.block.split('\n');
    const sourceThread = threadMap.get(rb.id)!;

    // 1) SCHED_RR on high-priority RT loop (>= 180)
    if (sourceThread.policy === 'SCHED_RR' && sourceThread.basePriority >= 180) {
      rawFindings.push({
        id: `ipc-rr-${rb.id}`,
        ruleId: 'TG-IPC-005',
        module: 'IPC',
        severity: 'WARNING',
        title: `SCHED_RR used on high-priority thread ${sourceThread.name} (prio ${sourceThread.basePriority})`,
        line: rb.startLine,
        evidence: `Thread ${sourceThread.name} runs SCHED_RR at priority ${sourceThread.basePriority}`,
        implication:
          'SCHED_RR enforces round-robin time-slicing among equal-priority peers, introducing preemption jitter at quantum boundaries.',
        remediation:
          'Use SCHED_FIFO for hard real-time actuator and sensor fusion loops to guarantee run-to-completion / explicit blocking semantics.',
      });
    }

    // 2) _NTO_CHF_FIXED_PRIORITY on server channel
    if (sourceThread.channelFlags.includes('_NTO_CHF_FIXED_PRIORITY')) {
      const chLineOffset = cleanBlockLines.findIndex((l) => /\b_NTO_CHF_FIXED_PRIORITY\b/.test(l));
      const chLine = chLineOffset >= 0 ? rb.startLine + chLineOffset : rb.startLine;
      rawFindings.push({
        id: `ipc-fixed-prio-${rb.id}`,
        ruleId: 'TG-IPC-004',
        module: 'IPC',
        severity: 'CRITICAL',
        title: `_NTO_CHF_FIXED_PRIORITY disables native QNX IPC priority inheritance`,
        line: chLine,
        evidence: `${sourceThread.name}: ${lines[chLine - 1]?.trim() ?? 'ChannelCreate(_NTO_CHF_FIXED_PRIORITY)'}`,
        implication:
          'Disabling priority inheritance prevents high-priority callers from boosting this server thread during MsgSend(), enabling unbounded priority inversion from medium-priority threads.',
        remediation:
          'Remove _NTO_CHF_FIXED_PRIORITY (use ChannelCreate(0) or _NTO_CHF_DISCONNECT) so QNX Neutrino propagates caller priority automatically.',
      });
    }

    // 3) Per-mutex PTHREAD_PRIO_INHERIT verification
    const seenMutexLines = new Set<string>();
    cleanBlockLines.forEach((bLine, offset) => {
      const lockMatch = bLine.match(
        /\b(pthread_mutex_(?:lock|timedlock))\s*\(\s*&?\s*([a-zA-Z0-9_]+)\b/
      );
      if (!lockMatch) return;
      const mtxVar = lockMatch[2];
      if (seenMutexLines.has(mtxVar)) return;
      seenMutexLines.add(mtxVar);
      const initInfo = mutexInitMap.get(mtxVar);
      if (!initInfo || !initInfo.hasPrioInherit) {
        const absLine = rb.startLine + offset;
        const insideServerLoop = /\bMsgReceive\b/.test(rb.cleanBlock);
        const detail = !initInfo
          ? `no pthread_mutex_init(&${mtxVar}, &attr) with PTHREAD_PRIO_INHERIT found`
          : initInfo.staticInit
          ? `initialized with PTHREAD_MUTEX_INITIALIZER (lacks PTHREAD_PRIO_INHERIT)`
          : `pthread_mutex_init(&${mtxVar}, ${initInfo.attrVar ?? 'NULL'}) lacks PTHREAD_PRIO_INHERIT protocol`;
        rawFindings.push({
          id: `ipc-mutex-pi-${rb.id}-${mtxVar}`,
          ruleId: 'TG-IPC-002',
          module: 'IPC',
          severity: insideServerLoop || sourceThread.basePriority >= 150 ? 'CRITICAL' : 'WARNING',
          title: `Non-inheriting mutex "${mtxVar}" locked in ${sourceThread.name}`,
          line: absLine,
          evidence: `${origBlockLines[offset]?.trim() ?? bLine.trim()} (${detail})`,
          implication:
            'Even though QNX MsgSend() natively propagates client priority to the server thread, locking a mutex without PTHREAD_PRIO_INHERIT breaks the priority inheritance chain if a lower-priority holder is preempted.',
          remediation:
            `Initialize pthread_mutexattr_t attr via pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) and pass &attr to pthread_mutex_init(&${mtxVar}, &attr).`,
        });
      }
    });

    // 4) Condition-variable synchronization risk detection
    cleanBlockLines.forEach((bLine, offset) => {
      const condMatch = bLine.match(/\b(pthread_cond_(?:wait|timedwait))\s*\(/);
      if (!condMatch) return;
      const absLine = rb.startLine + offset;
      const insideServerLoop = /\bMsgReceive\b/.test(rb.cleanBlock);
      const isUntimed = condMatch[1] === 'pthread_cond_wait';
      rawFindings.push({
        id: `ipc-condvar-${rb.id}-${absLine}`,
        ruleId: 'TG-IPC-007',
        module: 'IPC',
        severity: insideServerLoop ? 'CRITICAL' : 'WARNING',
        title: `${condMatch[1]}() inside ${sourceThread.name}${insideServerLoop ? ' IPC server loop' : ''}`,
        line: absLine,
        evidence: origBlockLines[offset]?.trim() ?? bLine.trim(),
        implication:
          'POSIX condition variables have no priority inheritance because the kernel cannot identify which thread will signal the condvar. Holding a condvar wait inside a MsgReceive() handler stalls callers in REPLY-BLOCKED state.',
        remediation: isUntimed
          ? 'Avoid pthread_cond_wait() inside synchronous MsgReceive() paths; use pthread_cond_timedwait(CLOCK_MONOTONIC) paired with a PTHREAD_PRIO_INHERIT mutex or decouple via non-blocking pulses.'
          : 'Ensure pthread_cond_timedwait() uses CLOCK_MONOTONIC, bounds wait below client TimerTimeout, and pairs with a PTHREAD_PRIO_INHERIT mutex.',
      });
    });

    // 5) MsgReceive loop rcvid (-1, 0, > 0) and MsgReply/MsgError path verification
    const rcvLineOffset = cleanBlockLines.findIndex((l) => /\bMsgReceive\s*\(/.test(l));
    if (rcvLineOffset >= 0) {
      const rcvVar = threadReceiveVars.get(rb.id) ?? 'rcvid';
      const afterRcvClean = cleanBlockLines.slice(rcvLineOffset + 1).join('\n');

      const checksMinusOneExplicit = new RegExp(
        `\\b${rcvVar}\\s*(?:==\\s*-1|<\\s*0)\\b`
      ).test(afterRcvClean);
      const checksZeroExplicit = new RegExp(
        `\\b${rcvVar}\\s*==\\s*0\\b|\\b_pulse\\b`
      ).test(afterRcvClean);
      const checksCombinedLeZero = new RegExp(`\\b${rcvVar}\\s*<=\\s*0\\b`).test(afterRcvClean);

      if ((!checksMinusOneExplicit || !checksZeroExplicit) && !checksCombinedLeZero) {
        const missingParts: string[] = [];
        if (!checksMinusOneExplicit) missingParts.push(`${rcvVar} == -1 (error)`);
        if (!checksZeroExplicit) missingParts.push(`${rcvVar} == 0 (_pulse)`);
        rawFindings.push({
          id: `ipc-rcvid-${rb.id}`,
          ruleId: 'TG-IPC-003',
          module: 'IPC',
          severity: 'WARNING',
          title: `Incomplete ${rcvVar} validation in ${sourceThread.name} MsgReceive loop`,
          line: rb.startLine + rcvLineOffset,
          evidence: `MsgReceive() in ${sourceThread.name} missing ${missingParts.join(' and ')} guard`,
          implication:
            'Passing rcvid == -1 or rcvid == 0 (_pulse) into MsgReply() causes ESRCH/EFAULT errors or drops kernel disconnect/timer pulses silently.',
          remediation:
            `Handle all three rcvid cases explicitly: if (${rcvVar} == -1) continue; if (${rcvVar} == 0) { handle_pulse(&msg.pulse); continue; } before processing ${rcvVar} > 0 payloads with MsgReply/MsgError.`,
        });
      } else if (checksCombinedLeZero && (!checksMinusOneExplicit || !checksZeroExplicit)) {
        rawFindings.push({
          id: `ipc-rcvid-combined-${rb.id}`,
          ruleId: 'TG-IPC-003C',
          module: 'IPC',
          severity: 'INFO',
          title: `Combined ${rcvVar} <= 0 check merges error (-1) and _pulse (0) paths in ${sourceThread.name}`,
          line: rb.startLine + rcvLineOffset,
          evidence: `${rcvVar} <= 0 skips separate errno and _pulse inspection`,
          implication:
            'While guarding against calling MsgReply() on <= 0, merging -1 and 0 prevents handling _PULSE_CODE_DISCONNECT or diagnosing MsgReceive() failures.',
          remediation:
            `Split into if (${rcvVar} == -1) { /* log errno */ continue; } and if (${rcvVar} == 0) { /* handle _pulse */ continue; } before rcvid > 0.`,
        });
      }

      const hasAnyReplyOrError = /\b(MsgReply|MsgError)\s*\(/.test(afterRcvClean);
      if (!hasAnyReplyOrError) {
        rawFindings.push({
          id: `ipc-noreply-${rb.id}`,
          ruleId: 'TG-IPC-003B',
          module: 'IPC',
          severity: 'CRITICAL',
          title: `Missing MsgReply() / MsgError() path for rcvid > 0 in ${sourceThread.name}`,
          line: rb.startLine + rcvLineOffset,
          evidence: `${sourceThread.name} calls MsgReceive() without any MsgReply() or MsgError()`,
          implication:
            'Clients whose rcvid > 0 is never replied to stay permanently stuck in REPLY-BLOCKED state until process termination or TimerTimeout(_NTO_TIMEOUT_REPLY) expiration.',
          remediation:
            `Ensure every rcvid > 0 execution path calls MsgReply(${rcvVar}, EOK, ...) or MsgError(${rcvVar}, errno).`,
        });
      } else {
        // Check early continue/return/break inside MsgReceive loop that omits MsgReply/MsgError
        for (let k = rcvLineOffset + 1; k < cleanBlockLines.length; k++) {
          const lineK = cleanBlockLines[k];
          const earlySingleLine = lineK.match(/if\s*\(([^)]+)\)\s*(continue|return\b[^;]*|break)\s*;/);
          if (earlySingleLine) {
            const cond = earlySingleLine[1];
            const isRcvGuard = new RegExp(`\\b${rcvVar}\\b|_pulse`).test(cond);
            if (!isRcvGuard) {
              rawFindings.push({
                id: `ipc-missing-reply-${rb.id}-${rb.startLine + k}`,
                ruleId: 'TG-IPC-003B',
                module: 'IPC',
                severity: 'CRITICAL',
                title: `Early ${earlySingleLine[2]} bypasses MsgReply()/MsgError() in ${sourceThread.name}`,
                line: rb.startLine + k,
                evidence: origBlockLines[k]?.trim() ?? lineK.trim(),
                implication:
                  'Exiting the loop iteration for rcvid > 0 without calling MsgReply() or MsgError() leaves the client permanently stuck in REPLY-BLOCKED state.',
                remediation:
                  `Call MsgError(${rcvVar}, EINVAL) before ${earlySingleLine[2]} on invalid message payloads.`,
              });
            }
          }
        }
      }

      // 6) Slow blocking I/O inside synchronous MsgReceive server loop
      for (let k = rcvLineOffset + 1; k < cleanBlockLines.length; k++) {
        const lineK = cleanBlockLines[k];
        const ioMatch = lineK.match(
          /\b(write|pwrite|fwrite|fflush|fsync|fdatasync|open|fopen|send|sendto|recv|recvfrom|sleep|usleep|nanosleep|delay|printf|fprintf|write_flash\w*|flush_\w+)\s*\(/
        );
        if (ioMatch) {
          threadHasSlowIo.set(rb.id, {
            line: rb.startLine + k,
            call: ioMatch[1],
          });
          break;
        }
      }
    }

    // 7) Per-call TimerTimeout one-shot state machine & IPC edge extraction
    let armedTimeout: { line: number; flags: string } | null = null;

    cleanBlockLines.forEach((bLine, offset) => {
      const absLine = rb.startLine + offset;

      // Check TimerTimeout(...) arming
      const ttMatch = bLine.match(/\bTimerTimeout\s*\(\s*[^,]+,\s*([^,]+),/);
      if (ttMatch) {
        armedTimeout = { line: absLine, flags: ttMatch[1].trim() };
      }

      // Other blocking calls consume a one-shot TimerTimeout if not consumed by MsgSend yet
      if (
        armedTimeout &&
        /\b(MsgReceive|MsgReceivePulse|pthread_mutex_(?:lock|timedlock)|pthread_cond_(?:wait|timedwait)|sleep|usleep|nanosleep|delay)\s*\(/.test(
          bLine
        )
      ) {
        armedTimeout = null;
      }

      const sendMatch = bLine.match(/\b(MsgSend|MsgSendv|MsgSendPulse)\s*\(\s*([a-zA-Z0-9_]+)/);
      if (!sendMatch) return;

      const mechRaw = sendMatch[1];
      const mech: IpcEdge['mechanism'] = mechRaw === 'MsgSendPulse' ? 'MsgSendPulse' : 'MsgSend';
      const coidVar = sendMatch[2];
      const targetId = coidTargetMap.get(`${rb.id}:${coidVar}`);
      const targetThread = targetId ? threadMap.get(targetId) : undefined;

      let hasFullTimeout = mech === 'MsgSendPulse';
      if (mech === 'MsgSend') {
        if (!armedTimeout) {
          hasFullTimeout = false;
          rawFindings.push({
            id: `ipc-unbounded-${absLine}`,
            ruleId: 'TG-IPC-001',
            module: 'IPC',
            severity: 'CRITICAL',
            title: `Unbounded synchronous ${mechRaw}() in ${sourceThread.name} without one-shot TimerTimeout()`,
            line: absLine,
            evidence: origBlockLines[offset]?.trim() ?? bLine.trim(),
            implication:
              'In QNX Neutrino, TimerTimeout() is one-shot and protects only the next blocking call. Without it, MsgSend() can block unboundedly in SEND-blocked (waiting in channel queue before server MsgReceive) or REPLY-blocked (waiting after MsgReceive until server MsgReply/MsgError).',
            remediation:
              `Arm one-shot TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL) immediately before this ${mechRaw}() call and handle rc == -1 (ETIMEDOUT).`,
          });
        } else {
          const hasSendFlag = /\b_NTO_TIMEOUT_SEND\b/.test(armedTimeout.flags);
          const hasReplyFlag = /\b_NTO_TIMEOUT_REPLY\b/.test(armedTimeout.flags);
          hasFullTimeout = hasSendFlag && hasReplyFlag;

          if (!hasFullTimeout) {
            const coveredPhase = hasSendFlag
              ? 'SEND-blocked queue wait only (REPLY-blocked phase remains unbounded)'
              : hasReplyFlag
              ? 'REPLY-blocked server wait only (SEND-blocked queue wait remains unbounded)'
              : 'neither _NTO_TIMEOUT_SEND nor _NTO_TIMEOUT_REPLY explicitly verified';
            rawFindings.push({
              id: `ipc-partial-timeout-${absLine}`,
              ruleId: 'TG-IPC-001B',
              module: 'IPC',
              severity: 'WARNING',
              title: `Partial TimerTimeout() flags on ${mechRaw}() in ${sourceThread.name}`,
              line: absLine,
              evidence: `TimerTimeout(..., ${armedTimeout.flags}, ...) guards ${coveredPhase}`,
              implication:
                'QNX distinguishes SEND-blocked (server has not called MsgReceive yet) from REPLY-blocked (server received message but has not called MsgReply). Omitting either flag leaves that blocking phase unbounded.',
              remediation:
                'Pass (_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) to TimerTimeout() to bound both channel queue entry and server reply time.',
            });
          }
          // Consume one-shot TimerTimeout!
          armedTimeout = null;
        }
      }

      if (targetThread) {
        const targetChannelFixed = targetThread.channelFlags.includes('_NTO_CHF_FIXED_PRIORITY');
        const inheritsPriority = mech === 'MsgSend' && !targetChannelFixed;

        edges.push({
          id: `edge-${rb.id}-${targetThread.id}-${absLine}`,
          fromId: rb.id,
          toId: targetThread.id,
          mechanism: mech,
          hasTimeout: hasFullTimeout,
          inheritsPriority,
          inheritedPriority: undefined,
          isBottleneck: false,
          reason: undefined,
        });
      }
    });
  }

  // Pass 2: True fixed-point transitive priority inheritance propagation across IPC graph
  let changed = true;
  let guard = 0;
  while (changed && guard < 32) {
    changed = false;
    guard++;
    for (const edge of edges) {
      if (!edge.inheritsPriority) continue;
      const from = threadMap.get(edge.fromId);
      const to = threadMap.get(edge.toId);
      if (!from || !to) continue;
      const propagated = from.effectivePriority;
      if (propagated > to.basePriority) {
        edge.inheritedPriority = Math.max(edge.inheritedPriority ?? 0, propagated);
      }
      if (propagated > to.effectivePriority) {
        to.effectivePriority = propagated;
        changed = true;
      }
    }
  }

  // Pass 3: Re-evaluate blocking I/O inside synchronous MsgReceive server loops & edge bottlenecks after PI propagation
  for (const [threadId, ioInfo] of threadHasSlowIo.entries()) {
    const t = threadMap.get(threadId);
    if (!t) continue;
    const isHighEffective = t.effectivePriority >= 150 || t.basePriority >= 150;
    rawFindings.push({
      id: `ipc-blocking-io-${threadId}-${ioInfo.line}`,
      ruleId: 'TG-IPC-008',
      module: 'IPC',
      severity: isHighEffective ? 'CRITICAL' : 'WARNING',
      title: `Slow blocking I/O (${ioInfo.call}) inside synchronous MsgReceive() path of ${t.name}`,
      line: ioInfo.line,
      evidence: `${lines[ioInfo.line - 1]?.trim() ?? ioInfo.call} (Effective Prio ${t.effectivePriority})`,
      implication: isHighEffective
        ? `Although QNX MsgSend() priority inheritance elevates ${t.name} from Prio ${t.basePriority} to Prio ${t.effectivePriority}, kernel priority inheritance cannot accelerate disk/flash/network I/O—callers remain REPLY-BLOCKED for the full I/O syscall latency.`
        : `Executing blocking I/O inside a MsgReceive()–MsgReply() server loop holds clients in REPLY-BLOCKED state across variable I/O delays.`,
      remediation:
        'Move blocking flash/socket/file I/O out of the MsgReceive()–MsgReply() critical section into a decoupled worker fed by a bounded lock-free ring buffer (or slogger2), replying promptly to real-time callers.',
    });
  }

  // Flag high-priority RT threads synchronously calling slow low-priority I/O servers (TG-IPC-006)
  for (const edge of edges) {
    const from = threadMap.get(edge.fromId);
    const to = threadMap.get(edge.toId);
    if (!from || !to) continue;

    const targetChannelFixed = to.channelFlags.includes('_NTO_CHF_FIXED_PRIORITY');
    const isSlowServer =
      threadHasSlowIo.has(to.id) ||
      (to.basePriority <= 50 && /(logger|slogger|telemetry|\blog\b)/i.test(`${to.id} ${to.name}`));
    const isSlowLoggerCouple =
      edge.mechanism === 'MsgSend' && from.effectivePriority >= 150 && isSlowServer;

    if (isSlowLoggerCouple) {
      // Find source line from edge id suffix
      const parts = edge.id.split('-');
      const lineNum = Number(parts[parts.length - 1]) || from.line;
      rawFindings.push({
        id: `ipc-logger-couple-${edge.id}`,
        ruleId: 'TG-IPC-006',
        module: 'IPC',
        severity: 'CRITICAL',
        title: `RT thread (${from.name}, Eff. Prio ${from.effectivePriority}) synchronously blocks on ${to.name} (Base Prio ${to.basePriority})`,
        line: lineNum,
        evidence: lineNum ? (lines[lineNum - 1]?.trim() ?? `${from.name} -> ${to.name}`) : `${from.name} -> ${to.name}`,
        implication:
          `QNX MsgSend() raises ${to.name} to Prio ${from.effectivePriority} via native priority inheritance, but ${from.name} still stalls in REPLY-BLOCKED state while ${to.name} completes slow I/O.`,
        remediation:
          'Do not blindly swap arbitrary MsgSend() payloads to MsgSendPulse(): pulses carry only an 8-bit code + 32-bit value and can overflow kernel pulse queues under bursts. Use a bounded lock-free SPSC ring buffer (shared memory) for the payload + coalesced MsgSendPulse() watermark notification (or slog2f / bounded TimerTimeout proxy if delivery ack is required).',
      });
    }

    const hasServerIo = threadHasSlowIo.has(to.id);
    edge.isBottleneck =
      isSlowLoggerCouple ||
      targetChannelFixed ||
      (edge.mechanism === 'MsgSend' && !edge.hasTimeout) ||
      to.mutexIssues.length > 0 ||
      hasServerIo;

    edge.reason = isSlowLoggerCouple
      ? 'RT loop stalls REPLY-BLOCKED waiting on slow server I/O'
      : targetChannelFixed
      ? 'Priority inheritance disabled (_NTO_CHF_FIXED_PRIORITY)'
      : edge.mechanism === 'MsgSend' && !edge.hasTimeout
      ? 'Unbounded MsgSend without full SEND+REPLY TimerTimeout()'
      : to.mutexIssues.length > 0
      ? 'Server holds non-inheriting mutex or condvar'
      : hasServerIo
      ? 'Server executes blocking I/O before MsgReply()'
      : undefined;
  }

  // Deduplicate findings deterministically
  const findings: DiagnosticFinding[] = [];
  const seenKeys = new Set<string>();
  for (const f of rawFindings) {
    const key = `${f.ruleId}:${f.line ?? 0}:${f.evidence}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    findings.push(f);
  }

  // Sort threads descending by base priority (matching RT hierarchy)
  threads.sort((a, b) => b.basePriority - a.basePriority);

  // Build technically explainable auto-remediated C/C++ example
  const { remediatedCode, remediationSummary } = generateIpcRemediation(
    code,
    lines,
    cleanLines,
    rawBlocks,
    threads,
    edges,
    mutexInitMap,
    threadReceiveVars,
    threadHasSlowIo
  );
  const remediationDiff = computeLineDiff(code, remediatedCode);

  return {
    threads,
    edges,
    findings,
    counts: computeDiagnosticCounts(findings),
    detectedPrimitives,
    priorityRangeMin: 1,
    priorityRangeMax: 255,
    remediatedCode,
    remediationSummary,
    remediationDiff,
  };
}

function generateIpcRemediation(
  _rawCode: string,
  lines: string[],
  cleanLines: string[],
  rawBlocks: { id: string; name: string; startLine: number; endLine: number }[],
  threads: IpcThreadNode[],
  edges: IpcEdge[],
  mutexInitMap: Map<string, MutexInitInfo>,
  threadReceiveVars: Map<string, string>,
  threadHasSlowIo: Map<string, { line: number; call: string }>
): { remediatedCode: string; remediationSummary: string[] } {
  const summary: string[] = [];
  const threadMap = new Map(threads.map((t) => [t.id, t]));

  // Identify missing PI mutexes
  const missingPiMutexes = new Set<string>();
  for (const t of threads) {
    for (const issue of t.mutexIssues) {
      const m = issue.match(/^Mutex "([a-zA-Z0-9_]+)"/);
      if (m) missingPiMutexes.add(m[1]);
    }
  }

  // Identify slow-logger MsgSend line numbers (never blindly replace synchronous command/ack servers)
  const slowCoupleLines = new Set<number>();
  for (const e of edges) {
    const from = threadMap.get(e.fromId);
    const to = threadMap.get(e.toId);
    const isSlowServer =
      to !== undefined &&
      (threadHasSlowIo.has(to.id) ||
        (to.basePriority <= 50 && /(logger|slogger|telemetry|\blog\b)/i.test(`${to.id} ${to.name}`)));
    if (e.mechanism === 'MsgSend' && from && to && from.effectivePriority >= 150 && isSlowServer) {
      const lineNum = Number(e.id.split('-').pop());
      if (lineNum) slowCoupleLines.add(lineNum);
    }
  }

  // Track line-level insertions/modifications by 1-based line number
  const blockByLine = new Map<number, (typeof rawBlocks)[number]>();
  for (const rb of rawBlocks) {
    for (let ln = rb.startLine; ln <= rb.endLine; ln++) {
      blockByLine.set(ln, rb);
    }
  }

  const outLines: string[] = [];
  let addedPiHelper = false;
  let piHelperInsertedAt = false;

  // Insert PI mutex init helper after #include block if any locked mutex lacks pthread_mutex_init(..., PTHREAD_PRIO_INHERIT)
  const uninitOrStaticMutexes = [...missingPiMutexes].filter((m) => {
    const info = mutexInitMap.get(m);
    return !info || info.staticInit;
  });
  const needsHelper = uninitOrStaticMutexes.length > 0;

  const lastIncludeLine = lines.reduce(
    (acc, l, idx) => (/^\s*#include\b/.test(l) ? idx + 1 : acc),
    0
  );

  // Per-function timeout state mirror
  const armedTimeoutLines = new Set<number>();
  const partialTimeoutLines = new Set<number>();
  const unboundedMsgSendLines = new Set<number>();

  for (const rb of rawBlocks) {
    let armed: number | null = null;
    for (let ln = rb.startLine; ln <= rb.endLine; ln++) {
      const cLine = cleanLines[ln - 1] ?? '';
      const tt = cLine.match(/\bTimerTimeout\s*\(\s*[^,]+,\s*([^,]+),/);
      if (tt) {
        armed = ln;
        const flags = tt[1];
        if (!(/\b_NTO_TIMEOUT_SEND\b/.test(flags) && /\b_NTO_TIMEOUT_REPLY\b/.test(flags))) {
          partialTimeoutLines.add(ln);
        }
      }
      if (
        armed !== null &&
        /\b(MsgReceive|MsgReceivePulse|pthread_mutex_(?:lock|timedlock)|pthread_cond_(?:wait|timedwait)|sleep|usleep|nanosleep|delay)\s*\(/.test(
          cLine
        )
      ) {
        armed = null;
      }
      if (/\b(MsgSend|MsgSendv)\s*\(/.test(cLine)) {
        if (armed === null) {
          unboundedMsgSendLines.add(ln);
        } else {
          armedTimeoutLines.add(armed);
          armed = null;
        }
      }
    }
  }

  const fnTimeoutDeclared = new Set<string>();
  const fnPiInitCalled = new Set<string>();
  const fnRcvGuardsInserted = new Set<string>();

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    let line = lines[idx];
    const clean = cleanLines[idx] ?? '';
    const indent = line.match(/^\s*/)?.[0] ?? '';
    const rb = blockByLine.get(lineNum);
    const thread = rb ? threadMap.get(rb.id) : undefined;

    // Update pthread_mutex_init(&mtx, NULL) -> PI attr if present
    const initNullMatch = clean.match(
      /\bpthread_mutex_init\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*,\s*(NULL|0)\s*\)/
    );
    if (initNullMatch && missingPiMutexes.has(initNullMatch[1])) {
      const mtxVar = initNullMatch[1];
      outLines.push(`${indent}pthread_mutexattr_t tg_pi_attr_${mtxVar};`);
      outLines.push(`${indent}pthread_mutexattr_init(&tg_pi_attr_${mtxVar});`);
      outLines.push(
        `${indent}pthread_mutexattr_setprotocol(&tg_pi_attr_${mtxVar}, PTHREAD_PRIO_INHERIT);`
      );
      line = line.replace(/\b(NULL|0)\b(?=\s*\))/, `&tg_pi_attr_${mtxVar}`);
      summary.push(
        `Configured pthread_mutexattr_setprotocol(&tg_pi_attr_${mtxVar}, PTHREAD_PRIO_INHERIT) for mutex "${mtxVar}".`
      );
    }

    // Replace _NTO_CHF_FIXED_PRIORITY in ChannelCreate()
    if (/\b_NTO_CHF_FIXED_PRIORITY\b/.test(clean) && /\bChannelCreate\s*\(/.test(clean)) {
      if (/\|\s*_NTO_CHF_FIXED_PRIORITY|_NTO_CHF_FIXED_PRIORITY\s*\|/.test(line)) {
        line = line
          .replace(/\s*\|\s*_NTO_CHF_FIXED_PRIORITY\b/, '')
          .replace(/\b_NTO_CHF_FIXED_PRIORITY\s*\|\s*/, '');
      } else {
        line = line.replace(
          /\b_NTO_CHF_FIXED_PRIORITY\b/,
          '0 /* TIMEGUARD: QNX native MsgSend() priority inheritance enabled */'
        );
      }
      summary.push(
        `Removed _NTO_CHF_FIXED_PRIORITY in ${thread?.name ?? 'ChannelCreate'} to restore native QNX IPC priority inheritance.`
      );
    }

    // Upgrade SCHED_RR -> SCHED_FIFO for high-priority RT threads (>= 180)
    if (thread && thread.basePriority >= 180 && /\bSCHED_RR\b/.test(clean)) {
      line = line.replace(/\bSCHED_RR\b/g, 'SCHED_FIFO');
      summary.push(
        `Upgraded ${thread.name} (prio ${thread.basePriority}) from SCHED_RR to SCHED_FIFO to prevent quantum-slice preemption jitter.`
      );
    }

    // Fix partial TimerTimeout flags -> _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY
    if (partialTimeoutLines.has(lineNum)) {
      line = line.replace(
        /(\bTimerTimeout\s*\(\s*[^,]+,\s*)([^,]+)(,)/,
        '$1_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY$3'
      );
      summary.push(
        `Updated TimerTimeout() at line ${lineNum} to guard both SEND-blocked and REPLY-blocked phases (_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY).`
      );
    }

    // Replace slow-logger MsgSend with bounded SPSC ring buffer + coalesced pulse notification
    if (slowCoupleLines.has(lineNum)) {
      const m = clean.match(/\bMsgSend\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*([^,]+),/);
      const coidVar = m?.[1] ?? 'logger_coid';
      const payloadPtr = m?.[2]?.trim() ?? '&log_pkt';
      outLines.push(
        `${indent}/* TIMEGUARD: Decoupled telemetry — MsgSendPulse carries only 8-bit code + 32-bit value;`
      );
      outLines.push(
        `${indent} * buffer full payload in bounded lock-free ring and coalesce watermark pulses to avoid pulse-queue overflow. */`
      );
      outLines.push(`${indent}if (ring_enqueue_nonblocking(&g_telem_ring, ${payloadPtr})) {`);
      outLines.push(
        `${indent}    MsgSendPulse(${coidVar}, 15, PULSE_CODE_TELEMETRY, g_telem_ring.write_seq);`
      );
      outLines.push(`${indent}} else {`);
      outLines.push(`${indent}    g_telem_ring.dropped_count++; /* Explicit backpressure accounting */`);
      outLines.push(`${indent}}`);
      summary.push(
        `Decoupled slow-logger MsgSend(${coidVar}, ...) at line ${lineNum} via bounded SPSC ring buffer + coalesced MsgSendPulse() watermark (accounting for 32-bit pulse payload limit and queue overflow).`
      );
      continue;
    }

    // Guard unbounded MsgSend with one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY)
    if (unboundedMsgSendLines.has(lineNum) && rb) {
      if (!fnTimeoutDeclared.has(rb.id)) {
        outLines.push(
          `${indent}uint64_t tg_timeout_ns = 1500000ULL; /* TIMEGUARD: 1.5 ms bounded SEND+REPLY wait */`
        );
        fnTimeoutDeclared.add(rb.id);
      }
      outLines.push(
        `${indent}TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &tg_timeout_ns, NULL);`
      );
      summary.push(
        `Armed one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) before MsgSend() at line ${lineNum}.`
      );
    }

    // Insert MsgError before early continue inside MsgReceive loop
    if (rb && threadReceiveVars.has(rb.id)) {
      const rcvVar = threadReceiveVars.get(rb.id)!;
      const earlyMatch = clean.match(/if\s*\(([^)]+)\)\s*(continue|return\b[^;]*|break)\s*;/);
      if (earlyMatch && !new RegExp(`\\b${rcvVar}\\b|_pulse`).test(earlyMatch[1])) {
        line = `${indent}if (${earlyMatch[1].trim()}) { MsgError(${rcvVar}, EINVAL); ${earlyMatch[2]}; } /* TIMEGUARD: Unblock client on error */`;
        summary.push(
          `Added MsgError(${rcvVar}, EINVAL) before early ${earlyMatch[2]} at line ${lineNum} so callers do not stall REPLY-BLOCKED.`
        );
      }
    }

    // Annotate slow blocking I/O inside synchronous MsgReceive server loop
    if (rb && threadHasSlowIo.get(rb.id)?.line === lineNum) {
      outLines.push(
        `${indent}/* TIMEGUARD: Blocking I/O inside synchronous MsgReceive() stalls REPLY-BLOCKED clients; offload to async worker / bounded ring buffer */`
      );
      summary.push(
        `Flagged blocking I/O (${threadHasSlowIo.get(rb.id)?.call}) inside ${rb.name} MsgReceive() reply path at line ${lineNum}.`
      );
    }

    // Insert PI mutex helper at top of file if no #include exists
    if (needsHelper && !piHelperInsertedAt && lastIncludeLine === 0 && idx === 0) {
      outLines.push('/* TIMEGUARD Remediation: Initialize mutexes with PTHREAD_PRIO_INHERIT */');
      outLines.push('static void timeguard_init_pi_mutexes(void) {');
      outLines.push('    pthread_mutexattr_t tg_pi_attr;');
      outLines.push('    pthread_mutexattr_init(&tg_pi_attr);');
      outLines.push('    pthread_mutexattr_setprotocol(&tg_pi_attr, PTHREAD_PRIO_INHERIT);');
      for (const m of uninitOrStaticMutexes) {
        outLines.push(`    pthread_mutex_init(&${m}, &tg_pi_attr);`);
      }
      outLines.push('    pthread_mutexattr_destroy(&tg_pi_attr);');
      outLines.push('}');
      outLines.push('');
      addedPiHelper = true;
      piHelperInsertedAt = true;
      summary.push(
        `Added timeguard_init_pi_mutexes() using pthread_mutexattr_setprotocol(&tg_pi_attr, PTHREAD_PRIO_INHERIT) for [${uninitOrStaticMutexes.join(', ')}].`
      );
    }

    outLines.push(line);

    if (needsHelper && !piHelperInsertedAt && lastIncludeLine > 0 && lineNum === lastIncludeLine) {
      outLines.push('');
      outLines.push('/* TIMEGUARD Remediation: Initialize mutexes with PTHREAD_PRIO_INHERIT */');
      outLines.push('static void timeguard_init_pi_mutexes(void) {');
      outLines.push('    pthread_mutexattr_t tg_pi_attr;');
      outLines.push('    pthread_mutexattr_init(&tg_pi_attr);');
      outLines.push('    pthread_mutexattr_setprotocol(&tg_pi_attr, PTHREAD_PRIO_INHERIT);');
      for (const m of uninitOrStaticMutexes) {
        outLines.push(`    pthread_mutex_init(&${m}, &tg_pi_attr);`);
      }
      outLines.push('    pthread_mutexattr_destroy(&tg_pi_attr);');
      outLines.push('}');
      addedPiHelper = true;
      piHelperInsertedAt = true;
      summary.push(
        `Added timeguard_init_pi_mutexes() using pthread_mutexattr_setprotocol(&tg_pi_attr, PTHREAD_PRIO_INHERIT) for [${uninitOrStaticMutexes.join(', ')}].`
      );
    }

    if (addedPiHelper && rb && lineNum === rb.startLine && !fnPiInitCalled.has(rb.id)) {
      const lockedInThread = uninitOrStaticMutexes.filter((m) =>
        new RegExp(`\\bpthread_mutex_(?:lock|timedlock)\\s*\\(\\s*&?\\s*${m}\\b`).test(
          cleanLines.slice(rb.startLine - 1, rb.endLine).join('\n')
        )
      );
      if (lockedInThread.length > 0) {
        outLines.push('    timeguard_init_pi_mutexes(); /* Ensure PTHREAD_PRIO_INHERIT before locking */');
        fnPiInitCalled.add(rb.id);
      }
    }

    // Insert missing rcvid == -1 and rcvid == 0 (_pulse) guards right after MsgReceive()
    if (rb && /\bMsgReceive\s*\(/.test(clean) && !fnRcvGuardsInserted.has(rb.id)) {
      const rcvVar = threadReceiveVars.get(rb.id) ?? 'rcvid';
      const fnCleanAfter = cleanLines.slice(idx + 1, rb.endLine).join('\n');
      const hasMinusOne = new RegExp(`\\b${rcvVar}\\s*(?:==\\s*-1|<\\s*0|<=\\s*0)\\b`).test(
        fnCleanAfter
      );
      const hasPulse = new RegExp(`\\b${rcvVar}\\s*(?:==\\s*0|<=\\s*0)\\b|\\b_pulse\\b`).test(
        fnCleanAfter
      );

      if (!hasMinusOne) {
        outLines.push(`${indent}if (${rcvVar} == -1) continue; /* TIMEGUARD: Handle MsgReceive error */`);
        summary.push(`Added ${rcvVar} == -1 error guard in ${rb.name}.`);
      }
      if (!hasPulse) {
        outLines.push(
          `${indent}if (${rcvVar} == 0) { /* handle _pulse (e.g. _PULSE_CODE_DISCONNECT) */ continue; }`
        );
        summary.push(`Added ${rcvVar} == 0 (_pulse) guard in ${rb.name}.`);
      }
      fnRcvGuardsInserted.add(rb.id);
    }

    // Append MsgReply if MsgReceive loop lacked any MsgReply or MsgError completely
    if (rb && threadReceiveVars.has(rb.id) && lineNum === rb.endLine) {
      const fnClean = cleanLines.slice(rb.startLine - 1, rb.endLine).join('\n');
      if (!/\b(MsgReply|MsgError)\s*\(/.test(fnClean)) {
        const rcvVar = threadReceiveVars.get(rb.id)!;
        const insertAt = outLines.length - 1;
        outLines.splice(
          insertAt,
          0,
          `        MsgReply(${rcvVar}, EOK, NULL, 0); /* TIMEGUARD: Guarantee rcvid > 0 reply */`
        );
        summary.push(`Inserted MsgReply(${rcvVar}, EOK, NULL, 0) in ${rb.name} for rcvid > 0.`);
      }
    }
  }

  return {
    remediatedCode: outLines.join('\n'),
    remediationSummary: summary,
  };
}
