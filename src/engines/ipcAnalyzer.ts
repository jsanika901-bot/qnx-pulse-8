import {
  DiagnosticFinding,
  IpcAnalysisResult,
  IpcEdge,
  IpcPrimitiveCount,
  IpcRemediatedMetrics,
  IpcThreadNode,
} from '../types/qnx';
import { computeDiagnosticCounts, computeLineDiff } from './diffUtils';

const PRIMITIVES = [
  'ChannelCreate',
  'ChannelDestroy',
  'ConnectAttach',
  'ConnectDetach',
  'MsgSend',
  'MsgSendv',
  'MsgSendPulse',
  'MsgReceive',
  'MsgReceivePulse',
  'MsgReply',
  'MsgError',
  'TimerTimeout',
  'pthread_create',
  'pthread_join',
  'pthread_setschedparam',
  'SCHED_FIFO',
  'SCHED_RR',
  'SCHED_SPORADIC',
  'pthread_once',
  'pthread_mutexattr_init',
  'pthread_mutexattr_setprotocol',
  'PTHREAD_PRIO_INHERIT',
  'pthread_mutex_init',
  'pthread_mutexattr_destroy',
  'pthread_mutex_lock',
  'pthread_mutex_unlock',
  'pthread_cond_wait',
  'pthread_cond_timedwait',
  '_NTO_CHF_FIXED_PRIORITY',
  '_NTO_CHF_DISCONNECT',
];

function stripCommentsPreserveLines(code: string): string {
  // Replace block comments while keeping exact newline counts so line numbers stay 1:1
  const noBlock = code.replace(/\/\*[\s\S]*?\*\//g, (match) =>
    match.replace(/[^\n]/g, ' ')
  );
  // Strip line comments
  return noBlock.replace(/\/\/[^\n]*/g, '');
}

function stripCommentsAndStringsPreserveLines(code: string): string {
  return code.replace(
    /\/\*[\s\S]*?\*\/|\/\/[^\n]*|"(?:\\[\s\S]|[^"\\\n])*"|'(?:\\[\s\S]|[^'\\\n])*'/g,
    (match) => match.replace(/[^\n]/g, ' ')
  );
}

interface MutexInitInfo {
  initialized: boolean;
  hasPrioInherit: boolean;
  attrVar?: string;
  staticInit?: boolean;
  line: number;
}

export function analyzeIpcCode(
  code: string,
  options: { skipRemediatedVerification?: boolean } = {}
): IpcAnalysisResult {
  const lines = code.split(/\r?\n/);
  const cleanCode = stripCommentsPreserveLines(code);
  const cleanLines = cleanCode.split(/\r?\n/);
  const primitiveCleanLines = stripCommentsAndStringsPreserveLines(code).split(/\r?\n/);

  const rawFindings: DiagnosticFinding[] = [];
  const threads: IpcThreadNode[] = [];
  const edges: IpcEdge[] = [];

  // Track primitive counts & line numbers (ignoring comments and string literals)
  const detectedPrimitives: IpcPrimitiveCount[] = PRIMITIVES.map((prim) => {
    const lineNums: number[] = [];
    const regex = new RegExp(`\\b${prim}\\b`, 'g');
    let totalCount = 0;
    primitiveCleanLines.forEach((line, i) => {
      const matches = line.match(regex);
      if (matches && matches.length > 0) {
        totalCount += matches.length;
        lineNums.push(i + 1);
      }
    });
    return { primitive: prim, count: totalCount, lines: lineNums };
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
      if (/^timeguard_/i.test(fnName)) continue;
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

    // Track ConnectAttach / timeguard_acquire_channel_coid targets inside this thread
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
    const helperCoidMatches = [
      ...rb.cleanBlock.matchAll(
        /\btimeguard_acquire_channel_coid\s*\(\s*&\s*([a-zA-Z0-9_]+)\s*,[^,]+,[^,]+,[^,]+,\s*&\s*([a-zA-Z0-9_]+)/g
      ),
    ];
    for (const hm of helperCoidMatches) {
      const targetThreadId = channelOwnerMap.get(hm[1]);
      if (targetThreadId) {
        coidTargetMap.set(`${rb.id}:${hm[2]}`, targetThreadId);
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
        // Check single-line AND multi-line early continue/return/break inside MsgReceive loop omitting MsgReply/MsgError
        const repliedEnclosingScopes: { end: number; afterLine: number }[] = [];
        for (let k = rcvLineOffset + 1; k < cleanBlockLines.length; k++) {
          while (
            repliedEnclosingScopes.length > 0 &&
            k > repliedEnclosingScopes[repliedEnclosingScopes.length - 1].end
          ) {
            repliedEnclosingScopes.pop();
          }
          const alreadyRepliedInEnclosing = repliedEnclosingScopes.some(
            (s) => k > s.afterLine && k <= s.end
          );

          const lineK = cleanBlockLines[k];
          const ifBlockMatch = lineK.match(/^\s*if\s*\(([^)]+)\)\s*\{/);
          if (ifBlockMatch) {
            const cond = ifBlockMatch[1];
            const isRcvGuard = new RegExp(`\\b${rcvVar}\\b|_pulse`).test(cond);
            let blockDepth = 0;
            let blockEnd = k;
            let firstDirectReplyLine = -1;
            for (let m = k; m < cleanBlockLines.length; m++) {
              if (blockDepth === 1 && firstDirectReplyLine === -1 && /\b(MsgReply|MsgError)\s*\(/.test(cleanBlockLines[m])) {
                firstDirectReplyLine = m;
              }
              for (const ch of cleanBlockLines[m]) {
                if (ch === '{') blockDepth++;
                else if (ch === '}') blockDepth--;
              }
              blockEnd = m;
              if (blockDepth <= 0) break;
            }
            if (isRcvGuard) {
              k = blockEnd;
              continue;
            }
            const subBlock = cleanBlockLines.slice(k, blockEnd + 1).join('\n');
            const exitMatch = subBlock.match(/\b(continue|return|break)\b\s*(?:[^;]*);/);
            if (exitMatch && !/\b(MsgReply|MsgError)\s*\(/.test(subBlock) && !alreadyRepliedInEnclosing) {
              rawFindings.push({
                id: `ipc-missing-reply-${rb.id}-${rb.startLine + k}`,
                ruleId: 'TG-IPC-003B',
                module: 'IPC',
                severity: 'CRITICAL',
                title: `Early ${exitMatch[1]} block bypasses MsgReply()/MsgError() in ${sourceThread.name}`,
                line: rb.startLine + k,
                evidence: origBlockLines[k]?.trim() ?? lineK.trim(),
                implication:
                  'Exiting the loop iteration for rcvid > 0 without calling MsgReply() or MsgError() leaves the client permanently stuck in REPLY-BLOCKED state.',
                remediation:
                  `Call MsgError(${rcvVar}, EINVAL) before ${exitMatch[1]} on invalid message payloads.`,
              });
            } else if (firstDirectReplyLine >= 0) {
              repliedEnclosingScopes.push({ end: blockEnd, afterLine: firstDirectReplyLine });
            }
            continue;
          }

          const earlySingleLine = lineK.match(/if\s*\(([^)]+)\)\s*(continue|return\b[^;]*|break)\s*;/);
          if (earlySingleLine && !alreadyRepliedInEnclosing) {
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

      // 6) Slow blocking I/O inside synchronous MsgReceive–MsgReply critical section (before caller is unblocked via MsgReply/MsgError)
      let replyLineOffset = -1;
      for (let k = cleanBlockLines.length - 1; k > rcvLineOffset; k--) {
        if (/\b(MsgReply|MsgError)\s*\(/.test(cleanBlockLines[k])) {
          replyLineOffset = k;
          break;
        }
      }
      const ioScanLimit = replyLineOffset > rcvLineOffset ? replyLineOffset : cleanBlockLines.length;
      const scopeReplied = new Map<number, boolean>([[0, false]]);
      let ioDepth = 0;
      for (let k = rcvLineOffset + 1; k < ioScanLimit; k++) {
        const lineK = cleanBlockLines[k];
        const curReplied = scopeReplied.get(ioDepth) ?? false;
        const ioMatch = !curReplied
          ? lineK.match(
              /\b(write|pwrite|fwrite|fflush|fsync|fdatasync|open|fopen|send|sendto|recv|recvfrom|sleep|usleep|nanosleep|delay|printf|fprintf|write_flash\w*|flush_\w+)\s*\(/
            )
          : null;
        if (ioMatch) {
          threadHasSlowIo.set(rb.id, {
            line: rb.startLine + k,
            call: ioMatch[1],
          });
          break;
        }
        if (/\b(MsgReply|MsgError)\s*\(/.test(lineK)) {
          scopeReplied.set(ioDepth, true);
        }
        for (const ch of lineK) {
          if (ch === '{') {
            const parentReplied = scopeReplied.get(ioDepth) ?? false;
            ioDepth++;
            scopeReplied.set(ioDepth, parentReplied);
          } else if (ch === '}') {
            scopeReplied.delete(ioDepth);
            ioDepth = Math.max(0, ioDepth - 1);
          }
        }
      }
    }

    // 7) Per-call TimerTimeout one-shot state machine & IPC edge extraction
    let armedTimeout: { line: number; flags: string } | null = null;
    let ttBraceDepth = 0;
    let ttFailBranchDepth: number | null = null;

    cleanBlockLines.forEach((bLine, offset) => {
      const absLine = rb.startLine + offset;

      // Check TimerTimeout(...) arming (including failure-guarded `if (TimerTimeout(...) == -1) { ... }`)
      const ttMatch = bLine.match(/\bTimerTimeout\s*\(\s*[^,]+,\s*([^,]+),/);
      if (ttMatch) {
        armedTimeout = { line: absLine, flags: ttMatch[1].trim() };
        if (/\bif\s*\([^)]*\bTimerTimeout\s*\([^)]*\)\s*(?:==\s*-1|<\s*0)\s*\)\s*\{/.test(bLine)) {
          ttFailBranchDepth = ttBraceDepth;
        }
      }

      // Other blocking calls consume a one-shot TimerTimeout if on the active fallthrough path (outside `if (TimerTimeout(...) == -1)` error-only branch)
      if (
        armedTimeout &&
        ttFailBranchDepth === null &&
        /\b(MsgReceive|MsgReceivePulse|pthread_mutex_(?:lock|timedlock)|pthread_cond_(?:wait|timedwait)|sleep|usleep|nanosleep|delay)\s*\(/.test(
          bLine
        )
      ) {
        armedTimeout = null;
      }

      for (const ch of bLine) {
        if (ch === '{') ttBraceDepth++;
        else if (ch === '}') {
          ttBraceDepth = Math.max(0, ttBraceDepth - 1);
          if (ttFailBranchDepth !== null && ttBraceDepth <= ttFailBranchDepth) {
            ttFailBranchDepth = null;
          }
        }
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
          const inlineSendChecked = /\bif\s*\([^)]*(?:MsgSend|MsgSendv)\s*\(/.test(bLine);
          const assignMatch = bLine.match(/\b([a-zA-Z0-9_]+)\s*=\s*(?:MsgSend|MsgSendv)\s*\(/);
          const lookahead = cleanBlockLines.slice(offset + 1, offset + 6).join('\n');
          const assignChecked = assignMatch
            ? new RegExp(`\\b${assignMatch[1]}\\s*(?:==\\s*-1|<\\s*0|<=\\s*-1)`).test(lookahead)
            : false;

          if (!inlineSendChecked && !assignChecked) {
            rawFindings.push({
              id: `ipc-unchecked-timeout-${absLine}`,
              ruleId: 'TG-IPC-009',
              module: 'IPC',
              severity: 'WARNING',
              title: `Bounded ${mechRaw}() return value unchecked for -1 (ETIMEDOUT) in ${sourceThread.name}`,
              line: absLine,
              evidence: origBlockLines[offset]?.trim() ?? bLine.trim(),
              implication:
                'When TimerTimeout() expires, MsgSend() returns -1 with errno == ETIMEDOUT and leaves any reply buffer unpopulated. Proceeding without checking rc == -1 risks consuming uninitialized response data.',
              remediation:
                `Assign \`int rc = ${mechRaw}(...);\` and immediately handle \`if (rc == -1) { ... }\` (after unlocking any held mutexes) before consuming the reply buffer.`,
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

  // Pass 4: Audit mutex-unlock error branches, external target dependencies, placeholder structs, and SPSC assumptions
  for (const rb of rawBlocks) {
    const cleanBlockLines = rb.cleanBlock.split('\n');
    const sourceThread = threadMap.get(rb.id);
    for (let k = 0; k < cleanBlockLines.length; k++) {
      const cLine = cleanBlockLines[k];
      if (/\bif\s*\([^)]*unlock[^)]*!=\s*0\b/.test(cLine)) {
        let depth = 0;
        let bEnd = k;
        for (let m = k; m < cleanBlockLines.length; m++) {
          for (const ch of cleanBlockLines[m]) {
            if (ch === '{') depth++;
            else if (ch === '}') depth--;
          }
          bEnd = m;
          if (depth <= 0 && m >= k) break;
        }
        const subBlock = cleanBlockLines.slice(k, bEnd + 1).join('\n');
        if (/\bcontinue\s*;/.test(subBlock) && !/\b(break|return)\s*;/.test(subBlock)) {
          rawFindings.push({
            id: `ipc-unlock-continue-${rb.id}-${rb.startLine + k}`,
            ruleId: 'TG-IPC-011',
            module: 'IPC',
            severity: 'WARNING',
            title: `Mutex unlock failure continues loop in ${sourceThread?.name ?? rb.id}`,
            line: rb.startLine + k,
            evidence: cLine.trim(),
            implication:
              'Continuing normal loop execution after pthread_mutex_unlock() fails leaves mutex ownership unresolved and can deadlock on the next lock acquisition.',
            remediation:
              'Reply with MsgError() if holding a positive rcvid, request shutdown, and break out of the thread loop when pthread_mutex_unlock() fails.',
          });
        }
      }
    }
  }

  cleanLines.forEach((cLine, idx) => {
    const extMatch = cLine.match(/^\s*extern\s+(?:[a-zA-Z0-9_*]+\s+)+([a-zA-Z0-9_]+)\s*\(/);
    if (extMatch) {
      rawFindings.push({
        id: `ipc-extern-dep-${extMatch[1]}-${idx + 1}`,
        ruleId: 'TG-IPC-010',
        module: 'IPC',
        severity: 'INFO',
        title: `External project/hardware dependency ${extMatch[1]}() requires target linkage`,
        line: idx + 1,
        evidence: lines[idx]?.trim() ?? cLine.trim(),
        implication:
          `Implementation, worst-case execution time (WCET), blocking bounds, interruptibility, and QNX SDP 8.0 target linkage of ${extMatch[1]}() are outside this translation unit and remain NOT VERIFIED.`,
        remediation:
          `Provide the target implementation for ${extMatch[1]}() in your QNX project BSP/module; moving it off the real-time request/reply path isolates callers, while its own WCET and interruptibility remain NOT VERIFIED until measured with qcc + System Profiler.`,
      });
    }
    if (/^\s*\}\s*TgIpcMsg\s*;/.test(cLine)) {
      rawFindings.push({
        id: `ipc-placeholder-msg-${idx + 1}`,
        ruleId: 'TG-IPC-010B',
        module: 'IPC',
        severity: 'INFO',
        title: 'Placeholder IPC payload struct (TgIpcMsg) synthesized for undeclared message variables',
        line: idx + 1,
        evidence: 'typedef struct { ... } TgIpcMsg;',
        implication:
          'Message buffer types and field widths were inferred from static source accesses; wire-protocol alignment and exact payload sizes must match your target QNX IPC headers.',
        remediation:
          'Replace the synthesized TgIpcMsg definition with your canonical project IPC message header structs before compiling with qcc.',
      });
    }
    const ringMatch = cLine.match(/\bTelemSpscRing\s+([a-zA-Z0-9_]+)\b/);
    if (ringMatch && /^\s*static\s+TelemSpscRing\b/.test(cLine)) {
      rawFindings.push({
        id: `ipc-spsc-contract-${ringMatch[1]}-${idx + 1}`,
        ruleId: 'TG-IPC-012',
        module: 'IPC',
        severity: 'INFO',
        title: `SPSC telemetry ring (${ringMatch[1]}) assumes single producer and single consumer`,
        line: idx + 1,
        evidence: lines[idx]?.trim() ?? cLine.trim(),
        implication:
          'Lock-free head/tail memory ordering is valid only for strictly one producer thread and one consumer thread; adding a second RT producer would race on tail.',
        remediation:
          'Keep strictly one producer thread writing to g_telem_ring, or upgrade to per-producer SPSC rings / atomic MPSC reservation if more RT producers are added.',
      });
    }
  });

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
  const { remediatedCode, remediationSummary } = options.skipRemediatedVerification
    ? { remediatedCode: code, remediationSummary: [] }
    : generateIpcRemediation(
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
  const counts = computeDiagnosticCounts(findings);

  let remediatedCounts = counts;
  let remediatedMetrics: IpcRemediatedMetrics = {
    threads,
    edges,
    findings,
    counts,
    detectedPrimitives,
  };
  if (!options.skipRemediatedVerification && remediatedCode !== code && remediatedCode.trim().length > 0) {
    const remRes = analyzeIpcCode(remediatedCode, {
      skipRemediatedVerification: true,
    });
    remediatedCounts = remRes.counts;
    remediatedMetrics = {
      threads: remRes.threads,
      edges: remRes.edges,
      findings: remRes.findings,
      counts: remRes.counts,
      detectedPrimitives: remRes.detectedPrimitives,
    };
  }

  return {
    threads,
    edges,
    findings,
    counts,
    detectedPrimitives,
    priorityRangeMin: 1,
    priorityRangeMax: 255,
    remediatedCode,
    remediationSummary,
    remediationDiff,
    remediatedCounts,
    remediatedMetrics,
  };
}

function getReturnStmtForSignature(sigLine: string): string {
  if (/^\s*(?:static\s+)?void\s*\*/.test(sigLine)) return 'return NULL;';
  if (/^\s*(?:static\s+)?int\b/.test(sigLine)) return 'return -1;';
  if (/^\s*(?:static\s+)?void\b/.test(sigLine)) return 'return;';
  return 'return NULL;';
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
  const fullClean = cleanLines.join('\n');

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
  const targetEdgeCounts = new Map<string, { totalSync: number; decoupled: number }>();
  for (const e of edges) {
    const from = threadMap.get(e.fromId);
    const to = threadMap.get(e.toId);
    if (to && e.mechanism === 'MsgSend') {
      const rec = targetEdgeCounts.get(to.id) ?? { totalSync: 0, decoupled: 0 };
      rec.totalSync += 1;
      const isSlowServer =
        threadHasSlowIo.has(to.id) ||
        (to.basePriority <= 50 && /(logger|slogger|telemetry|\blog\b)/i.test(`${to.id} ${to.name}`));
      if (from && from.effectivePriority >= 150 && isSlowServer) {
        const lineNum = Number(e.id.split('-').pop());
        if (lineNum) slowCoupleLines.add(lineNum);
        rec.decoupled += 1;
      }
      targetEdgeCounts.set(to.id, rec);
    }
  }

  // Servers whose synchronous callers were ALL decoupled can convert cleanly to MsgReceivePulse + ring drain
  const decoupledTargetServers = new Set<string>();
  for (const [srvId, stat] of targetEdgeCounts.entries()) {
    if (stat.decoupled > 0 && stat.decoupled === stat.totalSync && threadReceiveVars.has(srvId)) {
      decoupledTargetServers.add(srvId);
    }
  }

  // Map line -> function block
  const blockByLine = new Map<number, (typeof rawBlocks)[number]>();
  for (const rb of rawBlocks) {
    for (let ln = rb.startLine; ln <= rb.endLine; ln++) {
      blockByLine.set(ln, rb);
    }
  }

  // Plan deferring blocking I/O in synchronous servers not converted to MsgReceivePulse
  const deferredIoByReplyLine = new Map<number, { lineNum: number; codeLine: string; call: string }>();
  const skippedSlowIoLines = new Set<number>();
  for (const rb of rawBlocks) {
    if (decoupledTargetServers.has(rb.id)) continue;
    const ioInfo = threadHasSlowIo.get(rb.id);
    if (!ioInfo) continue;
    let replyLn: number | null = null;
    for (let ln = ioInfo.line + 1; ln <= rb.endLine; ln++) {
      if (/\bMsgReply\s*\(/.test(cleanLines[ln - 1] ?? '')) {
        replyLn = ln;
        break;
      }
    }
    if (replyLn !== null) {
      deferredIoByReplyLine.set(replyLn, {
        lineNum: ioInfo.line,
        codeLine: lines[ioInfo.line - 1],
        call: ioInfo.call,
      });
      skippedSlowIoLines.add(ioInfo.line);
    }
  }

  // Analyze per-function TimerTimeout, MsgSend, early exits, and inline mutex_init
  const armedTimeoutLines = new Set<number>();
  const timeoutConsumedBySendLine = new Map<number, { sendLine: number; isPartial: boolean; flags: string }>();
  const unboundedMsgSendLines = new Set<number>();
  const uncheckedMsgSendLines = new Set<number>();
  const inlineNullMutexInits = new Set<number>();
  const missingRcvGuardsBlocks = new Set<string>();
  const missingReplyBlocks = new Set<string>();
  const earlySingleExitLines = new Set<number>();
  const earlyMultiExitContinueLines = new Set<number>();
  let hasFixedPrioFlag = false;
  let hasHighPrioSchedRr = false;

  for (let i = 0; i < cleanLines.length; i++) {
    const c = cleanLines[i];
    const mInit = c.match(/\bpthread_mutex_init\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*,\s*(NULL|0)\s*\)/);
    if (mInit && missingPiMutexes.has(mInit[1])) {
      inlineNullMutexInits.add(i + 1);
    }
  }

  for (const rb of rawBlocks) {
    const t = threadMap.get(rb.id);
    if (t && t.channelFlags.includes('_NTO_CHF_FIXED_PRIORITY')) hasFixedPrioFlag = true;
    if (t && t.policy === 'SCHED_RR' && t.basePriority >= 180) hasHighPrioSchedRr = true;

    let armed: { line: number; flags: string; isPartial: boolean } | null = null;
    for (let ln = rb.startLine; ln <= rb.endLine; ln++) {
      const cLine = cleanLines[ln - 1] ?? '';
      const tt = cLine.match(/\bTimerTimeout\s*\(\s*[^,]+,\s*([^,]+),/);
      if (tt) {
        const flags = tt[1].trim();
        const isPartial = !(/\b_NTO_TIMEOUT_SEND\b/.test(flags) && /\b_NTO_TIMEOUT_REPLY\b/.test(flags));
        armed = { line: ln, flags, isPartial };
      }
      if (
        armed !== null &&
        /\b(MsgReceive|MsgReceivePulse|pthread_mutex_(?:lock|timedlock)|pthread_cond_(?:wait|timedwait)|sleep|usleep|nanosleep|delay)\s*\(/.test(
          cLine
        )
      ) {
        armed = null;
      }
      if (/\b(MsgSend|MsgSendv)\s*\(/.test(cLine) && !slowCoupleLines.has(ln)) {
        if (armed === null) {
          unboundedMsgSendLines.add(ln);
        } else {
          armedTimeoutLines.add(armed.line);
          timeoutConsumedBySendLine.set(armed.line, {
            sendLine: ln,
            isPartial: armed.isPartial,
            flags: armed.flags,
          });
          armed = null;
        }
        const assignMatch = cLine.match(/\b([a-zA-Z0-9_]+)\s*=\s*(?:MsgSend|MsgSendv)\s*\(/);
        const lookahead = cleanLines.slice(ln, Math.min(rb.endLine, ln + 5)).join('\n');
        const hasCheck = assignMatch
          ? new RegExp(`\\b${assignMatch[1]}\\s*(?:==\\s*-1|<\\s*0|<=\\s*-1)`).test(lookahead)
          : false;
        if (!assignMatch || !hasCheck) {
          uncheckedMsgSendLines.add(ln);
        }
      }
    }

    if (threadReceiveVars.has(rb.id) && !decoupledTargetServers.has(rb.id)) {
      const rcvVar = threadReceiveVars.get(rb.id)!;
      const rcvLine = cleanLines.findIndex(
        (cl, idx) => idx + 1 >= rb.startLine && idx + 1 <= rb.endLine && /\bMsgReceive\s*\(/.test(cl)
      );
      if (rcvLine >= 0) {
        const afterClean = cleanLines.slice(rcvLine + 1, rb.endLine).join('\n');
        const hasMinusOne = new RegExp(`\\b${rcvVar}\\s*(?:==\\s*-1|<\\s*0|<=\\s*0)\\b`).test(afterClean);
        const hasPulse = new RegExp(`\\b${rcvVar}\\s*(?:==\\s*0|<=\\s*0)\\b|\\b_pulse\\b`).test(afterClean);
        if (!hasMinusOne || !hasPulse) missingRcvGuardsBlocks.add(rb.id);
        if (!/\b(MsgReply|MsgError)\s*\(/.test(afterClean)) {
          missingReplyBlocks.add(rb.id);
        } else {
          for (let k = rcvLine + 1; k < rb.endLine; k++) {
            const cK = cleanLines[k] ?? '';
            const ifBlockMatch = cK.match(/^\s*if\s*\(([^)]+)\)\s*\{/);
            if (ifBlockMatch) {
              const isRcvGuard = new RegExp(`\\b${rcvVar}\\b|_pulse`).test(ifBlockMatch[1]);
              let depth = 0;
              let bEnd = k;
              for (let m = k; m < rb.endLine; m++) {
                for (const ch of cleanLines[m] ?? '') {
                  if (ch === '{') depth++;
                  else if (ch === '}') depth--;
                }
                bEnd = m;
                if (depth <= 0) break;
              }
              if (isRcvGuard) {
                k = bEnd;
                continue;
              }
              const sub = cleanLines.slice(k, bEnd + 1).join('\n');
              if (/\b(continue|return|break)\b/.test(sub) && !/\b(MsgReply|MsgError)\s*\(/.test(sub)) {
                for (let m = k; m <= bEnd; m++) {
                  if (/\b(continue|return|break)\s*;/.test(cleanLines[m] ?? '')) {
                    earlyMultiExitContinueLines.add(m + 1);
                    break;
                  }
                }
              }
              continue;
            }
            const earlySingle = cK.match(/if\s*\(([^)]+)\)\s*(continue|return\b[^;]*|break)\s*;/);
            if (earlySingle) {
              const isRcvGuard = new RegExp(`\\b${rcvVar}\\b|_pulse`).test(earlySingle[1]);
              if (!isRcvGuard) earlySingleExitLines.add(k + 1);
            }
          }
        }
      }
    }
  }

  const uninitOrStaticMutexes = [...missingPiMutexes].filter((m) => {
    const info = mutexInitMap.get(m);
    return !info || info.staticInit;
  });
  const needsPiHelper = uninitOrStaticMutexes.length > 0;
  const needsRingBuffer = slowCoupleLines.size > 0;

  const hasPartialTimeout = [...timeoutConsumedBySendLine.values()].some((v) => v.isPartial);

  const hasAnyRemediation =
    needsPiHelper ||
    inlineNullMutexInits.size > 0 ||
    needsRingBuffer ||
    hasFixedPrioFlag ||
    hasHighPrioSchedRr ||
    hasPartialTimeout ||
    unboundedMsgSendLines.size > 0 ||
    uncheckedMsgSendLines.size > 0 ||
    deferredIoByReplyLine.size > 0 ||
    missingRcvGuardsBlocks.size > 0 ||
    missingReplyBlocks.size > 0 ||
    earlySingleExitLines.size > 0 ||
    earlyMultiExitContinueLines.size > 0;

  if (!hasAnyRemediation) {
    return { remediatedCode: _rawCode, remediationSummary: [] };
  }

  // Analyze channel ownership & ConnectAttach dependencies for startup ordering
  const channelOwnerMap = new Map<string, string>();
  const threadOwnedChannels = new Map<string, string[]>();
  const threadAttachTargets = new Map<string, { coidVar: string; chVar: string }[]>();
  for (const rb of rawBlocks) {
    const rbClean = cleanLines.slice(rb.startLine - 1, rb.endLine).join('\n');
    for (const m of rbClean.matchAll(/([a-zA-Z0-9_]+)\s*=\s*ChannelCreate\s*\(/g)) {
      channelOwnerMap.set(m[1], rb.id);
      const arr = threadOwnedChannels.get(rb.id) ?? [];
      if (!arr.includes(m[1])) arr.push(m[1]);
      threadOwnedChannels.set(rb.id, arr);
    }
    for (const m of rbClean.matchAll(
      /([a-zA-Z0-9_]+)\s*=\s*ConnectAttach\s*\([^,]+,[^,]+,\s*([a-zA-Z0-9_]+)/g
    )) {
      const arr = threadAttachTargets.get(rb.id) ?? [];
      arr.push({ coidVar: m[1], chVar: m[2] });
      threadAttachTargets.set(rb.id, arr);
    }
  }

  // Assign readiness bits for shared channels created by one thread and attached by another
  const sharedChannels: string[] = [];
  for (const attaches of threadAttachTargets.values()) {
    for (const a of attaches) {
      if (channelOwnerMap.has(a.chVar) && !sharedChannels.includes(a.chVar)) {
        sharedChannels.push(a.chVar);
      }
    }
  }
  const channelBitNameMap = new Map<string, string>();
  sharedChannels.forEach((chVar) => {
    channelBitNameMap.set(chVar, `TG_CH_READY_${chVar.toUpperCase()}`);
  });

  // Assign deterministic central client-connection slot indices for shared channels
  const coidAttachSlotMap = new Map<string, number>();
  let totalTrackedCoidSlots = 0;
  for (const rb of rawBlocks) {
    for (let li = rb.startLine; li <= rb.endLine; li++) {
      const c = cleanLines[li - 1] ?? '';
      const m = c.match(/\b([a-zA-Z0-9_]+)\s*=\s*ConnectAttach\s*\([^,]+,[^,]+,\s*([a-zA-Z0-9_]+)/);
      if (m && sharedChannels.includes(m[2])) {
        coidAttachSlotMap.set(`${rb.id}:${li}`, totalTrackedCoidSlots);
        totalTrackedCoidSlots++;
      }
    }
  }

  const threadEntryBlocks = rawBlocks.filter((rb) =>
    /^\s*(?:static\s+)?void\s*\*\s*[a-zA-Z0-9_]+\s*\(/.test(lines[rb.startLine - 1] ?? '')
  );
  const threadIdxById = new Map<string, number>();
  threadEntryBlocks.forEach((rb, i) => threadIdxById.set(rb.id, i));

  const needsStartupSync = sharedChannels.length > 0;
  const hasCentralLifecycle = needsStartupSync && threadEntryBlocks.length > 0;
  const usesPthreadSetSched = /\bpthread_setschedparam\s*\(/.test(fullClean);
  const usesChannelOrAttach = /\b(ChannelCreate|ConnectAttach)\s*\(/.test(fullClean);
  const needsShutdownFlag =
    needsPiHelper || needsRingBuffer || needsStartupSync || usesPthreadSetSched || usesChannelOrAttach;

  // Locate insertion boundaries:
  // 1) Missing headers right after last #include (or line 0)
  // 2) Helpers after top-level globals & before first function (or its preceding // Thread: comment)
  const lastIncludeLine = lines.reduce(
    (acc, l, idx) => (/^\s*#include\b/.test(l) ? idx + 1 : acc),
    0
  );
  let firstFnStartLine = rawBlocks.length > 0 ? rawBlocks[0].startLine : lines.length + 1;
  if (
    firstFnStartLine > 1 &&
    /\/\/\s*Thread:|\/\*/.test(lines[firstFnStartLine - 2] ?? '')
  ) {
    firstFnStartLine -= 1;
  }

  // Hoist any missing/late-declared uninitOrStaticMutexes before timeguard_init_pi_mutexes()
  const topScopeBeforeFirstFn = cleanLines.slice(0, firstFnStartLine - 1).join('\n');
  const skippedLateMutexDeclLines = new Set<number>();
  const hoistedMutexDecls: string[] = [];
  for (const mtx of uninitOrStaticMutexes) {
    const declRegex = new RegExp(`\\bpthread_mutex_t\\s+${mtx}\\b`);
    if (!declRegex.test(topScopeBeforeFirstFn)) {
      hoistedMutexDecls.push(mtx);
      for (let ln = firstFnStartLine; ln <= lines.length; ln++) {
        if (!blockByLine.has(ln) && declRegex.test(cleanLines[ln - 1] ?? '')) {
          skippedLateMutexDeclLines.add(ln);
        }
      }
    }
  }

  // Scan for undeclared external function hooks and undeclared message/payload variables
  const topDeclaredNames = new Set<string>();
  const topScopeLines = cleanLines.slice(0, Math.max(0, firstFnStartLine - 1));
  for (const tl of topScopeLines) {
    const varDecl = tl.match(
      /^\s*(?:static\s+|extern\s+|const\s+|volatile\s+)*(?:unsigned\s+|signed\s+|long\s+|short\s+)*(?:int|uint\w+|int\w+|size_t|bool|void|char|float|double|pthread_[a-z0-9_]+|struct\s+[a-zA-Z0-9_]+)\s*(?:\*\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:[=;\[\(,])/
    );
    if (varDecl) topDeclaredNames.add(varDecl[1]);
    const defMatch = tl.match(/^\s*#\s*define\s+([a-zA-Z_][a-zA-Z0-9_]*)\b/);
    if (defMatch) topDeclaredNames.add(defMatch[1]);
    const tdMatch = tl.match(/\}\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*;/);
    if (tdMatch) topDeclaredNames.add(tdMatch[1]);
  }
  for (const rb of rawBlocks) {
    topDeclaredNames.add(rb.id);
  }

  const KNOWN_BUILTINS = new Set<string>([
    'if', 'while', 'for', 'switch', 'return', 'sizeof', '_Static_assert',
    'ChannelCreate', 'ChannelDestroy', 'ConnectAttach', 'ConnectDetach',
    'MsgSend', 'MsgSendv', 'MsgSendPulse', 'MsgReceive', 'MsgReceivePulse',
    'MsgReply', 'MsgError', 'TimerTimeout',
    'pthread_setschedparam', 'pthread_self', 'pthread_once', 'pthread_create', 'pthread_join',
    'pthread_mutex_lock', 'pthread_mutex_unlock', 'pthread_mutex_timedlock',
    'pthread_mutex_init', 'pthread_mutexattr_init', 'pthread_mutexattr_setprotocol',
    'pthread_mutexattr_destroy', 'pthread_cond_wait', 'pthread_cond_timedwait',
    'nanosleep', 'memcpy', 'memset', 'perror', 'fprintf', 'printf', 'snprintf',
    'atomic_load_explicit', 'atomic_store_explicit', 'atomic_fetch_or_explicit',
    'atomic_fetch_and_explicit', 'atomic_fetch_add_explicit', 'atomic_fetch_sub_explicit',
    'atomic_exchange_explicit', 'atomic_thread_fence',
  ]);
  const KNOWN_CONSTANTS = new Set<string>([
    'NULL', 'EOK', 'EINVAL', 'EINTR', 'ETIMEDOUT', 'ESRCH', 'EBADF', 'EBUSY', 'ECANCELED', 'errno',
    'CLOCK_MONOTONIC', 'SCHED_FIFO', 'SCHED_RR', 'SCHED_SPORADIC', 'SCHED_OTHER',
    'PTHREAD_PRIO_INHERIT', 'PTHREAD_MUTEX_INITIALIZER', 'PTHREAD_ONCE_INIT',
    '_NTO_SIDE_CHANNEL', '_NTO_CHF_DISCONNECT', '_NTO_CHF_FIXED_PRIORITY',
    '_NTO_TIMEOUT_SEND', '_NTO_TIMEOUT_REPLY', '_NTO_TIMEOUT_RECEIVE',
    '_PULSE_CODE_DISCONNECT', '_PULSE_CODE_MINAVAIL',
    'PULSE_CODE_TELEMETRY', 'PULSE_CODE_SHUTDOWN',
  ]);

  const externalFnPrototypes = new Map<string, string>();
  const discoveredMsgFields = new Map<string, string>();
  const perThreadUndeclaredVars = new Map<string, string[]>();
  const perThreadUnusedArg = new Set<string>();

  for (const rb of rawBlocks) {
    const sigLine = cleanLines[rb.startLine - 1] ?? '';
    const paramNames = new Set<string>();
    const paramMatch = sigLine.match(/\(([^)]*)\)/);
    if (paramMatch && paramMatch[1].trim() !== 'void' && paramMatch[1].trim().length > 0) {
      for (const part of paramMatch[1].split(',')) {
        const pm = part.trim().match(/([a-zA-Z_][a-zA-Z0-9_]*)\s*$/);
        if (pm) paramNames.add(pm[1]);
      }
    }
    const localDeclared = new Set<string>([...topDeclaredNames, ...paramNames]);
    const rbLinesClean = cleanLines.slice(rb.startLine - 1, rb.endLine);
    const rbBodyClean = rbLinesClean.slice(1).join('\n');

    if (paramNames.has('arg') && !/\barg\b/.test(rbBodyClean)) {
      perThreadUnusedArg.add(rb.id);
    }

    for (const rl of rbLinesClean) {
      const lDecl = rl.match(
        /^\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+)*(?:int|uint\w+|int\w+|size_t|bool|char|float|double|struct\s+[a-zA-Z0-9_]+|union\s+[a-zA-Z0-9_]+|[a-zA-Z0-9_]+_t)\s*(?:\*\s*)?([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=|;|\[)/
      );
      if (lDecl) localDeclared.add(lDecl[1]);
    }

    // Collect undeclared external function calls
    for (const fm of rbBodyClean.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^;{}]*)\)/g)) {
      const fn = fm[1];
      if (KNOWN_BUILTINS.has(fn) || topDeclaredNames.has(fn) || externalFnPrototypes.has(fn)) continue;
      const argsRaw = fm[2].trim();
      if (argsRaw.length === 0) {
        externalFnPrototypes.set(fn, `extern void ${fn}(void);`);
      } else {
        const argParts = argsRaw.split(',');
        const paramSig = argParts
          .map((ap, i) => {
            const t = ap.trim();
            if (t.startsWith('&') || /ptr|pkt|msg|buf|record/i.test(t)) return `const void *arg${i}`;
            return `int arg${i}`;
          })
          .join(', ');
        const wcetNote = /write_flash|slogger|crc/i.test(fn)
          ? ' /* External target dependency: WCET, blocking bounds & interruptibility NOT VERIFIED */'
          : '';
        externalFnPrototypes.set(fn, `extern void ${fn}(${paramSig});${wcetNote}`);
      }
    }

    // Collect undeclared variables referenced via &var, var.field, or sizeof(var)
    const undeclList: string[] = [];
    const addUndecl = (v: string) => {
      if (
        !v ||
        localDeclared.has(v) ||
        KNOWN_CONSTANTS.has(v) ||
        KNOWN_BUILTINS.has(v) ||
        externalFnPrototypes.has(v) ||
        v.startsWith('tg_') ||
        v.startsWith('g_') ||
        undeclList.includes(v)
      ) {
        return;
      }
      undeclList.push(v);
    };

    for (const am of rbBodyClean.matchAll(/&\s*([a-zA-Z_][a-zA-Z0-9_]*)(?:\s*\.\s*([a-zA-Z_][a-zA-Z0-9_]*))?/g)) {
      addUndecl(am[1]);
      if (am[2] && am[2] !== 'pulse') {
        discoveredMsgFields.set(am[2], /seq|id/i.test(am[2]) ? 'uint32_t' : 'int');
      }
    }
    for (const dm of rbBodyClean.matchAll(/\b([a-zA-Z_][a-zA-Z0-9_]*)\.([a-zA-Z_][a-zA-Z0-9_]*)\b/g)) {
      const base = dm[1];
      const field = dm[2];
      if (!localDeclared.has(base) && !KNOWN_CONSTANTS.has(base) && !base.startsWith('tg_') && !base.startsWith('g_')) {
        addUndecl(base);
      }
      if (base !== 'sp' && field !== 'sched_priority' && field !== 'pulse' && field !== 'sival_int' && field !== 'value' && field !== 'code') {
        discoveredMsgFields.set(field, /seq|id/i.test(field) ? 'uint32_t' : 'int');
      }
    }
    for (const sm of rbBodyClean.matchAll(/\bsizeof\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)/g)) {
      addUndecl(sm[1]);
    }

    if (undeclList.length > 0) {
      perThreadUndeclaredVars.set(rb.id, undeclList);
    }
  }

  const needsPlaceholderType = perThreadUndeclaredVars.size > 0;
  const needsExternalHooks = externalFnPrototypes.size > 0;
  const usesBoolOrTimeout =
    needsRingBuffer ||
    needsShutdownFlag ||
    unboundedMsgSendLines.size > 0 ||
    timeoutConsumedBySendLine.size > 0 ||
    threadReceiveVars.size > 0;

  // Required headers for valid C11 / QNX Neutrino compilation
  const existingHeaders = new Set<string>();
  for (const l of lines) {
    const hm = l.match(/^\s*#include\s*<([^>]+)>/);
    if (hm) existingHeaders.add(hm[1]);
  }
  const candidateHeaders: string[] = [];
  if (/\b(MsgSend|MsgSendv|MsgSendPulse|MsgReceive|MsgReceivePulse|MsgReply|MsgError|ChannelCreate|ConnectAttach|TimerTimeout|_pulse)\b/.test(fullClean)) {
    candidateHeaders.push('sys/neutrino.h');
  }
  if (needsPiHelper || needsShutdownFlag || needsStartupSync || /\bpthread_/.test(fullClean)) {
    candidateHeaders.push('pthread.h');
  }
  if (/\bSCHED_|\bpthread_setschedparam\b/.test(fullClean)) candidateHeaders.push('sched.h');
  if (needsStartupSync || needsShutdownFlag || usesBoolOrTimeout || /\b(CLOCK_MONOTONIC|TimerTimeout|nanosleep|timespec)\b/.test(fullClean)) {
    candidateHeaders.push('time.h');
  }
  candidateHeaders.push('errno.h');
  if (needsShutdownFlag || needsPiHelper || needsRingBuffer || needsStartupSync) {
    candidateHeaders.push('stdatomic.h');
  }
  if (usesBoolOrTimeout || hasCentralLifecycle || needsStartupSync) candidateHeaders.push('stdbool.h');
  if (needsRingBuffer || needsStartupSync) candidateHeaders.push('stddef.h');
  if (needsStartupSync) candidateHeaders.push('stdlib.h');
  if (needsRingBuffer) candidateHeaders.push('string.h');
  candidateHeaders.push('stdint.h', 'stdio.h');

  const missingHeaders = candidateHeaders.filter((h) => !existingHeaders.has(h));

  const buildHeaderLines = (): string[] =>
    missingHeaders.map((h) => `#include <${h}>`);

  const buildPreambleHelpers = (): string[] => {
    const out: string[] = [];
    out.push('');
    out.push(
      '/* TIMEGUARD Static Remediation Preview — QNX SDP 8.0 target qcc compilation, runtime & HIL timing NOT VERIFIED */'
    );

    if (needsExternalHooks) {
      out.push('');
      out.push('/* External Application / Hardware Dependencies (provide definitions in target QNX project) */');
      for (const proto of externalFnPrototypes.values()) {
        out.push(proto);
      }
    }

    if (needsPlaceholderType) {
      out.push('');
      out.push('/* Synthesized IPC message buffer placeholder for undeclared variables (replace with target protocol headers) */');
      out.push('typedef struct {');
      out.push('    struct _pulse pulse; /* Enables safe _pulse inspection when MsgReceive returns rcvid == 0 */');
      out.push('    uint32_t seq;');
      const seenFields = new Set<string>(['pulse', 'seq']);
      for (const [fName, fType] of discoveredMsgFields.entries()) {
        if (seenFields.has(fName)) continue;
        seenFields.add(fName);
        out.push(`    ${fType} ${fName};`);
      }
      out.push('    uint8_t payload[64];');
      out.push('} TgIpcMsg;');
    }

    for (const mtx of hoistedMutexDecls) {
      out.push(`static pthread_mutex_t ${mtx}; /* Hoisted before PI initializer */`);
    }

    if (needsShutdownFlag) {
      out.push('');
      out.push('#define PULSE_CODE_SHUTDOWN (_PULSE_CODE_MINAVAIL + 2)');
      out.push('static atomic_int g_shutdown_requested = ATOMIC_VAR_INIT(0);');
      out.push('static atomic_uint g_tg_cleanup_failures = ATOMIC_VAR_INIT(0U);');
    }

    if (needsStartupSync) {
      sharedChannels.forEach((chVar, idx) => {
        out.push(`#define ${channelBitNameMap.get(chVar)} (1U << ${idx})`);
      });
      out.push('static atomic_uint g_channels_ready_mask = ATOMIC_VAR_INIT(0U);');
      for (const chVar of sharedChannels) {
        out.push(`static atomic_uint g_tg_refs_${chVar} = ATOMIC_VAR_INIT(0U);`);
      }
      const slotCount = Math.max(1, totalTrackedCoidSlots);
      out.push(`#define TG_MAX_CLIENT_COIDS ${slotCount}U`);
      out.push('typedef struct {');
      out.push('    atomic_int coid;');
      out.push('    _Atomic(atomic_uint *) ref_cnt;');
      out.push('} TgTrackedCoid;');
      const slotInit = Array.from({ length: slotCount }, () => '{ .coid = ATOMIC_VAR_INIT(-1), .ref_cnt = ATOMIC_VAR_INIT(NULL) }').join(', ');
      out.push(`static TgTrackedCoid g_tg_client_coids[TG_MAX_CLIENT_COIDS] = { ${slotInit} };`);
      const wakeSlotCount = Math.max(1, sharedChannels.length * 2);
      out.push(`#define TG_WAKE_COID_SLOTS ${wakeSlotCount}U`);
      const wakeInit = Array.from({ length: wakeSlotCount }, () => '{ .coid = ATOMIC_VAR_INIT(-1), .ref_cnt = ATOMIC_VAR_INIT(NULL) }').join(', ');
      out.push(`static TgTrackedCoid g_tg_wake_coids[TG_WAKE_COID_SLOTS] = { ${wakeInit} };`);
      out.push('static uint64_t g_tg_wake_fail_pass[TG_WAKE_COID_SLOTS] = { 0ULL };');
      out.push('typedef struct TgWakeOverflowNode {');
      out.push('    int coid;');
      out.push('    atomic_uint *ref_cnt;');
      out.push('    uint64_t last_fail_pass;');
      out.push('    struct TgWakeOverflowNode *next;');
      out.push('} TgWakeOverflowNode;');
      out.push('static atomic_uintptr_t g_tg_wake_overflow_head = ATOMIC_VAR_INIT((uintptr_t)0);');
      out.push('static atomic_uint g_tg_wake_overflow_active = ATOMIC_VAR_INIT(0U);');
      out.push('static atomic_uint_least64_t g_tg_wake_pass_seq = ATOMIC_VAR_INIT(0ULL);');
      out.push('static pthread_mutex_t g_tg_wake_lock;');
      out.push('static pthread_once_t g_tg_wake_lock_once = PTHREAD_ONCE_INIT;');
      out.push('static atomic_int g_tg_wake_lock_err = ATOMIC_VAR_INIT(0);');
      out.push('static void timeguard_init_wake_lock(void) {');
      out.push('    pthread_mutexattr_t attr;');
      out.push('    int err = pthread_mutexattr_init(&attr);');
      out.push('    if (err != 0) {');
      out.push('        atomic_store_explicit(&g_tg_wake_lock_err, err, memory_order_release);');
      out.push('        return;');
      out.push('    }');
      out.push('    err = pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);');
      out.push('    if (err != 0) {');
      out.push('        (void)pthread_mutexattr_destroy(&attr);');
      out.push('        atomic_store_explicit(&g_tg_wake_lock_err, err, memory_order_release);');
      out.push('        return;');
      out.push('    }');
      out.push('    err = pthread_mutex_init(&g_tg_wake_lock, &attr);');
      out.push('    int destroy_err = pthread_mutexattr_destroy(&attr);');
      out.push('    if (err == 0 && destroy_err != 0) {');
      out.push('        err = destroy_err;');
      out.push('    }');
      out.push('    if (err != 0) {');
      out.push('        atomic_store_explicit(&g_tg_wake_lock_err, err, memory_order_release);');
      out.push('    }');
      out.push('}');
      out.push('static int timeguard_lock_wake_table(void) {');
      out.push('    int once_rc = pthread_once(&g_tg_wake_lock_once, timeguard_init_wake_lock);');
      out.push('    if (once_rc != 0) {');
      out.push('        return once_rc;');
      out.push('    }');
      out.push('    int init_err = atomic_load_explicit(&g_tg_wake_lock_err, memory_order_acquire);');
      out.push('    if (init_err != 0) {');
      out.push('        return init_err;');
      out.push('    }');
      out.push('    return pthread_mutex_lock(&g_tg_wake_lock);');
      out.push('}');
      if (hasCentralLifecycle) {
        out.push(`#define TG_THREAD_COUNT ${threadEntryBlocks.length}U`);
        out.push('static pthread_t g_tg_threads[TG_THREAD_COUNT];');
        out.push('static bool g_tg_thread_created[TG_THREAD_COUNT];');
        out.push('static atomic_int g_tg_thread_exited[TG_THREAD_COUNT];');
      }
      out.push('');
      out.push('/* Wait for server ChannelCreate() completion before acquiring connection */');
      out.push('static int timeguard_wait_for_channels(unsigned int required_mask, unsigned int timeout_ms) {');
      out.push('    unsigned int elapsed_ms = 0U;');
      out.push('    while ((atomic_load_explicit(&g_channels_ready_mask, memory_order_acquire) & required_mask) != required_mask) {');
      out.push('        if (atomic_load_explicit(&g_shutdown_requested, memory_order_acquire) != 0) {');
      out.push('            errno = ECANCELED;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        if (elapsed_ms >= timeout_ms) {');
      out.push('            errno = ETIMEDOUT;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        struct timespec ts = { 0, 1000000L };');
      out.push('        (void)nanosleep(&ts, NULL);');
      out.push('        elapsed_ms++;');
      out.push('    }');
      out.push('    return 0;');
      out.push('}');
      out.push('');
      out.push('/* Race-free ref acquisition -> ready check -> ConnectAttach(): prevents teardown destroying channel during attach */');
      out.push('static int timeguard_acquire_channel_coid(const int *chid_ptr, unsigned int ready_bit, atomic_uint *ref_cnt, size_t slot_idx, int *out_coid) {');
      out.push('    if (!chid_ptr || !ref_cnt || !out_coid) { errno = EINVAL; return -1; }');
      out.push('    *out_coid = -1;');
      out.push('    if (atomic_load_explicit(&g_shutdown_requested, memory_order_acquire) != 0) {');
      out.push('        errno = ECANCELED;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    atomic_fetch_add_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('    if (atomic_load_explicit(&g_shutdown_requested, memory_order_seq_cst) != 0 ||');
      out.push('        (atomic_load_explicit(&g_channels_ready_mask, memory_order_seq_cst) & ready_bit) == 0U) {');
      out.push('        atomic_fetch_sub_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('        errno = ECANCELED;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    int chid = *chid_ptr;');
      out.push('    if (chid == -1) {');
      out.push('        atomic_fetch_sub_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('        errno = EBADF;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);');
      out.push('    if (coid == -1) {');
      out.push('        int saved_err = errno;');
      out.push('        atomic_fetch_sub_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('        errno = saved_err;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    if (slot_idx < TG_MAX_CLIENT_COIDS) {');
      out.push('        atomic_store_explicit(&g_tg_client_coids[slot_idx].ref_cnt, ref_cnt, memory_order_release);');
      out.push('        atomic_store_explicit(&g_tg_client_coids[slot_idx].coid, coid, memory_order_release);');
      out.push('    }');
      out.push('    *out_coid = coid;');
      out.push('    return 0;');
      out.push('}');
      out.push('');
      out.push('/* Checked client ConnectDetach(): strictly requires supplied ref_cnt to match tracked slot; preserves COID & ref association on failure */');
      out.push('static int timeguard_detach_coid(int *coid_ptr, size_t slot_idx, atomic_uint *ref_cnt) {');
      out.push('    if (slot_idx < TG_MAX_CLIENT_COIDS) {');
      out.push('        if (coid_ptr && *coid_ptr < -1) {');
      out.push('            errno = EINVAL;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        int coid = atomic_load_explicit(&g_tg_client_coids[slot_idx].coid, memory_order_acquire);');
      out.push('        if (coid == -1) {');
      out.push('            if (coid_ptr) {');
      out.push('                *coid_ptr = -1;');
      out.push('            }');
      out.push('            return 0;');
      out.push('        }');
      out.push('        if (coid < 0) {');
      out.push('            errno = (coid == -2) ? EBUSY : EINVAL;');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            return -1;');
      out.push('        }');
      out.push('        if (!atomic_compare_exchange_strong_explicit(&g_tg_client_coids[slot_idx].coid, &coid, -2, memory_order_acq_rel, memory_order_acquire)) {');
      out.push('            if (coid == -1) {');
      out.push('                if (coid_ptr) {');
      out.push('                    *coid_ptr = -1;');
      out.push('                }');
      out.push('                return 0;');
      out.push('            }');
      out.push('            errno = EBUSY;');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            return -1;');
      out.push('        }');
      out.push('        atomic_uint *tracked_ref = atomic_load_explicit(&g_tg_client_coids[slot_idx].ref_cnt, memory_order_acquire);');
      out.push('        if (ref_cnt != tracked_ref) {');
      out.push('            /* Exact match required (rejects both wrong-channel counters and non-NULL supplied ref_cnt when tracked_ref is NULL) */');
      out.push('            atomic_store_explicit(&g_tg_client_coids[slot_idx].coid, coid, memory_order_release);');
      out.push('            errno = EINVAL;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        if (ConnectDetach(coid) == -1) {');
      out.push('            int saved_err = errno;');
      out.push('            perror("ConnectDetach");');
      out.push('            /* Preserve COID and tracked reference-count association for retry/recovery without mutating ref_cnt */');
      out.push('            atomic_store_explicit(&g_tg_client_coids[slot_idx].coid, coid, memory_order_release);');
      out.push('            if (coid_ptr) {');
      out.push('                *coid_ptr = coid;');
      out.push('            }');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            errno = saved_err;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        atomic_store_explicit(&g_tg_client_coids[slot_idx].ref_cnt, NULL, memory_order_release);');
      out.push('        atomic_store_explicit(&g_tg_client_coids[slot_idx].coid, -1, memory_order_release);');
      out.push('        if (coid_ptr) {');
      out.push('            *coid_ptr = -1;');
      out.push('        }');
      out.push('        if (tracked_ref != NULL) {');
      out.push('            atomic_fetch_sub_explicit(tracked_ref, 1U, memory_order_seq_cst);');
      out.push('        }');
      out.push('        return 0;');
      out.push('    }');
      out.push('    if (!coid_ptr) {');
      out.push('        errno = EINVAL;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    int coid = *coid_ptr;');
      out.push('    if (coid == -1) {');
      out.push('        return 0;');
      out.push('    }');
      out.push('    if (coid < 0) {');
      out.push('        errno = EINVAL;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    if (ConnectDetach(coid) == -1) {');
      out.push('        int saved_err = errno;');
      out.push('        perror("ConnectDetach");');
      out.push('        atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('        errno = saved_err;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    *coid_ptr = -1;');
      out.push('    if (ref_cnt != NULL) {');
      out.push('        atomic_fetch_sub_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('    }');
      out.push('    return 0;');
      out.push('}');
      out.push('');
      out.push('/* Retry detaching any pending wake COID (static slots + persistent overflow list) under g_tg_wake_lock; keeps -2 nodes visible during ConnectDetach */');
      out.push('static int timeguard_detach_pending_wake_coids(atomic_uint *filter_ref_cnt) {');
      out.push('    int rc = 0;');
      out.push('    int saved_err = 0;');
      out.push('    uint64_t my_pass = atomic_fetch_add_explicit(&g_tg_wake_pass_seq, 1ULL, memory_order_relaxed) + 1ULL;');
      out.push('    int lock_rc = timeguard_lock_wake_table();');
      out.push('    if (lock_rc != 0) {');
      out.push('        atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('        errno = lock_rc;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    bool saw_busy = false;');
      out.push('    for (;;) {');
      out.push('        size_t static_idx = TG_WAKE_COID_SLOTS;');
      out.push('        TgWakeOverflowNode *ov_target = NULL;');
      out.push('        for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {');
      out.push('            int wake_coid = atomic_load_explicit(&g_tg_wake_coids[w].coid, memory_order_acquire);');
      out.push('            if (wake_coid == -1) {');
      out.push('                continue;');
      out.push('            }');
      out.push('            atomic_uint *slot_ref = atomic_load_explicit(&g_tg_wake_coids[w].ref_cnt, memory_order_acquire);');
      out.push('            if (filter_ref_cnt != NULL && slot_ref != filter_ref_cnt) {');
      out.push('                continue;');
      out.push('            }');
      out.push('            if (wake_coid == -2) {');
      out.push('                saw_busy = true;');
      out.push('                continue;');
      out.push('            }');
      out.push('            if (wake_coid < -2) {');
      out.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                saved_err = EINVAL;');
      out.push('                rc = -1;');
      out.push('                continue;');
      out.push('            }');
      out.push('            if (g_tg_wake_fail_pass[w] != my_pass) {');
      out.push('                static_idx = w;');
      out.push('                break;');
      out.push('            }');
      out.push('        }');
      out.push('        if (static_idx < TG_WAKE_COID_SLOTS) {');
      out.push('            int wake_coid = atomic_load_explicit(&g_tg_wake_coids[static_idx].coid, memory_order_relaxed);');
      out.push('            atomic_uint *held_ref = atomic_load_explicit(&g_tg_wake_coids[static_idx].ref_cnt, memory_order_relaxed);');
      out.push('            atomic_store_explicit(&g_tg_wake_coids[static_idx].coid, -2, memory_order_release);');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('            int detach_rc = ConnectDetach(wake_coid);');
      out.push('            int detach_err = (detach_rc == -1) ? errno : 0;');
      out.push('            int relock_rc = pthread_mutex_lock(&g_tg_wake_lock);');
      out.push('            if (relock_rc != 0) {');
      out.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                if (detach_rc == -1) {');
      out.push('                    atomic_store_explicit(&g_tg_wake_coids[static_idx].coid, wake_coid, memory_order_release);');
      out.push('                }');
      out.push('                errno = (detach_rc == -1) ? detach_err : relock_rc;');
      out.push('                return -1;');
      out.push('            }');
      out.push('            if (detach_rc == -1) {');
      out.push('                perror("ConnectDetach(shutdown_wake_retry)");');
      out.push('                g_tg_wake_fail_pass[static_idx] = my_pass;');
      out.push('                atomic_store_explicit(&g_tg_wake_coids[static_idx].coid, wake_coid, memory_order_release);');
      out.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                saved_err = detach_err;');
      out.push('                rc = -1;');
      out.push('            } else {');
      out.push('                g_tg_wake_fail_pass[static_idx] = 0ULL;');
      out.push('                atomic_store_explicit(&g_tg_wake_coids[static_idx].ref_cnt, NULL, memory_order_release);');
      out.push('                atomic_store_explicit(&g_tg_wake_coids[static_idx].coid, -1, memory_order_release);');
      out.push('                if (held_ref != NULL) {');
      out.push('                    atomic_fetch_sub_explicit(held_ref, 1U, memory_order_seq_cst);');
      out.push('                }');
      out.push('            }');
      out.push('            continue;');
      out.push('        }');
      out.push('        TgWakeOverflowNode *cur = (TgWakeOverflowNode *)atomic_load_explicit(&g_tg_wake_overflow_head, memory_order_acquire);');
      out.push('        while (cur != NULL) {');
      out.push('            if (filter_ref_cnt == NULL || cur->ref_cnt == filter_ref_cnt) {');
      out.push('                if (cur->coid == -2) {');
      out.push('                    saw_busy = true;');
      out.push('                } else if (cur->coid < -2) {');
      out.push('                    atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                    saved_err = EINVAL;');
      out.push('                    rc = -1;');
      out.push('                } else if (cur->last_fail_pass != my_pass) {');
      out.push('                    ov_target = cur;');
      out.push('                    break;');
      out.push('                }');
      out.push('            }');
      out.push('            cur = cur->next;');
      out.push('        }');
      out.push('        if (ov_target == NULL) {');
      out.push('            break;');
      out.push('        }');
      out.push('        int wake_coid = ov_target->coid;');
      out.push('        ov_target->coid = -2;');
      out.push('        (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('        int detach_rc = ConnectDetach(wake_coid);');
      out.push('        int detach_err = (detach_rc == -1) ? errno : 0;');
      out.push('        int relock_rc = pthread_mutex_lock(&g_tg_wake_lock);');
      out.push('        if (relock_rc != 0) {');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            if (detach_rc == -1) {');
      out.push('                ov_target->coid = wake_coid;');
      out.push('            }');
      out.push('            errno = (detach_rc == -1) ? detach_err : relock_rc;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        if (detach_rc == -1) {');
      out.push('            perror("ConnectDetach(shutdown_wake_overflow_retry)");');
      out.push('            ov_target->last_fail_pass = my_pass;');
      out.push('            ov_target->coid = wake_coid;');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            saved_err = detach_err;');
      out.push('            rc = -1;');
      out.push('        } else {');
      out.push('            TgWakeOverflowNode *head_node = (TgWakeOverflowNode *)atomic_load_explicit(&g_tg_wake_overflow_head, memory_order_relaxed);');
      out.push('            TgWakeOverflowNode *prev = NULL;');
      out.push('            TgWakeOverflowNode *scan = head_node;');
      out.push('            while (scan != NULL && scan != ov_target) {');
      out.push('                prev = scan;');
      out.push('                scan = scan->next;');
      out.push('            }');
      out.push('            if (scan == ov_target) {');
      out.push('                if (prev == NULL) {');
      out.push('                    atomic_store_explicit(&g_tg_wake_overflow_head, (uintptr_t)ov_target->next, memory_order_release);');
      out.push('                } else {');
      out.push('                    prev->next = ov_target->next;');
      out.push('                }');
      out.push('            }');
      out.push('            atomic_uint *held_ref = ov_target->ref_cnt;');
      out.push('            atomic_fetch_sub_explicit(&g_tg_wake_overflow_active, 1U, memory_order_seq_cst);');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('            free(ov_target);');
      out.push('            if (held_ref != NULL) {');
      out.push('                atomic_fetch_sub_explicit(held_ref, 1U, memory_order_seq_cst);');
      out.push('            }');
      out.push('            relock_rc = pthread_mutex_lock(&g_tg_wake_lock);');
      out.push('            if (relock_rc != 0) {');
      out.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                errno = relock_rc;');
      out.push('                return -1;');
      out.push('            }');
      out.push('        }');
      out.push('    }');
      out.push('    if (saw_busy && rc == 0) {');
      out.push('        saved_err = EBUSY;');
      out.push('        rc = -1;');
      out.push('    }');
      out.push('    (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('    if (rc != 0 && saved_err != 0) {');
      out.push('        errno = saved_err;');
      out.push('    }');
      out.push('    return rc;');
      out.push('}');
      out.push('');
      out.push('/* Wake blocked server during shutdown: reserves static slot or overflow node BEFORE ConnectAttach; preserves ref_cnt on failed ConnectDetach */');
      out.push('static int timeguard_send_shutdown_pulse(const int *chid_ptr, unsigned int ready_bit, atomic_uint *ref_cnt) {');
      out.push('    if (!chid_ptr || !ref_cnt) { errno = EINVAL; return -1; }');
      out.push('    if (timeguard_detach_pending_wake_coids(ref_cnt) != 0) {');
      out.push('        return -1; /* Pending wake COID in-flight or failed ConnectDetach; preserve held reference & avoid duplicate COIDs */');
      out.push('    }');
      out.push('    if ((atomic_load_explicit(&g_channels_ready_mask, memory_order_acquire) & ready_bit) == 0U) {');
      out.push('        return 0; /* Channel not initialized or already quiesced */');
      out.push('    }');
      out.push('    /* Reserve guaranteed tracking resource (static slot -2 or overflow node -2) BEFORE calling ConnectAttach */');
      out.push('    int lock_rc = timeguard_lock_wake_table();');
      out.push('    if (lock_rc != 0) {');
      out.push('        atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('        errno = lock_rc;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    size_t reserved_slot = TG_WAKE_COID_SLOTS;');
      out.push('    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {');
      out.push('        if (atomic_load_explicit(&g_tg_wake_coids[w].coid, memory_order_relaxed) == -1) {');
      out.push('            reserved_slot = w;');
      out.push('            atomic_store_explicit(&g_tg_wake_coids[w].ref_cnt, ref_cnt, memory_order_release);');
      out.push('            atomic_store_explicit(&g_tg_wake_coids[w].coid, -2, memory_order_release);');
      out.push('            g_tg_wake_fail_pass[w] = 0ULL;');
      out.push('            break;');
      out.push('        }');
      out.push('    }');
      out.push('    TgWakeOverflowNode *reserve_node = NULL;');
      out.push('    if (reserved_slot == TG_WAKE_COID_SLOTS) {');
      out.push('        (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('        reserve_node = (TgWakeOverflowNode *)calloc(1U, sizeof(TgWakeOverflowNode));');
      out.push('        if (reserve_node == NULL) {');
      out.push('            fprintf(stderr, "timeguard_send_shutdown_pulse: wake COID table full and overflow allocation failed; refusing un-trackable ConnectAttach\\n");');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            errno = ENOMEM;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        lock_rc = pthread_mutex_lock(&g_tg_wake_lock);');
      out.push('        if (lock_rc != 0) {');
      out.push('            free(reserve_node);');
      out.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('            errno = lock_rc;');
      out.push('            return -1;');
      out.push('        }');
      out.push('        for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {');
      out.push('            if (atomic_load_explicit(&g_tg_wake_coids[w].coid, memory_order_relaxed) == -1) {');
      out.push('                reserved_slot = w;');
      out.push('                atomic_store_explicit(&g_tg_wake_coids[w].ref_cnt, ref_cnt, memory_order_release);');
      out.push('                atomic_store_explicit(&g_tg_wake_coids[w].coid, -2, memory_order_release);');
      out.push('                g_tg_wake_fail_pass[w] = 0ULL;');
      out.push('                break;');
      out.push('            }');
      out.push('        }');
      out.push('        if (reserved_slot < TG_WAKE_COID_SLOTS) {');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('            free(reserve_node);');
      out.push('            reserve_node = NULL;');
      out.push('        } else {');
      out.push('            reserve_node->coid = -2;');
      out.push('            reserve_node->ref_cnt = ref_cnt;');
      out.push('            reserve_node->last_fail_pass = 0ULL;');
      out.push('            reserve_node->next = (TgWakeOverflowNode *)atomic_load_explicit(&g_tg_wake_overflow_head, memory_order_relaxed);');
      out.push('            atomic_store_explicit(&g_tg_wake_overflow_head, (uintptr_t)reserve_node, memory_order_release);');
      out.push('            atomic_fetch_add_explicit(&g_tg_wake_overflow_active, 1U, memory_order_seq_cst);');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('        }');
      out.push('    } else {');
      out.push('        (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('    }');
      out.push('    atomic_fetch_add_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('    int rc = 0;');
      out.push('    int saved_err = 0;');
      out.push('    bool wake_detach_failed = false;');
      out.push('    int failed_wake_coid = -1;');
      out.push('    if ((atomic_load_explicit(&g_channels_ready_mask, memory_order_seq_cst) & ready_bit) != 0U) {');
      out.push('        int chid = *chid_ptr;');
      out.push('        if (chid != -1) {');
      out.push('            int wake_coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);');
      out.push('            if (wake_coid == -1) {');
      out.push('                saved_err = errno;');
      out.push('                perror("ConnectAttach(shutdown_wake)");');
      out.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                rc = -1;');
      out.push('            } else {');
      out.push('                if (MsgSendPulse(wake_coid, -1, PULSE_CODE_SHUTDOWN, 0) == -1) {');
      out.push('                    saved_err = errno;');
      out.push('                    perror("MsgSendPulse(shutdown_wake)");');
      out.push('                    atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                    rc = -1;');
      out.push('                }');
      out.push('                if (ConnectDetach(wake_coid) == -1) {');
      out.push('                    saved_err = errno;');
      out.push('                    perror("ConnectDetach(shutdown_wake)");');
      out.push('                    atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('                    wake_detach_failed = true;');
      out.push('                    failed_wake_coid = wake_coid;');
      out.push('                    rc = -1;');
      out.push('                }');
      out.push('            }');
      out.push('        }');
      out.push('    }');
      out.push('    int post_lock_rc = pthread_mutex_lock(&g_tg_wake_lock);');
      out.push('    if (post_lock_rc != 0) {');
      out.push('        atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('        errno = (saved_err != 0) ? saved_err : post_lock_rc;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    if (wake_detach_failed) {');
      out.push('        if (reserved_slot < TG_WAKE_COID_SLOTS) {');
      out.push('            atomic_store_explicit(&g_tg_wake_coids[reserved_slot].coid, failed_wake_coid, memory_order_release);');
      out.push('        } else if (reserve_node != NULL) {');
      out.push('            reserve_node->coid = failed_wake_coid;');
      out.push('        }');
      out.push('        (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('    } else {');
      out.push('        if (reserved_slot < TG_WAKE_COID_SLOTS) {');
      out.push('            g_tg_wake_fail_pass[reserved_slot] = 0ULL;');
      out.push('            atomic_store_explicit(&g_tg_wake_coids[reserved_slot].ref_cnt, NULL, memory_order_release);');
      out.push('            atomic_store_explicit(&g_tg_wake_coids[reserved_slot].coid, -1, memory_order_release);');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('        } else if (reserve_node != NULL) {');
      out.push('            TgWakeOverflowNode *head_node = (TgWakeOverflowNode *)atomic_load_explicit(&g_tg_wake_overflow_head, memory_order_relaxed);');
      out.push('            TgWakeOverflowNode *prev = NULL;');
      out.push('            TgWakeOverflowNode *scan = head_node;');
      out.push('            while (scan != NULL && scan != reserve_node) {');
      out.push('                prev = scan;');
      out.push('                scan = scan->next;');
      out.push('            }');
      out.push('            if (scan == reserve_node) {');
      out.push('                if (prev == NULL) {');
      out.push('                    atomic_store_explicit(&g_tg_wake_overflow_head, (uintptr_t)reserve_node->next, memory_order_release);');
      out.push('                } else {');
      out.push('                    prev->next = reserve_node->next;');
      out.push('                }');
      out.push('            }');
      out.push('            atomic_fetch_sub_explicit(&g_tg_wake_overflow_active, 1U, memory_order_seq_cst);');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('            free(reserve_node);');
      out.push('        } else {');
      out.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
      out.push('        }');
      out.push('        atomic_fetch_sub_explicit(ref_cnt, 1U, memory_order_seq_cst);');
      out.push('    }');
      out.push('    if (rc != 0 && saved_err != 0) {');
      out.push('        errno = saved_err;');
      out.push('    }');
      out.push('    return rc;');
      out.push('}');
      out.push('');
      out.push('static int timeguard_wake_all_servers(void) {');
      out.push('    int rc = 0;');
      for (const chVar of sharedChannels) {
        out.push(`    if (timeguard_send_shutdown_pulse(&${chVar}, ${channelBitNameMap.get(chVar)}, &g_tg_refs_${chVar}) != 0) rc = -1;`);
      }
      out.push('    return rc;');
      out.push('}');
      out.push('');
      out.push('/* Safe channel teardown: never calls ChannelDestroy() if active references remain after timeout */');
      out.push('static int timeguard_destroy_channel(int *chid_ptr, unsigned int ready_bit, atomic_uint *ref_cnt, unsigned int timeout_ms) {');
      out.push('    if (!chid_ptr || !ref_cnt) { errno = EINVAL; return -1; }');
      out.push('    atomic_fetch_and_explicit(&g_channels_ready_mask, ~ready_bit, memory_order_seq_cst);');
      out.push('    if (*chid_ptr == -1) {');
      out.push('        return 0; /* Channel never initialized or already destroyed */');
      out.push('    }');
      out.push('    unsigned int elapsed_ms = 0U;');
      out.push('    unsigned int remaining = atomic_load_explicit(ref_cnt, memory_order_seq_cst);');
      out.push('    while (remaining > 0U && elapsed_ms < timeout_ms) {');
      out.push('        struct timespec ts = { 0, 1000000L };');
      out.push('        (void)nanosleep(&ts, NULL);');
      out.push('        elapsed_ms++;');
      out.push('        remaining = atomic_load_explicit(ref_cnt, memory_order_seq_cst);');
      out.push('    }');
      out.push('    if (remaining > 0U) {');
      out.push('        fprintf(stderr, "timeguard_destroy_channel: %u active reference(s) remain for chid=%d after %u ms; preserving channel instead of unsafe ChannelDestroy()\\n", remaining, *chid_ptr, timeout_ms);');
      out.push('        atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('        errno = EBUSY;');
      out.push('        return -1;');
      out.push('    }');
      out.push('    if (ChannelDestroy(*chid_ptr) == -1) {');
      out.push('        perror("ChannelDestroy");');
      out.push('        atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
      out.push('        return -1;');
      out.push('    }');
      out.push('    *chid_ptr = -1;');
      out.push('    return 0;');
      out.push('}');
    }

    if (needsShutdownFlag) {
      out.push('');
      out.push('static void timeguard_request_shutdown(void) {');
      out.push('    atomic_store_explicit(&g_shutdown_requested, 1, memory_order_seq_cst);');
      if (needsStartupSync) {
        out.push('    (void)timeguard_wake_all_servers();');
      }
      out.push('}');
    }

    if (needsPiHelper) {
      out.push('');
      out.push('/* TIMEGUARD Remediation: Thread-safe PTHREAD_PRIO_INHERIT mutex initialization with error propagation */');
      out.push('static pthread_once_t tg_pi_once = PTHREAD_ONCE_INIT;');
      out.push('static atomic_int tg_pi_init_err = ATOMIC_VAR_INIT(0);');
      out.push('static void timeguard_init_pi_mutexes(void) {');
      out.push('    pthread_mutexattr_t tg_pi_attr;');
      out.push('    int err = pthread_mutexattr_init(&tg_pi_attr);');
      out.push('    if (err != 0) {');
      out.push('        atomic_store_explicit(&tg_pi_init_err, err, memory_order_release);');
      out.push('        return;');
      out.push('    }');
      out.push('    err = pthread_mutexattr_setprotocol(&tg_pi_attr, PTHREAD_PRIO_INHERIT);');
      out.push('    if (err != 0) {');
      out.push('        int destroy_err = pthread_mutexattr_destroy(&tg_pi_attr);');
      out.push('        if (destroy_err != 0) {');
      out.push('            fprintf(stderr, "pthread_mutexattr_destroy failed (err=%d)\\n", destroy_err);');
      out.push('        }');
      out.push('        atomic_store_explicit(&tg_pi_init_err, err, memory_order_release);');
      out.push('        return;');
      out.push('    }');
      for (const m of uninitOrStaticMutexes) {
        out.push(`    err = pthread_mutex_init(&${m}, &tg_pi_attr);`);
        out.push('    if (err != 0) {');
        out.push('        int destroy_err = pthread_mutexattr_destroy(&tg_pi_attr);');
        out.push('        if (destroy_err != 0) {');
        out.push('            fprintf(stderr, "pthread_mutexattr_destroy failed (err=%d)\\n", destroy_err);');
        out.push('        }');
        out.push('        atomic_store_explicit(&tg_pi_init_err, err, memory_order_release);');
        out.push('        return;');
        out.push('    }');
      }
      out.push('    err = pthread_mutexattr_destroy(&tg_pi_attr);');
      out.push('    if (err != 0) {');
      out.push('        atomic_store_explicit(&tg_pi_init_err, err, memory_order_release);');
      out.push('    }');
      out.push('}');
    }

    if (needsRingBuffer) {
      out.push('');
      out.push('/* Bounded Lock-Free SPSC Telemetry Ring Buffer');
      out.push(' * SPSC Contract: Strictly 1 producer thread calls ring_enqueue_nonblocking() and 1 consumer thread calls ring_dequeue_nonblocking(). */');
      out.push('#define TELEM_RING_CAPACITY 256U /* Power-of-two capacity: 255 usable slots + 1 sentinel */');
      out.push('#define TELEM_MAX_RECORD_BYTES 256U');
      out.push('#define PULSE_CODE_TELEMETRY (_PULSE_CODE_MINAVAIL + 1)');
      out.push('_Static_assert((TELEM_RING_CAPACITY & (TELEM_RING_CAPACITY - 1U)) == 0U, "TELEM_RING_CAPACITY must be power of two");');
      if (needsPlaceholderType) {
        out.push('_Static_assert(sizeof(TgIpcMsg) <= TELEM_MAX_RECORD_BYTES, "TgIpcMsg exceeds SPSC slot size");');
      }
      out.push('');
      out.push('typedef struct {');
      out.push('    uint8_t bytes[TELEM_MAX_RECORD_BYTES];');
      out.push('    size_t len;');
      out.push('} TelemRingSlot;');
      out.push('');
      out.push('typedef struct {');
      out.push('    TelemRingSlot slots[TELEM_RING_CAPACITY];');
      out.push('    atomic_size_t head;           /* Consumer-owned read index; producer reads with acquire */');
      out.push('    atomic_size_t tail;           /* Producer-owned write index; consumer reads with acquire */');
      out.push('    atomic_uint_least64_t dropped_count;          /* Producer-only overflow/invalid drop counter */');
      out.push('    atomic_uint_least64_t consumer_discard_count; /* Consumer-only length-mismatch discard counter */');
      out.push('    atomic_int pulse_pending;     /* Coalesced notification flag (0=idle, 1=armed) */');
      out.push('    atomic_uint_least64_t pulse_errors;  /* Tracks failed MsgSendPulse notifications */');
      out.push('} TelemSpscRing;');
      out.push('');
      out.push('static TelemSpscRing g_telem_ring = {');
      out.push('    .head = ATOMIC_VAR_INIT(0U),');
      out.push('    .tail = ATOMIC_VAR_INIT(0U),');
      out.push('    .dropped_count = ATOMIC_VAR_INIT(0ULL),');
      out.push('    .consumer_discard_count = ATOMIC_VAR_INIT(0ULL),');
      out.push('    .pulse_pending = ATOMIC_VAR_INIT(0),');
      out.push('    .pulse_errors = ATOMIC_VAR_INIT(0ULL),');
      out.push('};');
      out.push('');
      out.push('static bool ring_enqueue_nonblocking(TelemSpscRing *r, const void *src, size_t len) {');
      out.push('    if (!r || !src || len == 0U || len > TELEM_MAX_RECORD_BYTES) {');
      out.push('        if (r) atomic_fetch_add_explicit(&r->dropped_count, 1ULL, memory_order_relaxed);');
      out.push('        return false;');
      out.push('    }');
      out.push('    const size_t tail = atomic_load_explicit(&r->tail, memory_order_relaxed);');
      out.push('    const size_t head = atomic_load_explicit(&r->head, memory_order_acquire);');
      out.push('    const size_t next_tail = (tail + 1U) & (TELEM_RING_CAPACITY - 1U);');
      out.push('    if (next_tail == head) {');
      out.push('        /* Full-buffer policy: reject without overwriting unread slot and account drop */');
      out.push('        atomic_fetch_add_explicit(&r->dropped_count, 1ULL, memory_order_relaxed);');
      out.push('        return false;');
      out.push('    }');
      out.push('    memcpy(r->slots[tail].bytes, src, len);');
      out.push('    r->slots[tail].len = len;');
      out.push('    /* Publish slot payload before advancing tail (release); seq_cst fence orders vs pulse_pending */');
      out.push('    atomic_store_explicit(&r->tail, next_tail, memory_order_release);');
      out.push('    atomic_thread_fence(memory_order_seq_cst);');
      out.push('    return true;');
      out.push('}');
      out.push('');
      out.push('static bool ring_dequeue_nonblocking(TelemSpscRing *r, void *dst, size_t dst_cap, size_t *out_len) {');
      out.push('    if (!r || !dst || dst_cap == 0U) return false;');
      out.push('    for (;;) {');
      out.push('        const size_t head = atomic_load_explicit(&r->head, memory_order_relaxed);');
      out.push('        const size_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);');
      out.push('        if (head == tail) return false;');
      out.push('        const size_t rec_len = r->slots[head].len;');
      out.push('        const size_t next_head = (head + 1U) & (TELEM_RING_CAPACITY - 1U);');
      out.push('        if (rec_len == 0U || rec_len > TELEM_MAX_RECORD_BYTES || rec_len > dst_cap) {');
      out.push('            /* Reject invalid or oversized record rather than truncating silently */');
      out.push('            atomic_store_explicit(&r->head, next_head, memory_order_release);');
      out.push('            atomic_fetch_add_explicit(&r->consumer_discard_count, 1ULL, memory_order_relaxed);');
      out.push('            continue;');
      out.push('        }');
      out.push('        memcpy(dst, r->slots[head].bytes, rec_len);');
      out.push('        if (out_len) *out_len = rec_len;');
      out.push('        atomic_store_explicit(&r->head, next_head, memory_order_release);');
      out.push('        return true;');
      out.push('    }');
      out.push('}');
      out.push('');
      out.push('static bool ring_has_data(const TelemSpscRing *r) {');
      out.push('    const size_t head = atomic_load_explicit(&r->head, memory_order_acquire);');
      out.push('    const size_t tail = atomic_load_explicit(&r->tail, memory_order_acquire);');
      out.push('    return head != tail;');
      out.push('}');
    }
    return out;
  };

  if (missingHeaders.length > 0) {
    summary.push(`Added required C11/QNX headers (${missingHeaders.map((h) => `<${h}>`).join(', ')}) before declarations.`);
  }
  if (needsExternalHooks || needsPlaceholderType) {
    summary.push(
      'Added explicit external dependency prototypes and synthesized self-contained TgIpcMsg buffer declarations for previously undeclared variables.'
    );
  }
  if (needsStartupSync) {
    summary.push(
      `Added race-free ref-count + ConnectAttach acquisition, checked MsgSendPulse/ConnectDetach/pthread_join/ChannelDestroy error reporting, non-destructive ChannelDestroy timeout preservation, and 6-step central shutdown lifecycle.`
    );
  }
  if (needsPiHelper) {
    summary.push(
      `Placed global mutex/channel/ring declarations before helper functions and added error-checked pthread_once(&tg_pi_once, timeguard_init_pi_mutexes) for [${uninitOrStaticMutexes.join(', ')}].`
    );
  }

  const outLines: string[] = [];
  let headersInserted = false;
  let preambleInserted = false;

  const fnEntryDeclsInserted = new Set<string>();
  const fnWaitChannelsInserted = new Set<string>();
  const fnRcvGuardsInserted = new Set<string>();
  const fnPendingPulseGuard = new Map<string, string>();
  const fnTimeoutDeclared = new Set<string>();
  const fnCreatedChannels = new Map<string, string[]>();
  const fnAttachedCoids = new Map<string, { coidVar: string; chVar?: string; slotIdx?: number }[]>();
  const fnActiveLockVar = new Map<string, string | null>();
  const fnWhileRewritten = new Set<string>();
  const fnHasReturn = new Set<string>();
  const fnHasTtStreak = new Set<string>();
  const fnHasSfTtStreak = new Set<string>();

  const deferredSendAtUnlock = new Map<
    number,
    { varName: string; errVarName: string; isServerLoop: boolean; rcvVar?: string; hasTtFailFlag?: boolean }
  >();
  const skipLines = new Set<number>();
  let tgSendCounter = 0;

  // Helper to emit per-thread exit cleanup: detach own client connections & clear owned channel readiness bits.
  // Shared channels are destroyed only centrally after pthread_join() + client ConnectDetach() + zero active refs.
  const emitThreadCleanup = (rbId: string, indent: string) => {
    const coids = fnAttachedCoids.get(rbId) ?? [];
    for (let k = coids.length - 1; k >= 0; k--) {
      const c = coids[k];
      if (c.chVar && sharedChannels.includes(c.chVar) && c.slotIdx !== undefined) {
        outLines.push(`${indent}(void)timeguard_detach_coid(&${c.coidVar}, ${c.slotIdx}U, &g_tg_refs_${c.chVar});`);
      } else {
        outLines.push(`${indent}if (${c.coidVar} != -1) {`);
        outLines.push(`${indent}    if (ConnectDetach(${c.coidVar}) == -1) { perror("ConnectDetach"); atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed); }`);
        outLines.push(`${indent}    ${c.coidVar} = -1;`);
        outLines.push(`${indent}}`);
      }
    }
    const chs = fnCreatedChannels.get(rbId) ?? [];
    for (const ch of chs) {
      if (sharedChannels.includes(ch)) {
        outLines.push(
          `${indent}atomic_fetch_and_explicit(&g_channels_ready_mask, ~${channelBitNameMap.get(ch)}, memory_order_seq_cst);`
        );
      } else {
        outLines.push(`${indent}if (${ch} != -1) {`);
        outLines.push(`${indent}    if (ChannelDestroy(${ch}) == -1) { perror("ChannelDestroy"); atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed); } else { ${ch} = -1; }`);
        outLines.push(`${indent}}`);
      }
    }
    const tIdx = threadIdxById.get(rbId);
    if (hasCentralLifecycle && tIdx !== undefined) {
      outLines.push(`${indent}atomic_store_explicit(&g_tg_thread_exited[${tIdx}U], 1, memory_order_release);`);
    }
  };

  if (lastIncludeLine === 0 && missingHeaders.length > 0) {
    outLines.push(...buildHeaderLines());
    headersInserted = true;
  }

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    let line = lines[idx];
    const clean = cleanLines[idx] ?? '';
    const indent = line.match(/^\s*/)?.[0] ?? '';
    const rb = blockByLine.get(lineNum);
    const thread = rb ? threadMap.get(rb.id) : undefined;
    const isDecoupledSrv = rb ? decoupledTargetServers.has(rb.id) : false;

    if (skippedLateMutexDeclLines.has(lineNum) || skipLines.has(lineNum)) {
      continue;
    }

    // Insert preamble helpers right before first function (or its preceding // Thread: comment)
    if (!preambleInserted && lineNum === firstFnStartLine) {
      outLines.push(...buildPreambleHelpers());
      outLines.push('');
      preambleInserted = true;
    }

    // Clean up PTHREAD_MUTEX_INITIALIZER on static global mutexes now dynamically initialized with PI
    if (!rb) {
      const staticMtx = clean.match(/\b([a-zA-Z0-9_]+)\s*=\s*PTHREAD_MUTEX_INITIALIZER\b/);
      if (staticMtx && uninitOrStaticMutexes.includes(staticMtx[1])) {
        line = line.replace(/\s*=\s*PTHREAD_MUTEX_INITIALIZER\b/, '');
      }
      if (/\/\/\s*Missing PTHREAD_PRIO_INHERIT/i.test(line)) {
        line = line.replace(
          /\/\/\s*Missing PTHREAD_PRIO_INHERIT!?/i,
          '// Initialized with PTHREAD_PRIO_INHERIT via timeguard_init_pi_mutexes()'
        );
      }
    }

    // Update stale // HAZARD: / // Missing comments inside remediated thread functions
    if (rb) {
      if (
        /^\s*\/\/\s*(?:HAZARD:|Missing MsgReply on early branch|Note: QNX natively propagates|but if Sensor_Fusion stalls|Even with priority inheritance)/i.test(
          line
        )
      ) {
        continue;
      }
    }

    // Replace inline pthread_mutex_init(&mtx, NULL) with error-checked PI init
    const initNullMatch = clean.match(
      /\bpthread_mutex_init\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*,\s*(NULL|0)\s*\)/
    );
    if (initNullMatch && inlineNullMutexInits.has(lineNum)) {
      const mtxVar = initNullMatch[1];
      outLines.push(`${indent}pthread_mutexattr_t tg_pi_attr_${mtxVar};`);
      outLines.push(`${indent}int tg_attr_rc_${mtxVar} = pthread_mutexattr_init(&tg_pi_attr_${mtxVar});`);
      outLines.push(`${indent}if (tg_attr_rc_${mtxVar} != 0) { return; }`);
      outLines.push(
        `${indent}tg_attr_rc_${mtxVar} = pthread_mutexattr_setprotocol(&tg_pi_attr_${mtxVar}, PTHREAD_PRIO_INHERIT);`
      );
      outLines.push(
        `${indent}if (tg_attr_rc_${mtxVar} != 0) { (void)pthread_mutexattr_destroy(&tg_pi_attr_${mtxVar}); return; }`
      );
      outLines.push(
        `${indent}int tg_init_rc_${mtxVar} = pthread_mutex_init(&${mtxVar}, &tg_pi_attr_${mtxVar});`
      );
      outLines.push(`${indent}(void)pthread_mutexattr_destroy(&tg_pi_attr_${mtxVar});`);
      outLines.push(`${indent}if (tg_init_rc_${mtxVar} != 0) { return; }`);
      summary.push(
        `Configured error-checked pthread_mutexattr_setprotocol(&tg_pi_attr_${mtxVar}, PTHREAD_PRIO_INHERIT) for mutex "${mtxVar}".`
      );
      continue;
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

    // Check pthread_setschedparam() return value
    if (rb && /\bpthread_setschedparam\s*\(/.test(clean) && !/\b=\s*pthread_setschedparam\b/.test(clean) && !/\bif\s*\([^)]*pthread_setschedparam\b/.test(clean)) {
      const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
      const stmt = line.trim().replace(/\s*\/\/.*$/, '');
      outLines.push(`${indent}int tg_sched_rc = ${stmt}`);
      outLines.push(`${indent}if (tg_sched_rc != 0) {`);
      outLines.push(
        `${indent}    fprintf(stderr, "${rb.name}: scheduling setup failed (err=%d); not assuming requested priority\\n", tg_sched_rc);`
      );
      emitThreadCleanup(rb.id, `${indent}    `);
      if (needsShutdownFlag) {
        outLines.push(`${indent}    timeguard_request_shutdown();`);
      }
      outLines.push(`${indent}    ${retStmt}`);
      outLines.push(`${indent}}`);
      summary.push(`Added pthread_setschedparam() error check in ${rb.name}.`);
      continue;
    }

    // Startup readiness wait before first ConnectAttach() in a thread, plus race-free ref-counted acquire
    if (rb && /\bConnectAttach\s*\(/.test(clean)) {
      if (!fnWaitChannelsInserted.has(rb.id) && needsStartupSync) {
        const targets = threadAttachTargets.get(rb.id) ?? [];
        const bits = [...new Set(targets.map((t) => channelBitNameMap.get(t.chVar)).filter(Boolean))] as string[];
        if (bits.length > 0) {
          const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
          outLines.push(`${indent}if (timeguard_wait_for_channels(${bits.join(' | ')}, 1000U) != 0) {`);
          outLines.push(
            `${indent}    fprintf(stderr, "${rb.name}: server channels not ready before attach (errno=%d)\\n", errno);`
          );
          emitThreadCleanup(rb.id, `${indent}    `);
          outLines.push(`${indent}    timeguard_request_shutdown();`);
          outLines.push(`${indent}    ${retStmt}`);
          outLines.push(`${indent}}`);
          fnWaitChannelsInserted.add(rb.id);
        }
      }

      const coidMatch = clean.match(/\b(?:int\s+)?([a-zA-Z0-9_]+)\s*=\s*ConnectAttach\s*\([^,]+,[^,]+,\s*([a-zA-Z0-9_]+)/);
      if (coidMatch && sharedChannels.includes(coidMatch[2]) && coidAttachSlotMap.has(`${rb.id}:${lineNum}`)) {
        const coidVar = coidMatch[1];
        const chVar = coidMatch[2];
        const slotIdx = coidAttachSlotMap.get(`${rb.id}:${lineNum}`)!;
        const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
        outLines.push(`${indent}int ${coidVar} = -1;`);
        outLines.push(
          `${indent}if (timeguard_acquire_channel_coid(&${chVar}, ${channelBitNameMap.get(chVar)}, &g_tg_refs_${chVar}, ${slotIdx}U, &${coidVar}) != 0) {`
        );
        outLines.push(`${indent}    perror("${rb.name}: channel attach failed");`);
        emitThreadCleanup(rb.id, `${indent}    `);
        if (needsShutdownFlag) {
          outLines.push(`${indent}    timeguard_request_shutdown();`);
        }
        outLines.push(`${indent}    ${retStmt}`);
        outLines.push(`${indent}}`);
        summary.push(
          `Replaced raw ConnectAttach() for ${coidVar} in ${rb.name} with race-free reference-counted timeguard_acquire_channel_coid().`
        );
        const coids = fnAttachedCoids.get(rb.id) ?? [];
        coids.push({ coidVar, chVar, slotIdx });
        fnAttachedCoids.set(rb.id, coids);
        continue;
      }

      outLines.push(line);
      if (coidMatch) {
        const coidVar = coidMatch[1];
        const chVar = coidMatch[2];
        const lookahead = cleanLines.slice(idx + 1, Math.min(rb.endLine, idx + 4)).join('\n');
        if (!new RegExp(`\\b${coidVar}\\s*(?:==\\s*-1|<\\s*0)`).test(lookahead)) {
          const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
          outLines.push(`${indent}if (${coidVar} == -1) {`);
          outLines.push(`${indent}    perror("${rb.name}: channel attach failed");`);
          emitThreadCleanup(rb.id, `${indent}    `);
          if (needsShutdownFlag) {
            outLines.push(`${indent}    timeguard_request_shutdown();`);
          }
          outLines.push(`${indent}    ${retStmt}`);
          outLines.push(`${indent}}`);
          summary.push(`Added ${coidVar} == -1 ConnectAttach() error check in ${rb.name}.`);
        }
        const coids = fnAttachedCoids.get(rb.id) ?? [];
        coids.push({ coidVar, chVar });
        fnAttachedCoids.set(rb.id, coids);
      }
      continue;
    }

    // ChannelCreate() error check + readiness signal publication
    if (rb && /\bChannelCreate\s*\(/.test(clean)) {
      const chMatch = clean.match(/\b(?:int\s+)?([a-zA-Z0-9_]+)\s*=\s*ChannelCreate\s*\(/);
      const cleanLineOut = line.replace(/\s*\/\/.*$/, '');
      outLines.push(cleanLineOut);
      if (chMatch) {
        const chVar = chMatch[1];
        const lookahead = cleanLines.slice(idx + 1, Math.min(rb.endLine, idx + 4)).join('\n');
        if (!new RegExp(`\\b${chVar}\\s*(?:==\\s*-1|<\\s*0)`).test(lookahead)) {
          const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
          outLines.push(`${indent}if (${chVar} == -1) {`);
          outLines.push(`${indent}    perror("${rb.name}: channel create failed");`);
          emitThreadCleanup(rb.id, `${indent}    `);
          if (needsShutdownFlag) {
            outLines.push(`${indent}    timeguard_request_shutdown();`);
          }
          outLines.push(`${indent}    ${retStmt}`);
          outLines.push(`${indent}}`);
          summary.push(`Added ${chVar} == -1 ChannelCreate() error check in ${rb.name}.`);
        }
        const chs = fnCreatedChannels.get(rb.id) ?? [];
        chs.push(chVar);
        fnCreatedChannels.set(rb.id, chs);

        const bitName = channelBitNameMap.get(chVar);
        if (bitName) {
          outLines.push(
            `${indent}atomic_fetch_or_explicit(&g_channels_ready_mask, ${bitName}, memory_order_release);`
          );
        }
      }
      continue;
    }

    // Shutdown-aware while loop for remediated threads
    if (rb && needsShutdownFlag && /^\s*while\s*\(\s*1\s*\)\s*\{/.test(clean) && !fnWhileRewritten.has(rb.id)) {
      if (isDecoupledSrv) {
        outLines.push(`${indent}uint64_t tg_last_pulse_err = 0ULL;`);
        outLines.push(`${indent}unsigned int tg_logger_tt_fail_streak = 0U;`);
      } else if (threadReceiveVars.has(rb.id)) {
        outLines.push(`${indent}unsigned int tg_rcv_tt_fail_streak = 0U;`);
      }
      if (!isDecoupledSrv && (unboundedMsgSendLines.size > 0 || timeoutConsumedBySendLine.size > 0)) {
        const rbClean = cleanLines.slice(rb.startLine - 1, rb.endLine).join('\n');
        if (/\b(MsgSend|MsgSendv)\s*\(/.test(rbClean)) {
          const hasHeldSend = [...unboundedMsgSendLines].some((ln) => ln >= rb.startLine && ln <= rb.endLine);
          if (hasHeldSend || /\bTimerTimeout\s*\(/.test(rbClean)) {
            if (threadReceiveVars.has(rb.id)) {
              outLines.push(`${indent}unsigned int tg_sf_tt_fail_streak = 0U;`);
              fnHasSfTtStreak.add(rb.id);
            } else {
              outLines.push(`${indent}unsigned int tg_tt_fail_streak = 0U;`);
              fnHasTtStreak.add(rb.id);
            }
          }
        }
      }
      line = line.replace(
        /\bwhile\s*\(\s*1\s*\)/,
        'while (!atomic_load_explicit(&g_shutdown_requested, memory_order_acquire))'
      );
      fnWhileRewritten.add(rb.id);
      outLines.push(line);
      continue;
    }

    // Convert decoupled logger server from synchronous MsgReceive + slow I/O + MsgReply to drained MsgReceivePulse
    if (isDecoupledSrv && rb) {
      const rcvMatch = clean.match(/\b(?:int\s+)?([a-zA-Z0-9_]+)\s*=\s*MsgReceive\s*\(\s*([^,]+),/);
      if (rcvMatch) {
        const rcvVar = rcvMatch[1];
        const chidVar = rcvMatch[2].trim();
        const slowIoInfo = threadHasSlowIo.get(rb.id);
        const slowStmt = slowIoInfo
          ? (lines[slowIoInfo.line - 1] ?? '').trim().replace(/\s*\/\/.*$/, '')
          : '/* process dequeued telemetry packet */';

        const msgArgMatch = clean.match(/\bMsgReceive\s*\(\s*[^,]+,\s*&?\s*([a-zA-Z0-9_]+)/);
        const pktVar = msgArgMatch ? msgArgMatch[1] : 'log_pkt';

        for (let lk = idx + 1; lk < rb.endLine; lk++) {
          const lkClean = cleanLines[lk] ?? '';
          if (new RegExp(`^\\s*if\\s*\\(\\s*${rcvVar}\\s*==\\s*-1\\s*\\)\\s*continue\\s*;`).test(lkClean)) {
            skipLines.add(lk + 1);
            break;
          }
          if (lkClean.trim().length > 0) break;
        }

        outLines.push(`${indent}/* TIMEGUARD: Drain all queued telemetry entries before sleeping so logger never stalls with pending records */`);
        outLines.push(`${indent}for (;;) {`);
        outLines.push(`${indent}    size_t tg_pkt_len = 0U;`);
        outLines.push(`${indent}    while (ring_dequeue_nonblocking(&g_telem_ring, &${pktVar}, sizeof(${pktVar}), &tg_pkt_len)) {`);
        outLines.push(`${indent}        /* Isolated off RT IPC path; target WCET & interruptibility of callee remain NOT VERIFIED */`);
        outLines.push(`${indent}        ${slowStmt}`);
        outLines.push(`${indent}    }`);
        outLines.push(`${indent}    atomic_store_explicit(&g_telem_ring.pulse_pending, 0, memory_order_seq_cst);`);
        outLines.push(`${indent}    atomic_thread_fence(memory_order_seq_cst);`);
        outLines.push(`${indent}    if (!ring_has_data(&g_telem_ring)) {`);
        outLines.push(`${indent}        break;`);
        outLines.push(`${indent}    }`);
        outLines.push(`${indent}}`);
        outLines.push(`${indent}if (atomic_load_explicit(&g_shutdown_requested, memory_order_acquire) != 0) {`);
        outLines.push(`${indent}    break;`);
        outLines.push(`${indent}}`);
        outLines.push(`${indent}/* Always arm bounded _NTO_TIMEOUT_RECEIVE (5 ms on pulse failure, 50 ms watchdog otherwise) to prevent indefinite blocking */`);
        outLines.push(`${indent}uint64_t tg_cur_pulse_err = atomic_load_explicit(&g_telem_ring.pulse_errors, memory_order_acquire);`);
        outLines.push(`${indent}bool tg_pulse_err_active = (tg_cur_pulse_err != tg_last_pulse_err);`);
        outLines.push(`${indent}tg_last_pulse_err = tg_cur_pulse_err;`);
        outLines.push(`${indent}uint64_t tg_wake_ns = tg_pulse_err_active ? 5000000ULL : 50000000ULL;`);
        outLines.push(`${indent}if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &tg_wake_ns, NULL) == -1) {`);
        outLines.push(`${indent}    tg_logger_tt_fail_streak++;`);
        outLines.push(`${indent}    fprintf(stderr, "${rb.name}: receive TimerTimeout failed (errno=%d, streak=%u); bounded backoff\\n", errno, tg_logger_tt_fail_streak);`);
        outLines.push(`${indent}    if (tg_logger_tt_fail_streak >= 10U) {`);
        outLines.push(`${indent}        timeguard_request_shutdown();`);
        outLines.push(`${indent}        break;`);
        outLines.push(`${indent}    }`);
        outLines.push(`${indent}    struct timespec tg_backoff = { 0, 5000000L };`);
        outLines.push(`${indent}    (void)nanosleep(&tg_backoff, NULL);`);
        outLines.push(`${indent}    continue;`);
        outLines.push(`${indent}}`);
        outLines.push(`${indent}tg_logger_tt_fail_streak = 0U;`);
        outLines.push(`${indent}struct _pulse tg_pulse;`);
        outLines.push(
          `${indent}int ${rcvVar} = MsgReceivePulse(${chidVar}, &tg_pulse, sizeof(tg_pulse), NULL); /* TIMEGUARD: Async pulse drain */`
        );
        outLines.push(`${indent}if (${rcvVar} == -1) {`);
        outLines.push(`${indent}    if (errno == EINTR || errno == ETIMEDOUT) continue;`);
        outLines.push(`${indent}    perror("${rb.name}: receive pulse error");`);
        outLines.push(`${indent}    timeguard_request_shutdown();`);
        outLines.push(`${indent}    break;`);
        outLines.push(`${indent}}`);
        outLines.push(`${indent}if (tg_pulse.code == PULSE_CODE_SHUTDOWN) {`);
        outLines.push(`${indent}    break;`);
        outLines.push(`${indent}}`);
        fnRcvGuardsInserted.add(rb.id);
        summary.push(
          `Converted ${rb.name} from synchronous MsgReceive() to bounded-wakeup MsgReceivePulse() with lost-wakeup prevention, shutdown pulse handling, and non-RT ring drain (target I/O WCET & interruptibility remain NOT VERIFIED).`
        );
        continue;
      }

      if (threadHasSlowIo.get(rb.id)?.line === lineNum || /\bMsgReply\s*\(/.test(clean)) {
        continue;
      }
    }

    // Replace slow-logger MsgSend with bounded SPSC ring buffer + genuine coalesced pulse notification
    if (slowCoupleLines.has(lineNum)) {
      const m = clean.match(/\bMsgSend\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*([^,]+),/);
      const coidVar = m?.[1] ?? 'logger_coid';
      const payloadPtr = m?.[2]?.trim() ?? '&log_pkt';
      const sizeofArg = payloadPtr.startsWith('&') ? payloadPtr.slice(1).trim() : `*${payloadPtr}`;
      outLines.push(
        `${indent}/* TIMEGUARD: Bounded lock-free SPSC telemetry enqueue + coalesced pulse (8-bit code + 32-bit value) */`
      );
      outLines.push(`${indent}if (ring_enqueue_nonblocking(&g_telem_ring, ${payloadPtr}, sizeof(${sizeofArg}))) {`);
      outLines.push(
        `${indent}    if (atomic_exchange_explicit(&g_telem_ring.pulse_pending, 1, memory_order_seq_cst) == 0) {`
      );
      outLines.push(
        `${indent}        uint32_t tg_tail_seq = (uint32_t)atomic_load_explicit(&g_telem_ring.tail, memory_order_relaxed);`
      );
      outLines.push(
        `${indent}        if (MsgSendPulse(${coidVar}, 15, PULSE_CODE_TELEMETRY, (int)tg_tail_seq) == -1) {`
      );
      outLines.push(
        `${indent}            atomic_store_explicit(&g_telem_ring.pulse_pending, 0, memory_order_seq_cst);`
      );
      outLines.push(
        `${indent}            atomic_fetch_add_explicit(&g_telem_ring.pulse_errors, 1ULL, memory_order_relaxed);`
      );
      outLines.push(`${indent}        }`);
      outLines.push(`${indent}    }`);
      outLines.push(`${indent}}`);
      summary.push(
        `Decoupled slow-logger MsgSend(${coidVar}, ...) at line ${lineNum} via bounded SPSC ring buffer + coalesced MsgSendPulse() (with bounded logger wakeup on pulse failure).`
      );
      continue;
    }

    // Defer blocking I/O in remaining synchronous servers until after MsgReply()
    if (!isDecoupledSrv && skippedSlowIoLines.has(lineNum)) {
      outLines.push(
        `${indent}/* TIMEGUARD: Deferred blocking I/O (${threadHasSlowIo.get(rb?.id ?? '')?.call}) until after MsgReply() so caller is not REPLY-BLOCKED */`
      );
      summary.push(
        `Moved blocking I/O (${threadHasSlowIo.get(rb?.id ?? '')?.call}) after MsgReply() in ${rb?.name ?? 'server'}.`
      );
      continue;
    }

    // Handle pthread_mutex_lock(&mtx) error checking (and PI init status check)
    if (rb && /\bpthread_mutex_lock\s*\(/.test(clean) && !/\b=\s*pthread_mutex_lock\b/.test(clean)) {
      const mtxMatch = clean.match(/\bpthread_mutex_lock\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*\)/);
      if (mtxMatch) {
        const mtxVar = mtxMatch[1];
        const rcvVar = threadReceiveVars.get(rb.id);
        if (uninitOrStaticMutexes.includes(mtxVar)) {
          outLines.push(`${indent}int tg_pi_err_${mtxVar} = atomic_load_explicit(&tg_pi_init_err, memory_order_acquire);`);
          outLines.push(`${indent}if (tg_pi_err_${mtxVar} != 0) {`);
          if (rcvVar) {
            outLines.push(`${indent}    if (MsgError(${rcvVar}, tg_pi_err_${mtxVar}) == -1 && errno != ESRCH) { perror("MsgError"); }`);
          }
          outLines.push(`${indent}    timeguard_request_shutdown();`);
          outLines.push(`${indent}    break;`);
          outLines.push(`${indent}}`);
        }
        outLines.push(`${indent}int tg_lock_rc_${mtxVar} = pthread_mutex_lock(&${mtxVar});`);
        outLines.push(`${indent}if (tg_lock_rc_${mtxVar} != 0) {`);
        if (rcvVar) {
          outLines.push(`${indent}    if (MsgError(${rcvVar}, tg_lock_rc_${mtxVar}) == -1 && errno != ESRCH) { perror("MsgError"); }`);
        }
        outLines.push(`${indent}    fprintf(stderr, "${rb.name}: mutex lock failed (err=%d); aborting loop\\n", tg_lock_rc_${mtxVar});`);
        outLines.push(`${indent}    timeguard_request_shutdown();`);
        outLines.push(`${indent}    break;`);
        outLines.push(`${indent}}`);
        fnActiveLockVar.set(rb.id, mtxVar);
        summary.push(`Added pthread_mutex_lock(&${mtxVar}) error check in ${rb.name}.`);
        continue;
      }
    }

    // Handle pthread_mutex_unlock(&mtx) error checking + deferred send/timeout error reply
    // Never continue normal operation if pthread_mutex_unlock() fails (mutex ownership unresolved).
    if (rb && /\bpthread_mutex_unlock\s*\(/.test(clean) && !/\b=\s*pthread_mutex_unlock\b/.test(clean)) {
      const mtxMatch = clean.match(/\bpthread_mutex_unlock\s*\(\s*&?\s*([a-zA-Z0-9_]+)\s*\)/);
      if (mtxMatch) {
        const mtxVar = mtxMatch[1];
        const rcvVar = threadReceiveVars.get(rb.id);
        const deferred = deferredSendAtUnlock.get(lineNum);
        outLines.push(`${indent}int tg_unlock_rc_${mtxVar} = pthread_mutex_unlock(&${mtxVar});`);
        if (deferred) {
          outLines.push(`${indent}if (tg_unlock_rc_${mtxVar} != 0) {`);
          outLines.push(
            `${indent}    int tg_err = (${deferred.varName} == -1 && ${deferred.errVarName} != 0) ? ${deferred.errVarName} : tg_unlock_rc_${mtxVar};`
          );
          if (deferred.isServerLoop && deferred.rcvVar) {
            outLines.push(
              `${indent}    if (MsgError(${deferred.rcvVar}, tg_err) == -1 && errno != ESRCH) { perror("MsgError"); }`
            );
          }
          outLines.push(
            `${indent}    fprintf(stderr, "${rb.name}: mutex unlock failed (err=%d); mutex ownership unresolved, shutting down\\n", tg_unlock_rc_${mtxVar});`
          );
          outLines.push(`${indent}    timeguard_request_shutdown();`);
          outLines.push(`${indent}    break;`);
          outLines.push(`${indent}}`);
          outLines.push(`${indent}if (${deferred.varName} == -1) {`);
          outLines.push(
            `${indent}    int tg_err = (${deferred.errVarName} != 0) ? ${deferred.errVarName} : ETIMEDOUT;`
          );
          if (deferred.isServerLoop && deferred.rcvVar) {
            outLines.push(
              `${indent}    if (MsgError(${deferred.rcvVar}, tg_err) == -1 && errno != ESRCH) { perror("MsgError"); }`
            );
          } else {
            outLines.push(`${indent}    fprintf(stderr, "${rb.name}: IPC send/timeout failure (err=%d)\\n", tg_err);`);
          }
          if (deferred.hasTtFailFlag && fnHasSfTtStreak.has(rb.id)) {
            outLines.push(`${indent}    if (tg_send_tt_failed) {`);
            outLines.push(`${indent}        tg_sf_tt_fail_streak++;`);
            outLines.push(`${indent}        if (tg_sf_tt_fail_streak >= 5U) {`);
            outLines.push(`${indent}            timeguard_request_shutdown();`);
            outLines.push(`${indent}            break;`);
            outLines.push(`${indent}        }`);
            outLines.push(`${indent}        struct timespec tg_tt_backoff = { 0, 1000000L * (long)tg_sf_tt_fail_streak };`);
            outLines.push(`${indent}        (void)nanosleep(&tg_tt_backoff, NULL);`);
            outLines.push(`${indent}    } else {`);
            outLines.push(`${indent}        tg_sf_tt_fail_streak = 0U;`);
            outLines.push(`${indent}    }`);
          }
          outLines.push(`${indent}    continue;`);
          outLines.push(`${indent}}`);
          if (fnHasSfTtStreak.has(rb.id)) {
            outLines.push(`${indent}tg_sf_tt_fail_streak = 0U;`);
          }
        } else {
          outLines.push(`${indent}if (tg_unlock_rc_${mtxVar} != 0) {`);
          if (rcvVar) {
            outLines.push(`${indent}    if (MsgError(${rcvVar}, tg_unlock_rc_${mtxVar}) == -1 && errno != ESRCH) { perror("MsgError"); }`);
          }
          outLines.push(
            `${indent}    fprintf(stderr, "${rb.name}: mutex unlock failed (err=%d); mutex ownership unresolved, shutting down\\n", tg_unlock_rc_${mtxVar});`
          );
          outLines.push(`${indent}    timeguard_request_shutdown();`);
          outLines.push(`${indent}    break;`);
          outLines.push(`${indent}}`);
        }
        fnActiveLockVar.set(rb.id, null);
        summary.push(`Added pthread_mutex_unlock(&${mtxVar}) error check in ${rb.name} with safe termination on unresolved ownership.`);
        continue;
      }
    }

    // Handle existing TimerTimeout() lines (fix partial flags & check == -1 with bounded backoff before MsgSend)
    if (rb && timeoutConsumedBySendLine.has(lineNum)) {
      const info = timeoutConsumedBySendLine.get(lineNum)!;
      let ttExpr = clean.trim().replace(/;$/, '');
      if (info.isPartial) {
        ttExpr = ttExpr.replace(
          /(\bTimerTimeout\s*\(\s*[^,]+,\s*)([^,]+)(,)/,
          '$1_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY$3'
        );
        summary.push(
          `Updated TimerTimeout() at line ${lineNum} to guard both SEND-blocked and REPLY-blocked phases (_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY).`
        );
      }
      const rcvVar = threadReceiveVars.get(rb.id);
      const heldLock = fnActiveLockVar.get(rb.id);
      if (!heldLock) {
        outLines.push(`${indent}if (${ttExpr} == -1) {`);
        outLines.push(`${indent}    int tg_tt_err = errno ? errno : EINVAL;`);
        if (rcvVar) {
          outLines.push(`${indent}    if (MsgError(${rcvVar}, tg_tt_err) == -1 && errno != ESRCH) { perror("MsgError"); }`);
        }
        if (fnHasTtStreak.has(rb.id)) {
          outLines.push(`${indent}    tg_tt_fail_streak++;`);
          outLines.push(`${indent}    fprintf(stderr, "${rb.name}: timeout arming failed (errno=%d, streak=%u); bounded backoff\\n", tg_tt_err, tg_tt_fail_streak);`);
          outLines.push(`${indent}    if (tg_tt_fail_streak >= 5U) { timeguard_request_shutdown(); break; }`);
          outLines.push(`${indent}    struct timespec tg_tt_backoff = { 0, 1000000L * (long)tg_tt_fail_streak };`);
          outLines.push(`${indent}    (void)nanosleep(&tg_tt_backoff, NULL);`);
        } else {
          outLines.push(`${indent}    fprintf(stderr, "${rb.name}: timeout arming failed (errno=%d); skipping unprotected send\\n", tg_tt_err);`);
          outLines.push(`${indent}    struct timespec tg_tt_backoff = { 0, 1000000L };`);
          outLines.push(`${indent}    (void)nanosleep(&tg_tt_backoff, NULL);`);
        }
        outLines.push(`${indent}    continue;`);
        outLines.push(`${indent}}`);
        if (fnHasTtStreak.has(rb.id)) {
          outLines.push(`${indent}tg_tt_fail_streak = 0U;`);
        }
        summary.push(`Added TimerTimeout() return-value check and bounded backoff before MsgSend at line ${lineNum}.`);
        continue;
      }
      line = `${indent}${ttExpr};`;
    }

    // Handle MsgSend / MsgSendv: arm TimerTimeout if unbounded, ALWAYS check TimerTimeout == -1 with bounded backoff, and capture/check rc == -1
    if (rb && /\b(MsgSend|MsgSendv)\s*\(/.test(clean) && !slowCoupleLines.has(lineNum)) {
      const isUnbounded = unboundedMsgSendLines.has(lineNum);
      const isUnchecked = uncheckedMsgSendLines.has(lineNum);
      const heldLock = fnActiveLockVar.get(rb.id);
      const rcvVar = threadReceiveVars.get(rb.id);

      let unlockLine: number | null = null;
      for (let ln = lineNum + 1; ln <= Math.min(rb.endLine, lineNum + 4); ln++) {
        if (/\bpthread_mutex_unlock\s*\(/.test(cleanLines[ln - 1] ?? '')) {
          unlockLine = ln;
          break;
        }
        if (/\b(MsgSend|MsgReply|MsgError)\s*\(/.test(cleanLines[ln - 1] ?? '')) break;
      }

      const assignMatch = clean.match(/\b([a-zA-Z0-9_]+)\s*=\s*(?:MsgSend|MsgSendv)\s*\(/);
      const sendIdx = tgSendCounter;
      if (!assignMatch) tgSendCounter += 1;
      const rcVar = assignMatch
        ? assignMatch[1]
        : `tg_send_rc${sendIdx > 0 ? `_${sendIdx}` : ''}`;
      const errVar = `tg_send_err${sendIdx > 0 ? `_${sendIdx}` : ''}`;

      if (heldLock && unlockLine !== null) {
        if (isUnbounded && !fnTimeoutDeclared.has(rb.id)) {
          outLines.push(
            `${indent}uint64_t tg_timeout_ns = 1500000ULL; /* TIMEGUARD: 1.5 ms bounded SEND+REPLY wait */`
          );
          fnTimeoutDeclared.add(rb.id);
        }
        const sendCallExpr = assignMatch
          ? clean.trim().replace(/\s*\/\/.*$/, '')
          : `${rcVar} = ${clean.trim().replace(/\s*\/\/.*$/, '')}`;
        outLines.push(`${indent}int ${rcVar} = -1;`);
        outLines.push(`${indent}int ${errVar} = 0;`);
        outLines.push(`${indent}bool tg_send_tt_failed = false;`);
        if (isUnbounded) {
          outLines.push(
            `${indent}if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &tg_timeout_ns, NULL) == -1) {`
          );
          outLines.push(`${indent}    ${errVar} = errno ? errno : EINVAL;`);
          outLines.push(`${indent}    tg_send_tt_failed = true;`);
          outLines.push(`${indent}} else {`);
          outLines.push(`${indent}    ${sendCallExpr}`);
          outLines.push(`${indent}    if (${rcVar} == -1) {`);
          outLines.push(`${indent}        ${errVar} = errno ? errno : ETIMEDOUT;`);
          outLines.push(`${indent}    }`);
          outLines.push(`${indent}}`);
          summary.push(
            `Armed error-checked TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) before MsgSend() at line ${lineNum}.`
          );
        } else {
          outLines.push(`${indent}${sendCallExpr}`);
          outLines.push(`${indent}if (${rcVar} == -1) { ${errVar} = errno ? errno : ETIMEDOUT; }`);
        }
        deferredSendAtUnlock.set(unlockLine, {
          varName: rcVar,
          errVarName: errVar,
          isServerLoop: Boolean(rcvVar),
          rcvVar,
          hasTtFailFlag: true,
        });
        summary.push(`Added ${rcVar} == -1 check for bounded MsgSend() at line ${lineNum}.`);
        continue;
      }

      // Unlocked MsgSend: check TimerTimeout == -1 with bounded backoff BEFORE executing MsgSend
      if (isUnbounded) {
        if (!fnTimeoutDeclared.has(rb.id)) {
          outLines.push(
            `${indent}uint64_t tg_timeout_ns = 1500000ULL; /* TIMEGUARD: 1.5 ms bounded SEND+REPLY wait */`
          );
          fnTimeoutDeclared.add(rb.id);
        }
        outLines.push(
          `${indent}if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &tg_timeout_ns, NULL) == -1) {`
        );
        outLines.push(`${indent}    int tg_tt_err = errno ? errno : EINVAL;`);
        if (rcvVar) {
          outLines.push(`${indent}    if (MsgError(${rcvVar}, tg_tt_err) == -1 && errno != ESRCH) { perror("MsgError"); }`);
        }
        if (fnHasTtStreak.has(rb.id)) {
          outLines.push(`${indent}    tg_tt_fail_streak++;`);
          outLines.push(
            `${indent}    fprintf(stderr, "${rb.name}: timeout arming failed (errno=%d, streak=%u); bounded backoff\\n", tg_tt_err, tg_tt_fail_streak);`
          );
          outLines.push(`${indent}    if (tg_tt_fail_streak >= 5U) { timeguard_request_shutdown(); break; }`);
          outLines.push(`${indent}    struct timespec tg_tt_backoff = { 0, 1000000L * (long)tg_tt_fail_streak };`);
          outLines.push(`${indent}    (void)nanosleep(&tg_tt_backoff, NULL);`);
        } else {
          outLines.push(
            `${indent}    fprintf(stderr, "${rb.name}: timeout arming failed (errno=%d); bounded backoff\\n", tg_tt_err);`
          );
          outLines.push(`${indent}    struct timespec tg_tt_backoff = { 0, 1000000L };`);
          outLines.push(`${indent}    (void)nanosleep(&tg_tt_backoff, NULL);`);
        }
        outLines.push(`${indent}    continue;`);
        outLines.push(`${indent}}`);
        if (fnHasTtStreak.has(rb.id)) {
          outLines.push(`${indent}tg_tt_fail_streak = 0U;`);
        }
        summary.push(
          `Armed error-checked TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) with bounded backoff before MsgSend() at line ${lineNum}.`
        );
      }

      if (isUnchecked) {
        if (!assignMatch) {
          line = line.replace(/\b(MsgSend|MsgSendv)\s*\(/, `int ${rcVar} = $1(`).replace(/\s*\/\/.*$/, '');
        }
        outLines.push(line);
        if (rcvVar) {
          outLines.push(
            `${indent}if (${rcVar} == -1) { int tg_err = errno ? errno : ETIMEDOUT; if (MsgError(${rcvVar}, tg_err) == -1 && errno != ESRCH) { perror("MsgError"); } continue; }`
          );
        } else {
          outLines.push(
            `${indent}if (${rcVar} == -1) { fprintf(stderr, "${rb.name}: IPC send failed (errno=%d); safe fallback\\n", errno ? errno : ETIMEDOUT); continue; }`
          );
        }
        summary.push(`Added ${rcVar} == -1 (ETIMEDOUT) check after bounded MsgSend() at line ${lineNum}.`);
        continue;
      }
    }

    // Insert MsgError before early single-line exit inside MsgReceive loop
    if (rb && earlySingleExitLines.has(lineNum)) {
      const rcvVar = threadReceiveVars.get(rb.id)!;
      const earlyMatch = clean.match(/if\s*\(([^)]+)\)\s*(continue|return\b[^;]*|break)\s*;/);
      if (earlyMatch) {
        outLines.push(`${indent}if (${earlyMatch[1].trim()}) {`);
        outLines.push(
          `${indent}    if (MsgError(${rcvVar}, EINVAL) == -1 && errno != ESRCH) { perror("${rb.name}: error reply"); }`
        );
        outLines.push(`${indent}    ${earlyMatch[2]};`);
        outLines.push(`${indent}}`);
        summary.push(
          `Added error-checked MsgError(${rcvVar}, EINVAL) before early ${earlyMatch[2]} at line ${lineNum} so callers do not stall REPLY-BLOCKED.`
        );
        continue;
      }
    }

    // Insert MsgError before early multi-line exit inside MsgReceive loop
    if (rb && earlyMultiExitContinueLines.has(lineNum)) {
      const rcvVar = threadReceiveVars.get(rb.id)!;
      outLines.push(
        `${indent}if (MsgError(${rcvVar}, EINVAL) == -1 && errno != ESRCH) { perror("${rb.name}: error reply"); }`
      );
      outLines.push(line);
      summary.push(
        `Added error-checked MsgError(${rcvVar}, EINVAL) before early exit at line ${lineNum}.`
      );
      continue;
    }

    // Wrap MsgReply() calls with error checking
    if (rb && /\bMsgReply\s*\(/.test(clean) && !/\b=\s*MsgReply\s*\(/.test(clean) && !/\bif\s*\([^)]*MsgReply\s*\(/.test(clean)) {
      const replyStmt = clean.trim().replace(/;$/, '');
      outLines.push(`${indent}if (${replyStmt} == -1 && errno != ESRCH) {`);
      outLines.push(`${indent}    perror("${rb.name}: reply failed");`);
      outLines.push(`${indent}}`);
      summary.push(`Added MsgReply() return check in ${rb.name} at line ${lineNum}.`);
      continue;
    }

    // Replace bare `if (rcvid == -1) continue;` with EINTR-only retry + bounded shutdown poll + fatal break,
    // and emit any pending rcvid == 0 (_pulse) guard immediately afterward.
    if (rb && !isDecoupledSrv && threadReceiveVars.has(rb.id)) {
      const rcvVar = threadReceiveVars.get(rb.id)!;
      if (new RegExp(`^\\s*if\\s*\\(\\s*${rcvVar}\\s*==\\s*-1\\s*\\)\\s*continue\\s*;`).test(clean)) {
        outLines.push(`${indent}if (${rcvVar} == -1) {`);
        outLines.push(`${indent}    if (errno == EINTR) {`);
        outLines.push(`${indent}        continue; /* Retry signal interruption only */`);
        outLines.push(`${indent}    }`);
        outLines.push(`${indent}    if (tg_rcv_tt_armed && errno == ETIMEDOUT) {`);
        outLines.push(`${indent}        continue; /* Bounded _NTO_TIMEOUT_RECEIVE poll elapsed; while() re-checks g_shutdown_requested */`);
        outLines.push(`${indent}    }`);
        outLines.push(`${indent}    perror("${rb.name}: fatal MsgReceive error");`);
        outLines.push(`${indent}    timeguard_request_shutdown();`);
        outLines.push(`${indent}    break;`);
        outLines.push(`${indent}}`);
        summary.push(
          `Replaced bare ${rcvVar} == -1 continue in ${rb.name} with EINTR-only retry, bounded shutdown poll check, and safe termination on fatal errors.`
        );
        if (fnPendingPulseGuard.has(rb.id)) {
          const pRcvVar = fnPendingPulseGuard.get(rb.id)!;
          const msgArgM = cleanLines
            .slice(rb.startLine - 1, rb.endLine)
            .join('\n')
            .match(/\bMsgReceive\s*\(\s*[^,]+,\s*&?\s*([a-zA-Z0-9_]+)/);
          const msgBuf = msgArgM?.[1];
          if (msgBuf && (perThreadUndeclaredVars.get(rb.id)?.includes(msgBuf) || discoveredMsgFields.has('pulse'))) {
            outLines.push(
              `${indent}if (${pRcvVar} == 0) { if (${msgBuf}.pulse.code == PULSE_CODE_SHUTDOWN) break; continue; }`
            );
          } else {
            outLines.push(
              `${indent}if (${pRcvVar} == 0) { /* handle _pulse (e.g. _PULSE_CODE_DISCONNECT) */ continue; }`
            );
          }
          summary.push(`Added ${pRcvVar} == 0 (_pulse) guard with PULSE_CODE_SHUTDOWN check in ${rb.name}.`);
          fnPendingPulseGuard.delete(rb.id);
        }
        continue;
      }
    }

    // Arm bounded _NTO_TIMEOUT_RECEIVE before MsgReceive() so blocked servers wake cleanly on shutdown
    if (rb && !isDecoupledSrv && /\bMsgReceive\s*\(/.test(clean) && fnWhileRewritten.has(rb.id)) {
      outLines.push(`${indent}uint64_t tg_rcv_wake_ns = 50000000ULL; /* Bounded 50 ms shutdown-poll guard */`);
      outLines.push(
        `${indent}bool tg_rcv_tt_armed = (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_RECEIVE, NULL, &tg_rcv_wake_ns, NULL) != -1);`
      );
      outLines.push(`${indent}if (!tg_rcv_tt_armed) {`);
      outLines.push(`${indent}    tg_rcv_tt_fail_streak++;`);
      outLines.push(
        `${indent}    fprintf(stderr, "${rb.name}: receive TimerTimeout failed (errno=%d, streak=%u); bounded backoff\\n", errno, tg_rcv_tt_fail_streak);`
      );
      outLines.push(`${indent}    if (tg_rcv_tt_fail_streak >= 5U) {`);
      outLines.push(`${indent}        timeguard_request_shutdown();`);
      outLines.push(`${indent}        break;`);
      outLines.push(`${indent}    }`);
      outLines.push(`${indent}    struct timespec tg_rcv_backoff = { 0, 5000000L };`);
      outLines.push(`${indent}    (void)nanosleep(&tg_rcv_backoff, NULL);`);
      outLines.push(`${indent}    continue;`);
      outLines.push(`${indent}}`);
      outLines.push(`${indent}tg_rcv_tt_fail_streak = 0U;`);
    }

    // Emit current line
    if (rb && /\breturn\b/.test(clean) && lineNum < rb.endLine) {
      fnHasReturn.add(rb.id);
    }
    outLines.push(line);

    // Insert missing headers right after the last #include
    if (!headersInserted && lastIncludeLine > 0 && lineNum === lastIncludeLine && missingHeaders.length > 0) {
      outLines.push(...buildHeaderLines());
      headersInserted = true;
    }

    // Insert deferred blocking I/O right after MsgReply()
    const deferredIo = deferredIoByReplyLine.get(lineNum);
    if (deferredIo) {
      outLines.push(
        `${indent}${deferredIo.codeLine.trim()} /* TIMEGUARD: Executed after MsgReply() */`
      );
    }

    // At thread function entry: declare local message placeholders, silence unused arg, and run pthread_once PI init
    if (rb && lineNum === rb.startLine && !fnEntryDeclsInserted.has(rb.id)) {
      if (perThreadUnusedArg.has(rb.id)) {
        outLines.push('    (void)arg;');
      }
      const undecl = perThreadUndeclaredVars.get(rb.id) ?? [];
      for (const v of undecl) {
        outLines.push(`    TgIpcMsg ${v} = {0};`);
      }
      if (needsPiHelper) {
        const lockedInThread = uninitOrStaticMutexes.filter((m) =>
          new RegExp(`\\bpthread_mutex_(?:lock|timedlock)\\s*\\(\\s*&?\\s*${m}\\b`).test(
            cleanLines.slice(rb.startLine - 1, rb.endLine).join('\n')
          )
        );
        if (lockedInThread.length > 0) {
          const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
          outLines.push('    int tg_once_rc = pthread_once(&tg_pi_once, timeguard_init_pi_mutexes); /* Thread-safe PTHREAD_PRIO_INHERIT init */');
          outLines.push('    if (tg_once_rc != 0 || atomic_load_explicit(&tg_pi_init_err, memory_order_acquire) != 0) {');
          outLines.push('        int tg_pi_err = (tg_once_rc != 0) ? tg_once_rc : atomic_load_explicit(&tg_pi_init_err, memory_order_acquire);');
          outLines.push(`        fprintf(stderr, "${rb.name}: PI mutex init failed (err=%d)\\n", tg_pi_err);`);
          emitThreadCleanup(rb.id, '        ');
          outLines.push('        timeguard_request_shutdown();');
          outLines.push(`        ${retStmt}`);
          outLines.push('    }');
        }
      }
      fnEntryDeclsInserted.add(rb.id);
    }

    // Insert deferred rcvid == 0 (_pulse) guard right after existing rcvid == -1 check
    if (rb && fnPendingPulseGuard.has(rb.id)) {
      const pRcvVar = fnPendingPulseGuard.get(rb.id)!;
      if (new RegExp(`\\b${pRcvVar}\\s*(?:==\\s*-1|<\\s*0)`).test(clean)) {
        const msgArgM = cleanLines
          .slice(rb.startLine - 1, rb.endLine)
          .join('\n')
          .match(/\bMsgReceive\s*\(\s*[^,]+,\s*&?\s*([a-zA-Z0-9_]+)/);
        const msgBuf = msgArgM?.[1];
        if (msgBuf && (perThreadUndeclaredVars.get(rb.id)?.includes(msgBuf) || discoveredMsgFields.has('pulse'))) {
          outLines.push(
            `${indent}if (${pRcvVar} == 0) { if (${msgBuf}.pulse.code == PULSE_CODE_SHUTDOWN) break; continue; }`
          );
        } else {
          outLines.push(
            `${indent}if (${pRcvVar} == 0) { /* handle _pulse (e.g. _PULSE_CODE_DISCONNECT) */ continue; }`
          );
        }
        summary.push(`Added ${pRcvVar} == 0 (_pulse) guard with PULSE_CODE_SHUTDOWN check in ${rb.name}.`);
        fnPendingPulseGuard.delete(rb.id);
      }
    }

    // Insert missing rcvid == -1 and rcvid == 0 (_pulse) guards right after MsgReceive()
    if (rb && !isDecoupledSrv && /\bMsgReceive\s*\(/.test(clean) && !fnRcvGuardsInserted.has(rb.id)) {
      const rcvVar = threadReceiveVars.get(rb.id) ?? 'rcvid';
      const msgArgM = clean.match(/\bMsgReceive\s*\(\s*[^,]+,\s*&?\s*([a-zA-Z0-9_]+)/);
      const msgBuf = msgArgM?.[1];
      const fnCleanAfter = cleanLines.slice(idx + 1, rb.endLine).join('\n');
      const hasMinusOne = new RegExp(`\\b${rcvVar}\\s*(?:==\\s*-1|<\\s*0|<=\\s*0)\\b`).test(
        fnCleanAfter
      );
      const hasPulse = new RegExp(`\\b${rcvVar}\\s*(?:==\\s*0|<=\\s*0)\\b|\\b_pulse\\b`).test(
        fnCleanAfter
      );

      if (!hasMinusOne) {
        outLines.push(`${indent}if (${rcvVar} == -1) {`);
        outLines.push(`${indent}    if (errno == EINTR) continue;`);
        outLines.push(`${indent}    if (tg_rcv_tt_armed && errno == ETIMEDOUT) continue;`);
        outLines.push(`${indent}    perror("${rb.name}: fatal MsgReceive error");`);
        outLines.push(`${indent}    timeguard_request_shutdown();`);
        outLines.push(`${indent}    break;`);
        outLines.push(`${indent}}`);
        summary.push(`Added ${rcvVar} == -1 error guard in ${rb.name}.`);
        if (!hasPulse) {
          if (msgBuf && (perThreadUndeclaredVars.get(rb.id)?.includes(msgBuf) || discoveredMsgFields.has('pulse'))) {
            outLines.push(
              `${indent}if (${rcvVar} == 0) { if (${msgBuf}.pulse.code == PULSE_CODE_SHUTDOWN) break; continue; }`
            );
          } else {
            outLines.push(
              `${indent}if (${rcvVar} == 0) { /* handle _pulse (e.g. _PULSE_CODE_DISCONNECT) */ continue; }`
            );
          }
          summary.push(`Added ${rcvVar} == 0 (_pulse) guard with PULSE_CODE_SHUTDOWN check in ${rb.name}.`);
        }
      } else if (!hasPulse) {
        fnPendingPulseGuard.set(rb.id, rcvVar);
      }
      fnRcvGuardsInserted.add(rb.id);
    }

    // Before function closing brace: append missing MsgReply inside while loop, and emit ordered teardown + return
    if (rb && lineNum === rb.endLine) {
      if (missingReplyBlocks.has(rb.id) && threadReceiveVars.has(rb.id) && !isDecoupledSrv) {
        const rcvVar = threadReceiveVars.get(rb.id)!;
        let insertAt = outLines.length - 1;
        for (let k = outLines.length - 2; k >= 0; k--) {
          if (/^\s*\}\s*$/.test(outLines[k])) {
            insertAt = k;
            break;
          }
          if (outLines[k].trim().length > 0) break;
        }
        const replyLine = `        if (MsgReply(${rcvVar}, EOK, NULL, 0) == -1 && errno != ESRCH) { perror("${rb.name}: reply failed"); }`;
        outLines.splice(insertAt, 0, replyLine);
        summary.push(`Inserted error-checked MsgReply(${rcvVar}, EOK, NULL, 0) in ${rb.name} for rcvid > 0.`);
      }

      if (fnWhileRewritten.has(rb.id) && !fnHasReturn.has(rb.id)) {
        const fnClose = outLines.pop()!;
        if (isDecoupledSrv) {
          const pktVarMatch = cleanLines
            .slice(rb.startLine - 1, rb.endLine)
            .join('\n')
            .match(/\bMsgReceive\s*\(\s*[^,]+,\s*&?\s*([a-zA-Z0-9_]+)/);
          const pktVar = pktVarMatch?.[1] ?? 'log_pkt';
          outLines.push('    size_t tg_final_len = 0U;');
          outLines.push(`    while (ring_dequeue_nonblocking(&g_telem_ring, &${pktVar}, sizeof(${pktVar}), &tg_final_len)) {`);
          const slowInfo = threadHasSlowIo.get(rb.id);
          if (slowInfo) {
            outLines.push(`        ${(lines[slowInfo.line - 1] ?? '').trim().replace(/\s*\/\/.*$/, '')}`);
          }
          outLines.push('    }');
        }
        emitThreadCleanup(rb.id, '    ');
        const retStmt = getReturnStmtForSignature(lines[rb.startLine - 1] ?? '');
        if (retStmt !== 'return;') {
          outLines.push(`    ${retStmt}`);
        }
        outLines.push(fnClose);
      }
    }
  }

  if (!preambleInserted) {
    outLines.push(...buildPreambleHelpers());
  }

  if (hasCentralLifecycle) {
    outLines.push('');
    outLines.push('/* ==========================================================================');
    outLines.push(' * TIMEGUARD Central Shutdown & Partial-Startup Lifecycle Coordinator');
    outLines.push(' * Order: request shutdown -> wake servers -> ensure exit -> pthread_join ->');
    outLines.push(' *        detach remaining client coids -> destroy channels only at 0 refs');
    outLines.push(' * ========================================================================== */');
    outLines.push('static int timeguard_detach_remaining_connections(void) {');
    outLines.push('    int rc = 0;');
    outLines.push('    for (size_t i = 0U; i < TG_MAX_CLIENT_COIDS; i++) {');
    outLines.push('        int coid = atomic_load_explicit(&g_tg_client_coids[i].coid, memory_order_acquire);');
    outLines.push('        if (coid == -1) {');
    outLines.push('            continue;');
    outLines.push('        }');
    outLines.push('        if (coid < 0) {');
    outLines.push('            errno = (coid == -2) ? EBUSY : EINVAL;');
    outLines.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
    outLines.push('            rc = -1;');
    outLines.push('            continue;');
    outLines.push('        }');
    outLines.push('        if (!atomic_compare_exchange_strong_explicit(&g_tg_client_coids[i].coid, &coid, -2, memory_order_acq_rel, memory_order_acquire)) {');
    outLines.push('            if (coid != -1) {');
    outLines.push('                errno = EBUSY;');
    outLines.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
    outLines.push('                rc = -1;');
    outLines.push('            }');
    outLines.push('            continue;');
    outLines.push('        }');
    outLines.push('        if (ConnectDetach(coid) == -1) {');
    outLines.push('            int saved_err = errno;');
    outLines.push('            perror("timeguard_detach_remaining_connections: ConnectDetach");');
    outLines.push('            /* Preserve COID & ref_cnt association so retryable cleanup can succeed later */');
    outLines.push('            atomic_store_explicit(&g_tg_client_coids[i].coid, coid, memory_order_release);');
    outLines.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
    outLines.push('            errno = saved_err;');
    outLines.push('            rc = -1;');
    outLines.push('        } else {');
    outLines.push('            atomic_uint *ref_cnt = atomic_load_explicit(&g_tg_client_coids[i].ref_cnt, memory_order_acquire);');
    outLines.push('            atomic_store_explicit(&g_tg_client_coids[i].ref_cnt, NULL, memory_order_release);');
    outLines.push('            atomic_store_explicit(&g_tg_client_coids[i].coid, -1, memory_order_release);');
    outLines.push('            if (ref_cnt != NULL) {');
    outLines.push('                atomic_fetch_sub_explicit(ref_cnt, 1U, memory_order_seq_cst);');
    outLines.push('            }');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    if (timeguard_detach_pending_wake_coids(NULL) != 0) {');
    outLines.push('        rc = -1;');
    outLines.push('    }');
    outLines.push('    return rc;');
    outLines.push('}');
    outLines.push('');
    outLines.push('int timeguard_shutdown_lifecycle(void) {');
    outLines.push('    int lifecycle_rc = 0;');
    outLines.push('    /* Guard: never allow a managed worker thread to invoke coordinator and attempt to join itself */');
    outLines.push('    pthread_t self = pthread_self();');
    outLines.push('    for (size_t i = 0U; i < TG_THREAD_COUNT; i++) {');
    outLines.push('        if (g_tg_thread_created[i] && pthread_equal(self, g_tg_threads[i])) {');
    outLines.push('            fprintf(stderr, "timeguard_shutdown_lifecycle: worker thread %zu cannot invoke shutdown coordinator and join itself\\n", i);');
    outLines.push('            atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
    outLines.push('            errno = EDEADLK;');
    outLines.push('            return -1;');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    /* Step 1: Request shutdown */');
    outLines.push('    atomic_store_explicit(&g_shutdown_requested, 1, memory_order_seq_cst);');
    outLines.push('    /* Step 2: Wake every initialized/ready server */');
    outLines.push('    if (timeguard_wake_all_servers() != 0) {');
    outLines.push('        lifecycle_rc = -1;');
    outLines.push('    }');
    outLines.push('    /* Steps 3 & 4: Attempt joins for all created threads and record every result */');
    outLines.push('    bool all_threads_joined = true;');
    outLines.push('    for (size_t i = 0U; i < TG_THREAD_COUNT; i++) {');
    outLines.push('        if (g_tg_thread_created[i]) {');
    outLines.push('            int join_rc = pthread_join(g_tg_threads[i], NULL);');
    outLines.push('            if (join_rc != 0) {');
    outLines.push('                fprintf(stderr, "timeguard_shutdown_lifecycle: pthread_join(%zu) failed (err=%d)\\n", i, join_rc);');
    outLines.push('                atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
    outLines.push('                all_threads_joined = false;');
    outLines.push('                lifecycle_rc = -1;');
    outLines.push('            } else {');
    outLines.push('                g_tg_thread_created[i] = false;');
    outLines.push('                if (atomic_load_explicit(&g_tg_thread_exited[i], memory_order_acquire) == 0) {');
    outLines.push('                    fprintf(stderr, "timeguard_shutdown_lifecycle: thread %zu exited without completion confirmation\\n", i);');
    outLines.push('                    atomic_fetch_add_explicit(&g_tg_cleanup_failures, 1U, memory_order_relaxed);');
    outLines.push('                    lifecycle_rc = -1;');
    outLines.push('                }');
    outLines.push('            }');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    /* Abort connection detachment & channel teardown if ANY pthread_join() failed */');
    outLines.push('    if (!all_threads_joined) {');
    outLines.push('        fprintf(stderr, "timeguard_shutdown_lifecycle: aborting connection detach and ChannelDestroy() because thread join did not complete\\n");');
    outLines.push('        return -1;');
    outLines.push('    }');
    outLines.push('    /* Step 5: Detach any remaining client connections only after all threads have safely joined */');
    outLines.push('    if (timeguard_detach_remaining_connections() != 0) {');
    outLines.push('        fprintf(stderr, "timeguard_shutdown_lifecycle: aborting ChannelDestroy() because remaining connection detachment did not complete\\n");');
    outLines.push('        return -1;');
    outLines.push('    }');
    outLines.push('    /* Step 6: Destroy initialized channels only after all threads joined, connections detached, and references drained to zero */');
    for (const chVar of sharedChannels) {
      outLines.push(
        `    if (timeguard_destroy_channel(&${chVar}, ${channelBitNameMap.get(chVar)}, &g_tg_refs_${chVar}, 250U) != 0) {`
      );
      outLines.push('        lifecycle_rc = -1;');
      outLines.push('    }');
    }
    outLines.push('    if (atomic_load_explicit(&g_tg_cleanup_failures, memory_order_acquire) > 0U) {');
    outLines.push('        if (lifecycle_rc == 0) {');
    outLines.push('            /* Retry succeeded cleanly for all remaining connections & channels; verify no residual state remains */');
    const cleanChChecks = sharedChannels
      .map((chVar) => `${chVar} != -1 || atomic_load_explicit(&g_tg_refs_${chVar}, memory_order_acquire) > 0U`)
      .join(' || ');
    outLines.push(`            bool residual = (${cleanChChecks || 'false'});`);
    outLines.push('            for (size_t i = 0U; i < TG_THREAD_COUNT; i++) { if (g_tg_thread_created[i]) residual = true; }');
    outLines.push('            for (size_t i = 0U; i < TG_MAX_CLIENT_COIDS; i++) { if (atomic_load_explicit(&g_tg_client_coids[i].coid, memory_order_acquire) != -1) residual = true; }');
    outLines.push('            if (timeguard_lock_wake_table() != 0) {');
    outLines.push('                residual = true;');
    outLines.push('            } else {');
    outLines.push('                for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) { if (atomic_load_explicit(&g_tg_wake_coids[w].coid, memory_order_acquire) != -1) residual = true; }');
    outLines.push('                if (atomic_load_explicit(&g_tg_wake_overflow_active, memory_order_acquire) > 0U || atomic_load_explicit(&g_tg_wake_overflow_head, memory_order_acquire) != (uintptr_t)0) { residual = true; }');
    outLines.push('                (void)pthread_mutex_unlock(&g_tg_wake_lock);');
    outLines.push('            }');
    outLines.push('            if (!residual) {');
    outLines.push('                atomic_store_explicit(&g_tg_cleanup_failures, 0U, memory_order_release);');
    outLines.push('            } else {');
    outLines.push('                lifecycle_rc = -1;');
    outLines.push('            }');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    return lifecycle_rc;');
    outLines.push('}');
    outLines.push('');
    outLines.push('int timeguard_start_pipeline(void) {');
    outLines.push('    typedef void *(*TgThreadFn)(void *);');
    const fnList = threadEntryBlocks.map((rb) => rb.id).join(', ');
    outLines.push(`    static const TgThreadFn tg_fns[TG_THREAD_COUNT] = { ${fnList} };`);
    outLines.push('    /* Fail-closed: reject restart if previous shutdown/cleanup remains incomplete or resources are still active */');
    outLines.push('    if (atomic_load_explicit(&g_tg_cleanup_failures, memory_order_acquire) > 0U ||');
    outLines.push('        atomic_load_explicit(&g_channels_ready_mask, memory_order_acquire) != 0U) {');
    outLines.push('        fprintf(stderr, "timeguard_start_pipeline: rejecting start while previous cleanup remains incomplete\\n");');
    outLines.push('        errno = EBUSY;');
    outLines.push('        return -1;');
    outLines.push('    }');
    outLines.push('    for (size_t i = 0U; i < TG_THREAD_COUNT; i++) {');
    outLines.push('        if (g_tg_thread_created[i]) {');
    outLines.push('            fprintf(stderr, "timeguard_start_pipeline: rejecting start while worker thread %zu remains unjoined\\n", i);');
    outLines.push('            errno = EBUSY;');
    outLines.push('            return -1;');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    for (size_t i = 0U; i < TG_MAX_CLIENT_COIDS; i++) {');
    outLines.push('        if (atomic_load_explicit(&g_tg_client_coids[i].coid, memory_order_acquire) != -1) {');
    outLines.push('            fprintf(stderr, "timeguard_start_pipeline: rejecting start while client connection slot %zu remains open\\n", i);');
    outLines.push('            errno = EBUSY;');
    outLines.push('            return -1;');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    int wake_lock_rc = timeguard_lock_wake_table();');
    outLines.push('    if (wake_lock_rc != 0) {');
    outLines.push('        fprintf(stderr, "timeguard_start_pipeline: rejecting start because wake-COID lock is unavailable (err=%d)\\n", wake_lock_rc);');
    outLines.push('        errno = wake_lock_rc;');
    outLines.push('        return -1;');
    outLines.push('    }');
    outLines.push('    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {');
    outLines.push('        if (atomic_load_explicit(&g_tg_wake_coids[w].coid, memory_order_acquire) != -1) {');
    outLines.push('            (void)pthread_mutex_unlock(&g_tg_wake_lock);');
    outLines.push('            fprintf(stderr, "timeguard_start_pipeline: rejecting start while shutdown wake connection slot %zu remains open\\n", w);');
    outLines.push('            errno = EBUSY;');
    outLines.push('            return -1;');
    outLines.push('        }');
    outLines.push('    }');
    outLines.push('    if (atomic_load_explicit(&g_tg_wake_overflow_active, memory_order_acquire) > 0U ||');
    outLines.push('        atomic_load_explicit(&g_tg_wake_overflow_head, memory_order_acquire) != (uintptr_t)0) {');
    outLines.push('        (void)pthread_mutex_unlock(&g_tg_wake_lock);');
    outLines.push('        fprintf(stderr, "timeguard_start_pipeline: rejecting start while overflow shutdown wake connections remain open\\n");');
    outLines.push('        errno = EBUSY;');
    outLines.push('        return -1;');
    outLines.push('    }');
    outLines.push('    (void)pthread_mutex_unlock(&g_tg_wake_lock);');
    if (sharedChannels.length > 0) {
      const chActiveExpr = sharedChannels
        .map((chVar) => `${chVar} != -1 || atomic_load_explicit(&g_tg_refs_${chVar}, memory_order_acquire) > 0U`)
        .join(' || ');
      outLines.push(`    if (${chActiveExpr}) {`);
      outLines.push('        fprintf(stderr, "timeguard_start_pipeline: rejecting start while existing channels or references remain active\\n");');
      outLines.push('        errno = EBUSY;');
      outLines.push('        return -1;');
      outLines.push('    }');
    }
    outLines.push('    atomic_store_explicit(&g_shutdown_requested, 0, memory_order_release);');
    outLines.push('    for (size_t i = 0U; i < TG_THREAD_COUNT; i++) {');
    outLines.push('        atomic_store_explicit(&g_tg_thread_exited[i], 0, memory_order_release);');
    outLines.push('    }');
    outLines.push('    for (size_t i = 0U; i < TG_THREAD_COUNT; i++) {');
    outLines.push('        int create_rc = pthread_create(&g_tg_threads[i], NULL, tg_fns[i], NULL);');
    outLines.push('        if (create_rc != 0) {');
    outLines.push('            fprintf(stderr, "timeguard_start_pipeline: pthread_create(%zu) failed (err=%d); rolling back created threads & initialized channels\\n", i, create_rc);');
    outLines.push('            (void)timeguard_shutdown_lifecycle();');
    outLines.push('            return -1;');
    outLines.push('        }');
    outLines.push('        g_tg_thread_created[i] = true;');
    outLines.push('    }');
    outLines.push('    return 0;');
    outLines.push('}');
  }

  summary.push(
    'Verification notice: QNX SDP 8.0 target compilation (qcc), Neutrino runtime behavior, and hardware/HIL timing remain NOT VERIFIED.'
  );

  return {
    remediatedCode: outLines.join('\n'),
    remediationSummary: summary,
  };
}
