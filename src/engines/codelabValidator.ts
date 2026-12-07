import {
  CodelabLesson,
  CodelabLessonValidation,
  CodelabValidationResult,
  DiagnosticFinding,
} from '../types/qnx';
import { computeDiagnosticCounts } from './diffUtils';

export function validateCodelabLesson(lesson: CodelabLesson): CodelabLessonValidation {
  const findings: DiagnosticFinding[] = [];
  const passedChecks: string[] = [];
  const seenKeys = new Set<string>();

  const addFinding = (f: DiagnosticFinding) => {
    const key = `${f.ruleId}:${f.title}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push(f);
  };

  const fullText = [
    lesson.title,
    lesson.objective,
    ...lesson.explanation,
    lesson.codeSnippet,
    ...lesson.placeholdersAndAssumptions,
    lesson.checkQuestion,
    ...lesson.checkOptions,
    lesson.checkFeedback,
  ].join('\n');

  // Structural & pedagogical integrity checks
  if (!lesson.title.trim() || !lesson.objective.trim() || lesson.explanation.length === 0 || !lesson.codeSnippet.trim()) {
    addFinding({
      id: `lab-incomplete-${lesson.id}`,
      ruleId: 'TG-LAB-000',
      module: 'CODELAB',
      severity: 'CRITICAL',
      title: `Lesson ${lesson.number || lesson.id} is incomplete (missing objective, explanation, or code snippet)`,
      evidence: `explanation=${lesson.explanation.length} paragraphs, snippetLen=${lesson.codeSnippet.trim().length}`,
      implication: 'Incomplete lessons omit critical QNX Neutrino context or runnable structure.',
      remediation: 'Provide complete objective, technical explanation, code snippet, and target assumptions.',
    });
  } else {
    passedChecks.push('Lesson structure & snippet completeness');
  }

  if (
    lesson.checkOptions.length < 2 ||
    lesson.correctOptionIdx < 0 ||
    lesson.correctOptionIdx >= lesson.checkOptions.length
  ) {
    addFinding({
      id: `lab-quiz-bounds-${lesson.id}`,
      ruleId: 'TG-LAB-000B',
      module: 'CODELAB',
      severity: 'CRITICAL',
      title: `Invalid comprehension quiz configuration in ${lesson.id}`,
      evidence: `options=${lesson.checkOptions.length}, correctOptionIdx=${lesson.correctOptionIdx}`,
      implication: 'Users cannot complete or verify knowledge check when answer index is out of bounds.',
      remediation: 'Provide >= 2 options and set correctOptionIdx within [0, checkOptions.length - 1].',
    });
  } else {
    passedChecks.push('Comprehension check bounds valid');
  }

  if (lesson.placeholdersAndAssumptions.length === 0) {
    addFinding({
      id: `lab-placeholders-${lesson.id}`,
      ruleId: 'TG-LAB-006',
      module: 'CODELAB',
      severity: 'WARNING',
      title: `Missing explicit placeholders/target assumptions in ${lesson.id}`,
      evidence: 'placeholdersAndAssumptions is empty.',
      implication: 'Learners may mistake illustrative driver names, secpol types, or timeouts for universal target-verified values.',
      remediation: 'List target-specific placeholders and clarify that snippets are unverified host templates.',
    });
  } else {
    passedChecks.push('Placeholders & target assumptions disclosed');
  }

  // Reject unsupported mkifs attributes globally in any lesson
  if (/\[\s*[+-]strip\b/i.test(fullText)) {
    addFinding({
      id: `lab-invalid-strip-${lesson.id}`,
      ruleId: 'TG-LAB-001B',
      module: 'CODELAB',
      severity: 'CRITICAL',
      title: `Lesson ${lesson.id} references invalid [+strip]/[-strip] mkifs attribute`,
      evidence: 'Found [+strip] or [-strip] which are not valid QNX SDP 8.0 mkifs attributes.',
      implication: 'Teaches invalid buildfile syntax that mkifs rejects.',
      remediation: 'Remove [+strip]/[-strip]; document default mkifs executable stripping vs [+raw].',
    });
  }

  // Topic-specific QNX technical accuracy rules
  if (lesson.topic === 'ifs') {
    const hasBootstrap = /\.bootstrap\b/.test(lesson.codeSnippet);
    const hasScript = /\[\+script\]\s*\.script\b/.test(lesson.codeSnippet);
    const hasWaitforSlog2 = /waitfor\s+\/dev\/slog2\b/.test(lesson.codeSnippet);
    const usesBadDevSocket = /waitfor\s+\/dev\/socket\b/.test(lesson.codeSnippet);
    const hasIfUpPresence = /\bif_up\s+-p\b/.test(lesson.codeSnippet);
    const hasIfUpLink = /\bif_up\s+-l\b/.test(lesson.codeSnippet);
    const hasIfUpConfigured = /\bif_up\s+(?!-[pl]\b)[a-zA-Z0-9_]+\b/.test(lesson.codeSnippet);
    const conflatesPresenceWithLink =
      /\bif_up\s+-p\b(?:\s+<[^>]+>|\s+[a-zA-Z0-9_]+)?["']?\s+(?:checks|verifies|waits?\s+(?:only\s+)?for)\s+(?:interface\s*[&/]\s*link|physical\s+link|link\s+state|IP\s+config)/i.test(
        fullText
      );
    const distinguishesReadiness =
      /interface presence/i.test(fullText) &&
      /physical link state/i.test(fullText) &&
      /IP configuration/i.test(fullText) &&
      /timeout/i.test(fullText);

    if (!hasBootstrap || !hasScript) {
      addFinding({
        id: `lab-ifs-sections-${lesson.id}`,
        ruleId: 'TG-LAB-001',
        module: 'CODELAB',
        severity: 'CRITICAL',
        title: 'IFS boot lesson snippet must show both .bootstrap and [+script] .script',
        evidence: `hasBootstrap=${hasBootstrap}, hasScript=${hasScript}`,
        implication: 'Omitting .bootstrap disconnects microkernel startup from .script service ordering.',
        remediation: 'Include [virtual=...,raw] .bootstrap = { ... } and [+script] .script = { ... }.',
      });
    } else {
      passedChecks.push('.bootstrap and [+script] .script illustrated');
    }

    if (
      usesBadDevSocket ||
      !hasIfUpPresence ||
      !hasIfUpLink ||
      !hasIfUpConfigured ||
      !hasWaitforSlog2 ||
      !distinguishesReadiness ||
      conflatesPresenceWithLink
    ) {
      addFinding({
        id: `lab-ifs-sync-${lesson.id}`,
        ruleId: 'TG-LAB-001C',
        module: 'CODELAB',
        severity: 'WARNING',
        title:
          'IFS boot lesson must distinguish waitfor /dev/slog2 and io-sock if_up -p (presence), if_up -l (physical link), and if_up <iface> (availability/IP config)',
        evidence: `waitfor /dev/slog2=${hasWaitforSlog2}, if_up -p=${hasIfUpPresence}, if_up -l=${hasIfUpLink}, if_up=${hasIfUpConfigured}, conflatesPWithLink=${conflatesPresenceWithLink}, waitfor /dev/socket=${usesBadDevSocket}`,
        implication:
          'Treating /dev/socket or if_up -p (presence only) as physical link or IP readiness causes boot-time network race conditions.',
        remediation:
          'Distinguish if_up -p <iface> (presence), if_up -l <iface> (physical link state), and if_up <iface> (availability/IP configuration, subject to timeout), plus waitfor /dev/slog2.',
      });
    } else {
      passedChecks.push('waitfor /dev/slog2 & io-sock if_up (-p / -l / IP) readiness verified');
    }
  }

  if (lesson.topic === 'secpol') {
    const mentionsSecpolCompile = /\bsecpolcompile\b/.test(fullText);
    const distinguishesSourceAndBin =
      /\.secpol\b/.test(lesson.codeSnippet) && /\.bin\b/.test(lesson.codeSnippet);
    const notesUnverifiedPolicy = /unverified|illustrative/i.test(fullText);
    const usesLegacySecpolP =
      /\bsecpol\s+-p\b/.test(lesson.codeSnippet) && !/\bsecpolpush\b/.test(lesson.codeSnippet);

    if (!mentionsSecpolCompile || !distinguishesSourceAndBin || !notesUnverifiedPolicy || usesLegacySecpolP) {
      addFinding({
        id: `lab-secpol-${lesson.id}`,
        ruleId: 'TG-LAB-002',
        module: 'CODELAB',
        severity: 'WARNING',
        title: 'Security policy lesson must distinguish .secpol source from compiled secpol.bin output pushed via secpolpush',
        evidence: `secpolcompile=${mentionsSecpolCompile}, source+bin=${distinguishesSourceAndBin}, unverifiedNote=${notesUnverifiedPolicy}, legacySecpolP=${usesLegacySecpolP}`,
        implication: 'Learners may attempt to load uncompiled .secpol text on target, rely on legacy secpol -p instead of secpolpush, or treat placeholder rules as verified.',
        remediation: 'Show secpolcompile -o ...secpol.bin ...secpol with secpolpush in .script and explicitly mark policy rules as unverified placeholders.',
      });
    } else {
      passedChecks.push('.secpol source vs secpolcompile binary, secpolpush, & unverified caveat verified');
    }
  }

  if (lesson.topic === 'ipc') {
    const hasCoreApis =
      /\bMsgSend\s*\(/.test(lesson.codeSnippet) &&
      /\bMsgReceive\s*\(/.test(lesson.codeSnippet) &&
      /\bMsgReply\s*\(/.test(lesson.codeSnippet) &&
      /\bMsgError\s*\(/.test(lesson.codeSnippet);
    const hasRcvidCases =
      /rcvid\s*==\s*-1/.test(lesson.codeSnippet) &&
      /rcvid\s*==\s*0/.test(lesson.codeSnippet) &&
      /rcvid\s*>\s*0/.test(fullText);
    const explainsBlockingAndPi =
      /SEND-blocked/i.test(fullText) &&
      /REPLY-blocked/i.test(fullText) &&
      /priority inheritance/i.test(fullText);

    if (!hasCoreApis || !hasRcvidCases) {
      addFinding({
        id: `lab-ipc-api-${lesson.id}`,
        ruleId: 'TG-LAB-003',
        module: 'CODELAB',
        severity: 'CRITICAL',
        title: 'IPC lesson must include MsgSend, MsgReceive, MsgReply, MsgError and handle rcvid == -1, 0, > 0',
        evidence: `coreAPIs=${hasCoreApis}, rcvidCases=${hasRcvidCases}`,
        implication: 'Omitting MsgError or rcvid == 0 (_pulse) / rcvid == -1 causes hung REPLY-blocked clients or invalid MsgReply(0) calls.',
        remediation: 'Show full ChannelCreate/ConnectAttach/MsgSend/MsgReceive loop handling -1, 0, and > 0.',
      });
    } else {
      passedChecks.push('MsgSend/MsgReceive/MsgReply/MsgError & rcvid (-1, 0, >0) verified');
    }

    if (!explainsBlockingAndPi) {
      addFinding({
        id: `lab-ipc-semantics-${lesson.id}`,
        ruleId: 'TG-LAB-003B',
        module: 'CODELAB',
        severity: 'WARNING',
        title: 'IPC lesson should explain SEND-blocked, REPLY-blocked, and native priority inheritance',
        evidence: 'Missing explicit SEND-blocked/REPLY-blocked or priority inheritance explanation.',
        implication: 'Obscures QNX synchronous rendezvous states and kernel priority propagation.',
        remediation: 'Document SEND-blocked -> REPLY-blocked transitions and default PI behavior.',
      });
    } else {
      passedChecks.push('SEND/REPLY-blocked & native PI semantics verified');
    }
  }

  if (lesson.topic === 'priority') {
    const hasPrioInherit =
      /pthread_mutexattr_setprotocol\s*\([^)]*PTHREAD_PRIO_INHERIT/.test(lesson.codeSnippet) &&
      /pthread_mutex_init\s*\(/.test(lesson.codeSnippet);
    const explainsFixedPrio = /_NTO_CHF_FIXED_PRIORITY/.test(fullText);
    const hasTimerTimeoutFlags =
      /TimerTimeout\s*\([^)]*_NTO_TIMEOUT_SEND\s*\|\s*_NTO_TIMEOUT_REPLY/.test(lesson.codeSnippet) &&
      /one-shot/i.test(fullText);
    const avoidsFakeMeasuredClaim =
      /NOT a measured/i.test(fullText) || /verify.*on target/i.test(fullText);

    if (!hasPrioInherit || !hasTimerTimeoutFlags) {
      addFinding({
        id: `lab-prio-api-${lesson.id}`,
        ruleId: 'TG-LAB-004',
        module: 'CODELAB',
        severity: 'CRITICAL',
        title: 'Priority inheritance lesson must show PTHREAD_PRIO_INHERIT init and one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY)',
        evidence: `PTHREAD_PRIO_INHERIT=${hasPrioInherit}, TimerTimeoutFlags=${hasTimerTimeoutFlags}`,
        implication: 'Incomplete synchronization or timeout flags fail to bound blocking phases or prevent priority inversion.',
        remediation: 'Demonstrate pthread_mutexattr_setprotocol(..., PTHREAD_PRIO_INHERIT), pthread_mutex_init(), and per-call TimerTimeout flags.',
      });
    } else {
      passedChecks.push('PTHREAD_PRIO_INHERIT & one-shot TimerTimeout flags verified');
    }

    if (!explainsFixedPrio || !avoidsFakeMeasuredClaim) {
      addFinding({
        id: `lab-prio-notes-${lesson.id}`,
        ruleId: 'TG-LAB-004B',
        module: 'CODELAB',
        severity: 'WARNING',
        title: 'Priority lesson must explain _NTO_CHF_FIXED_PRIORITY and clarify configured timeouts vs target WCET',
        evidence: `_NTO_CHF_FIXED_PRIORITY=${explainsFixedPrio}, targetMeasurementCaveat=${avoidsFakeMeasuredClaim}`,
        implication: 'Engineers might confuse a TimerTimeout value with guaranteed target worst-case execution time.',
        remediation: 'Explain _NTO_CHF_FIXED_PRIORITY and note that actual latency requires target hardware measurement.',
      });
    } else {
      passedChecks.push('_NTO_CHF_FIXED_PRIORITY & configured-timeout caveat verified');
    }
  }

  if (lesson.topic === 'trace') {
    const explainsStates =
      /REPLY-BLOCKED/i.test(fullText) && /SEND-BLOCKED/i.test(fullText);
    const distinguishesKev =
      /\.kev\b/i.test(fullText) && /traceprinter/i.test(fullText) && /structured text/i.test(fullText);
    const explainsLatency =
      /Nearest-Rank/i.test(fullText) && /deadline/i.test(fullText);

    if (!explainsStates || !distinguishesKev || !explainsLatency) {
      addFinding({
        id: `lab-trace-${lesson.id}`,
        ruleId: 'TG-LAB-005',
        module: 'CODELAB',
        severity: 'WARNING',
        title: 'Trace lesson must distinguish SEND/REPLY-BLOCKED, structured demo logs vs .kev, and Nearest-Rank deadline interpretation',
        evidence: `SEND+REPLY=${explainsStates}, kev+traceprinter=${distinguishesKev}, NearestRank+deadline=${explainsLatency}`,
        implication: 'Users may attempt to load binary .kev files as plain text or misinterpret median vs P99 deadline breaches.',
        remediation: 'Explain SEND-BLOCKED vs REPLY-BLOCKED, traceprinter decoding for .kev, and Nearest-Rank P99 vs deadline.',
      });
    } else {
      passedChecks.push('SEND/REPLY-BLOCKED, demo vs .kev distinction, & Nearest-Rank interpretation verified');
    }
  }

  return {
    lessonId: lesson.id,
    passedChecks,
    findings,
    counts: computeDiagnosticCounts(findings),
  };
}

export function validateCodelabLessons(lessons: CodelabLesson[]): CodelabValidationResult {
  const perLesson: CodelabLessonValidation[] = [];
  const allFindings: DiagnosticFinding[] = [];
  const seenKeys = new Set<string>();
  const seenLessonIds = new Set<string>();

  const pushUnique = (f: DiagnosticFinding) => {
    const key = `${f.ruleId}:${f.id}:${f.title}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    allFindings.push(f);
  };

  for (const lesson of lessons) {
    if (seenLessonIds.has(lesson.id)) {
      pushUnique({
        id: `lab-duplicate-id-${lesson.id}`,
        ruleId: 'TG-LAB-DUP',
        module: 'CODELAB',
        severity: 'CRITICAL',
        title: `Duplicate Codelab lesson ID "${lesson.id}"`,
        evidence: `Lesson ID "${lesson.id}" appears multiple times.`,
        implication: 'Quiz progress tracking (selectedAnswers[lesson.id]) collides across duplicate IDs.',
        remediation: 'Assign unique stable IDs to every Codelab lesson.',
      });
    }
    seenLessonIds.add(lesson.id);

    const res = validateCodelabLesson(lesson);
    perLesson.push(res);
    for (const f of res.findings) {
      pushUnique(f);
    }
  }

  return {
    lessons: perLesson,
    findings: allFindings,
    counts: computeDiagnosticCounts(allFindings),
  };
}
