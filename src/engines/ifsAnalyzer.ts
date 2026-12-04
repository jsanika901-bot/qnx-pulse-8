import {
  DiagnosticFinding,
  FootprintCategory,
  IfsAnalysisResult,
  QnxArch,
} from '../types/qnx';
import { computeDiagnosticCounts, computeLineDiff } from './diffUtils';

export function analyzeIfsBuildfile(
  content: string,
  options: { preferProductionKernel?: boolean } = {}
): IfsAnalysisResult {
  const lines = content.split(/\r?\n/);
  const findings: DiagnosticFinding[] = [];
  const directivesParsed: IfsAnalysisResult['directivesParsed'] = [];

  let arch: QnxArch | 'unknown' = 'unknown';
  let kernelVariant: IfsAnalysisResult['kernelVariant'] = 'unknown';
  let hasSlogger2 = false;
  let slogger2Async = false;
  let slogger2Line: number | undefined;
  let hasWaitforSlog2 = false;
  let hasLibslog2 = false;
  let hasExplicitSlog2Ref = false;
  let hasSecpol = false;
  let compressed = false;
  let hasRawBootstrap = false;

  let hasIoSock = false;
  let ioSockLine: number | undefined;
  let hasWaitforSocket = false;
  let waitforSocketLine: number | undefined;
  let hasIfUpCheck = false;
  let hasIfUpPresence = false;
  let hasIfUpLink = false;
  let hasIfUpAvailability = false;
  let ifUpPresenceLine: number | undefined;
  let hasHam = false;
  let hamLine: number | undefined;
  let hasWaitforHam = false;
  let hasPostHamService = false;

  let hostKeeplinkedCount = 0;
  let unstrippedTargetCount = 0;
  let rootDaemonCount = 0;

  let kernelKiB = 0;
  let driverKiB = 0;
  let appKiB = 0;
  let libKiB = 0;

  let kernelItems = 0;
  let driverItems = 0;
  let appItems = 0;
  let libItems = 0;

  // Pre-scan for demonstrated slog2 dependencies (libslog2.so or explicit slog2 flags/paths)
  for (let idx = 0; idx < lines.length; idx++) {
    const trimmed = lines[idx].trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (/\blibslog2\.so\b/.test(trimmed)) hasLibslog2 = true;
    if (/--slog2\b|\bslog2_register\b|\/dev\/slog2\b/.test(trimmed) && !/\bslogger2\b/.test(trimmed)) {
      hasExplicitSlog2Ref = true;
    }
  }
  const hasSlog2Dependency = hasLibslog2 || hasExplicitSlog2Ref;

  let insideScript = false;
  let insideBootstrap = false;
  const slog2DependentLines: { line: number; text: string }[] = [];

  for (let idx = 0; idx < lines.length; idx++) {
    const rawLine = lines[idx];
    const lineNum = idx + 1;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (trimmed.includes('[+compress]')) compressed = true;
    if (/\[[^\]]*\bvirtual\s*=[^\]]*\braw\b[^\]]*\]/i.test(trimmed)) hasRawBootstrap = true;

    if (trimmed.includes('.bootstrap')) {
      insideBootstrap = true;
      insideScript = false;
    } else if (trimmed.includes('.script')) {
      insideScript = true;
      insideBootstrap = false;
    } else if (trimmed === '}') {
      insideBootstrap = false;
      insideScript = false;
      continue;
    }

    // Architecture detection
    if (/virtual\s*=\s*aarch64le/i.test(trimmed)) arch = 'aarch64le';
    else if (/virtual\s*=\s*x86_64/i.test(trimmed)) arch = 'x86_64';

    const attrMatches = [...trimmed.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1]);

    // Legitimate [+keeplinked] on relocated bootstrap binaries
    if (insideBootstrap && /\[\s*[^\]]*\+keeplinked[^\]]*\]/.test(trimmed)) {
      hostKeeplinkedCount += 1;
      findings.push({
        id: `ifs-keeplinked-boot-${lineNum}`,
        ruleId: 'TG-IFS-005',
        module: 'IFS',
        severity: 'INFO',
        title: 'Host-side .sym retention active ([+keeplinked]) for relocated bootstrap binary',
        line: lineNum,
        evidence: trimmed,
        implication:
          '[+keeplinked] preserves host-side .sym linker artifacts for relocated bootstrap executables (such as procnto-smp) to support host GDB/Momentics debugging. It does not inflate target IFS RAM.',
        remediation:
          'Preserve [+keeplinked] on bootstrap binaries when host .sym debugging artifacts are required.',
      });
    }

    // Kernel variant detection
    if (/\bprocnto-smp-instr\b/.test(trimmed)) {
      kernelVariant = 'procnto-smp-instr';
      kernelKiB += 1200;
      kernelItems += 1;
      directivesParsed.push({
        line: lineNum,
        directive: trimmed,
        attributes: attrMatches,
        category: 'bootstrap',
      });
      findings.push({
        id: `ifs-kernel-instr-${lineNum}`,
        ruleId: 'TG-IFS-001',
        module: 'IFS',
        severity: 'WARNING',
        title: 'Instrumented kernel (procnto-smp-instr) active in IFS',
        line: lineNum,
        evidence: trimmed,
        implication:
          'procnto-smp-instr enables kernel event instrumentation hooks for tracelogger and System Profiler, introducing instrumentation overhead and additional kernel/trace footprint relative to production procnto-smp. Actual timing impact and memory delta depend on target hardware and trace load and must be measured on target.',
        remediation:
          'Use procnto-smp-instr only for diagnostic or trace-capture builds. Switch to production procnto-smp (optionally with -mr) for release builds and verify timing on target.',
      });
    } else if (/\bprocnto-smp\b/.test(trimmed)) {
      kernelVariant = 'procnto-smp';
      kernelKiB += 960;
      kernelItems += 1;
      directivesParsed.push({
        line: lineNum,
        directive: trimmed,
        attributes: attrMatches,
        category: 'bootstrap',
      });
    } else if (/\bstartup-/.test(trimmed)) {
      kernelKiB += 280;
      kernelItems += 1;
      directivesParsed.push({
        line: lineNum,
        directive: trimmed,
        attributes: attrMatches,
        category: 'bootstrap',
      });
    }

    if (/\bsecpol\b/.test(trimmed) || /\btype=/.test(trimmed)) {
      hasSecpol = true;
    }

    // Script boot-race & readiness checks
    if (insideScript) {
      if (/\bslogger2\b/.test(trimmed)) {
        hasSlogger2 = true;
        slogger2Async = trimmed.endsWith('&');
        slogger2Line = lineNum;
        directivesParsed.push({
          line: lineNum,
          directive: trimmed,
          attributes: attrMatches,
          category: 'service',
        });
      }

      const waitforMatch = trimmed.match(/\bwaitfor\s+([^\s]+)/);
      if (waitforMatch) {
        const waitPath = waitforMatch[1];
        directivesParsed.push({
          line: lineNum,
          directive: trimmed,
          attributes: attrMatches,
          category: 'waitfor',
        });

        if (waitPath === '/dev/slog2') {
          if (!hasSlogger2) {
            findings.push({
              id: `ifs-slog2-order-${lineNum}`,
              ruleId: 'TG-IFS-002D',
              module: 'IFS',
              severity: 'WARNING',
              title: 'waitfor /dev/slog2 appears before slogger2 is started',
              line: lineNum,
              evidence: trimmed,
              implication:
                'Waiting on /dev/slog2 before launching slogger2 will stall boot until the waitfor timeout expires.',
              remediation: 'Place "waitfor /dev/slog2 5" immediately after launching slogger2 &.',
            });
          } else {
            hasWaitforSlog2 = true;
          }
        } else if (/^\/dev\/slog(ger2)?$/.test(waitPath)) {
          findings.push({
            id: `ifs-slog2-badpath-${lineNum}`,
            ruleId: 'TG-IFS-002B',
            module: 'IFS',
            severity: 'CRITICAL',
            title: `Invalid slogger2 device path "${waitPath}" in waitfor`,
            line: lineNum,
            evidence: trimmed,
            implication:
              `QNX slogger2 registers /dev/slog2 by default (not ${waitPath}). waitfor ${waitPath} will block until timeout without verifying /dev/slog2 readiness.`,
            remediation: 'Correct the device path to "waitfor /dev/slog2 5".',
          });
        } else if (waitPath === '/dev/socket') {
          hasWaitforSocket = true;
          waitforSocketLine = lineNum;
        } else if (waitPath === '/dev/ham' || waitPath === '/dev/watchdog') {
          hasWaitforHam = true;
        }
      }

      if (/\bio-sock\b/.test(trimmed)) {
        hasIoSock = true;
        ioSockLine = lineNum;
        directivesParsed.push({
          line: lineNum,
          directive: trimmed,
          attributes: attrMatches,
          category: 'driver',
        });
      }

      if (/\bif_up\b/.test(trimmed.split('#')[0])) {
        hasIfUpCheck = true;
        const cmdPart = trimmed.split('#')[0];
        const flagTokens = [...cmdPart.matchAll(/\s-([a-zA-Z0-9]+)/g)].map((m) => m[1]).join('');
        const hasP = flagTokens.includes('p');
        const hasL = flagTokens.includes('l');
        if (hasP) {
          hasIfUpPresence = true;
          if (ifUpPresenceLine === undefined) ifUpPresenceLine = lineNum;
        }
        if (hasL) {
          hasIfUpLink = true;
        }
        if (!hasP && !hasL) {
          hasIfUpAvailability = true;
        }
        directivesParsed.push({
          line: lineNum,
          directive: trimmed,
          attributes: attrMatches,
          category: 'waitfor',
        });
      }

      if (/\bham\b/.test(trimmed)) {
        hasHam = true;
        hamLine = lineNum;
      }

      // Track post-ham services
      if (hasHam && !/\bham\b/.test(trimmed) && !/\bwaitfor\b/.test(trimmed) && !/\bdisplay_msg\b/.test(trimmed)) {
        hasPostHamService = true;
      }

      // Check demonstrated slogger2 dependencies launched before waitfor /dev/slog2
      const isKnownSlog2Service =
        /\b(io-sock|lidar_\w+|path_planner\w*|motion_ctrl\w*|telemetry\w*|pump_ctrl\w*|clinical_ui\w*)\b/.test(
          trimmed
        );
      const isGenericDriver = /\b(devc-|devb-)/.test(trimmed);

      const hasDemonstratedLineDep =
        /--slog2\b|\bslog2\b/.test(trimmed) ||
        (hasLibslog2 && isKnownSlog2Service && !isGenericDriver);

      if (hasSlogger2 && slogger2Async && !hasWaitforSlog2 && hasDemonstratedLineDep) {
        slog2DependentLines.push({ line: lineNum, text: trimmed });
        findings.push({
          id: `ifs-slog2-race-${lineNum}`,
          ruleId: 'TG-IFS-002',
          module: 'IFS',
          severity: 'CRITICAL',
          title: 'Boot race: slog2-dependent service launched before waitfor /dev/slog2',
          line: lineNum,
          evidence: trimmed,
          implication:
            'slogger2 is launched asynchronously (&) while libslog2.so / slog2 logging is configured in the IFS. Launching dependent services before /dev/slog2 is registered risks dropped early slog2_register() logs.',
          remediation:
            'Insert "waitfor /dev/slog2 5" after slogger2 & and before services that depend on /dev/slog2.',
        });
      }

      // Broad uid=0 gid=0 check on user-space processes
      if (/\[[^\]]*uid\s*=\s*0[^\]]*\]/.test(trimmed) && !/\b(ksh|procnto|secpol|startup-)\b/.test(trimmed)) {
        rootDaemonCount += 1;
        findings.push({
          id: `ifs-uid0-${lineNum}`,
          ruleId: 'TG-IFS-003',
          module: 'IFS',
          severity: 'CRITICAL',
          title: 'Overly broad root privilege [uid=0 gid=0] on user-space process',
          line: lineNum,
          evidence: trimmed,
          implication:
            'Granting full uid=0 gid=0 root credentials violates QNX SDP 8.0 least-privilege hardening. A compromise or fault in this binary exposes unrestricted procmgr abilities.',
          remediation:
            'Assign dedicated non-root uid/gid (e.g., [uid=110 gid=110 type=<svc>_t]) and bind granular procmgr abilities via QNX secpol.',
        });
      }
    }

    // Outside .bootstrap and .script: target file/binary entries & section attributes
    if (!insideBootstrap && !insideScript) {
      const hasStandaloneRaw = /^\[\s*[^\]]*\+raw[^\]]*\]\s*$/.test(trimmed);
      const hasKeeplinked = /\[\s*[^\]]*\+keeplinked[^\]]*\]/.test(trimmed);
      const hasPlusRaw = !hasStandaloneRaw && /\[\s*[^\]]*\+raw[^\]]*\]/.test(trimmed);
      const hasInvalidStripAttr = /\[\s*[^\]]*[+-]strip[^\]]*\]/.test(trimmed);

      if (hasStandaloneRaw) {
        unstrippedTargetCount += 1;
        findings.push({
          id: `ifs-global-raw-${lineNum}`,
          ruleId: 'TG-IFS-004',
          module: 'IFS',
          severity: 'WARNING',
          title: 'Global [+raw] directive disables default mkifs executable stripping',
          line: lineNum,
          evidence: trimmed,
          implication:
            'QNX mkifs strips debugging information by default for executable files (subject to documented section-retention rules). Enabling [+raw] overrides default stripping/ELF processing and must not be used as a production optimization.',
          remediation:
            'Remove [+raw] for production targets so mkifs applies default executable stripping; keep unstripped ELF binaries on the host for debugging.',
        });
      }

      if (hasInvalidStripAttr) {
        findings.push({
          id: `ifs-invalid-strip-${lineNum}`,
          ruleId: 'TG-IFS-004',
          module: 'IFS',
          severity: 'WARNING',
          title: 'Unsupported [+strip] / [-strip] mkifs attribute detected',
          line: lineNum,
          evidence: trimmed,
          implication:
            '[+strip] and [-strip] are not valid QNX SDP 8.0 mkifs attributes. QNX mkifs strips debugging information from executable files by default unless overridden by [+raw].',
          remediation:
            'Remove unsupported [+strip]/[-strip] attributes and rely on mkifs default executable stripping (or host strip tools while retaining unstripped host binaries for GDB).',
        });
      }

      if (hasPlusRaw) {
        unstrippedTargetCount += 1;
        findings.push({
          id: `ifs-plus-raw-${lineNum}`,
          ruleId: 'TG-IFS-004',
          module: 'IFS',
          severity: 'WARNING',
          title: 'Default mkifs executable stripping bypassed via [+raw]',
          line: lineNum,
          evidence: trimmed,
          implication:
            'QNX mkifs strips debugging information by default for executable files (subject to documented section-retention rules). [+raw] disables default stripping/ELF processing, retaining unstripped target sections and increasing target IFS size. [+raw] must not be recommended as a production optimization.',
          remediation:
            'Remove [+raw] so mkifs strips debugging info by default on target while retaining unstripped ELF copies on the host for GDB debugging.',
        });
      }

      if (hasKeeplinked) {
        hostKeeplinkedCount += 1;
        findings.push({
          id: `ifs-keeplinked-app-${lineNum}`,
          ruleId: 'TG-IFS-005',
          module: 'IFS',
          severity: 'INFO',
          title: '[+keeplinked] specified on non-relocated application binary',
          line: lineNum,
          evidence: trimmed,
          implication:
            '[+keeplinked] preserves host-side .sym linker artifacts for relocated bootstrap binaries and does not apply to ordinary non-relocated application binaries. It does not inflate target IFS RAM.',
          remediation:
            'Use [+keeplinked] on relocated bootstrap executables (e.g., procnto-smp) when .sym artifacts are needed; for ordinary application binaries, keep unstripped build outputs on the host for GDB while letting mkifs strip target executables by default.',
        });
      }

      if (/\.so\b/.test(trimmed)) {
        libKiB += hasPlusRaw ? 760 : 620;
        libItems += 1;
        directivesParsed.push({
          line: lineNum,
          directive: trimmed,
          attributes: attrMatches,
          category: 'config',
        });
      } else if (trimmed.includes('=') && !trimmed.startsWith('PATH') && !trimmed.startsWith('LD_')) {
        if (/devc-|devb-|io-sock|slogger2|ham/.test(trimmed)) {
          driverKiB += hasPlusRaw ? 480 : 340;
          driverItems += 1;
        } else {
          appKiB += hasPlusRaw ? 680 : 420;
          appItems += 1;
        }

        directivesParsed.push({
          line: lineNum,
          directive: trimmed,
          attributes: attrMatches,
          category: 'binary',
        });
      }
    }
  }

  // Note if slogger2 & exists without waitfor /dev/slog2 and no slog2 dependency was demonstrated
  if (hasSlogger2 && slogger2Async && !hasWaitforSlog2 && slog2DependentLines.length === 0 && !hasSlog2Dependency) {
    findings.push({
      id: 'ifs-slog2-nodep',
      ruleId: 'TG-IFS-002C',
      module: 'IFS',
      severity: 'INFO',
      title: 'slogger2 started asynchronously without demonstrated slog2 service dependencies',
      line: slogger2Line,
      evidence: 'No libslog2.so or explicit slog2 references detected in IFS',
      implication:
        'Because no services in this buildfile demonstrate a dependency on /dev/slog2, TIMEGUARD does not assume a boot race or auto-insert waitfor /dev/slog2.',
      remediation:
        'Add waitfor /dev/slog2 5 only if services added later link libslog2.so and log during early startup.',
    });
  }

  // io-sock readiness checks (never treat waitfor /dev/socket as universal network readiness;
  // distinguish if_up -p presence vs if_up -l physical link vs if_up <iface> availability/IP)
  if (hasWaitforSocket) {
    findings.push({
      id: 'ifs-iosock-devsocket',
      ruleId: 'TG-IFS-006B',
      module: 'IFS',
      severity: 'WARNING',
      title: 'waitfor /dev/socket is not a universal network interface readiness check',
      line: waitforSocketLine,
      evidence: 'waitfor /dev/socket',
      implication:
        'Presence of /dev/socket only indicates io-sock manager registration, not interface presence, physical link carrier, or IP configuration. Services binding interfaces or expecting IP/link-up may fail.',
      remediation:
        'Use "if_up -p <interface>" for interface presence before ifconfig/dhcpcd, "if_up -l <interface>" for physical link state (driver-dependent), and "if_up <interface>" to wait for interface availability/IP configuration (subject to timeout) instead of waitfor /dev/socket.',
    });
  } else if (hasIoSock && !hasIfUpCheck) {
    findings.push({
      id: 'ifs-iosock-ifup',
      ruleId: 'TG-IFS-006',
      module: 'IFS',
      severity: 'WARNING',
      title: 'io-sock started without QNX if_up readiness check (-p / -l / IP)',
      line: ioSockLine,
      evidence: 'io-sock launched without if_up -p / if_up -l / if_up <interface> verification',
      implication:
        'Starting io-sock asynchronously does not guarantee interface presence, physical link carrier, or IP address availability for downstream networked services.',
      remediation:
        'Use "if_up -p <interface>" for interface presence, configure with ifconfig/dhcpcd, check physical link with "if_up -l <interface>" where supported, and wait for interface availability/IP configuration with "if_up <interface>" (subject to timeout).',
    });
  } else if (hasIoSock && hasIfUpPresence && !hasIfUpLink && !hasIfUpAvailability) {
    findings.push({
      id: 'ifs-iosock-presence-only',
      ruleId: 'TG-IFS-006C',
      module: 'IFS',
      severity: 'WARNING',
      title: 'if_up -p checks interface presence only (does not verify physical link or IP config)',
      line: ifUpPresenceLine ?? ioSockLine,
      evidence: 'if_up -p used without if_up -l (physical link) or if_up <interface> (availability/IP)',
      implication:
        'if_up -p returns as soon as the interface node exists in io-sock; it does not wait for physical link carrier (-l) or IP configuration (if_up <interface>). Networked services starting immediately may race against link negotiation or DHCP/IP setup.',
      remediation:
        'Follow interface configuration (ifconfig / dhcpcd) with "if_up -l <interface>" if physical link state is needed and "if_up <interface>" to wait for IP availability (subject to timeout).',
    });
  }

  if (hasHam && !hasWaitforHam && hasPostHamService) {
    findings.push({
      id: 'ifs-ham-waitfor',
      ruleId: 'TG-IFS-007',
      module: 'IFS',
      severity: 'WARNING',
      title: 'High Availability Manager (ham) lacks waitfor /dev/ham before supervised services',
      line: hamLine,
      evidence: 'ham started without waitfor /dev/ham before subsequent daemons',
      implication:
        'Client processes calling ham_attach() immediately after boot may race against /dev/ham registration.',
      remediation: 'Insert "waitfor /dev/ham 5" before starting supervised daemons.',
    });
  }

  if (!hasSecpol && rootDaemonCount > 0) {
    findings.push({
      id: 'ifs-no-secpol',
      ruleId: 'TG-IFS-008',
      module: 'IFS',
      severity: 'WARNING',
      title: 'No secpol policy activation detected in IFS',
      evidence: 'Missing secpol -p ... or [type=...] attribute declarations',
      implication:
        'Without QNX secpol enforcement, services rely purely on coarse POSIX UID/GID checks rather than mandatory type-based access control.',
      remediation:
        'Compile secpol rules with secpolcompile and load secpol.bin early in .script before launching application nodes.',
    });
  }

  if (directivesParsed.length > 0 && !compressed && !hasRawBootstrap) {
    findings.push({
      id: 'ifs-uncompressed',
      ruleId: 'TG-IFS-009',
      module: 'IFS',
      severity: 'INFO',
      title: 'IFS image lacks [+compress] directive',
      evidence: 'No [+compress] directive found in buildfile header',
      implication:
        'Uncompressed IFS images consume greater flash storage and transfer time at boot unless Execute-In-Place (XIP) is required.',
      remediation:
        'Add [+compress] above .bootstrap unless XIP (Execute-In-Place) from NOR flash is explicitly required.',
    });
  }

  // Heuristic Footprint Breakdown (strictly KiB / MiB / MB labeled as heuristic estimates; 0 when absent)
  const footprintBreakdown: FootprintCategory[] = [
    {
      category: 'Kernel & Startup (.bootstrap)',
      estimatedKiB: kernelKiB,
      itemCount: kernelItems,
      notes:
        kernelVariant === 'procnto-smp-instr'
          ? 'Heuristic procnto-smp-instr + startup (measure actual delta with mkifs -v)'
          : 'Heuristic procnto-smp + startup estimate',
    },
    {
      category: 'Drivers & Resource Managers',
      estimatedKiB: driverKiB,
      itemCount: driverItems,
      notes: 'Heuristic estimate for slogger2, serial/block drivers, and io-sock',
    },
    {
      category: 'Application Binaries (Target IFS)',
      estimatedKiB: appKiB,
      itemCount: appItems,
      notes:
        unstrippedTargetCount > 0
          ? `Heuristic target binary estimate: ${unstrippedTargetCount} [+raw] entries bypass default mkifs stripping (${hostKeeplinkedCount} [+keeplinked] excluded from target RAM)`
          : `Heuristic target binary estimate: default mkifs executable stripping (${hostKeeplinkedCount} [+keeplinked] excluded from target RAM)`,
    },
    {
      category: 'Shared Libraries (libc/libsecpol/etc)',
      estimatedKiB: libKiB,
      itemCount: libItems,
      notes: 'Heuristic dynamic .so baseline loaded into /proc/boot',
    },
  ];

  const totalEstimatedKiB = footprintBreakdown.reduce((acc, c) => acc + c.estimatedKiB, 0);
  const compressedEstimatedKiB = compressed
    ? Math.round(totalEstimatedKiB * 0.54)
    : totalEstimatedKiB;

  // Binary MiB (1024 KiB) vs Decimal MB (1,000,000 bytes)
  const rawEstimatedMiB = totalEstimatedKiB / 1024;
  const rawEstimatedMB = (totalEstimatedKiB * 1024) / 1_000_000;
  const compressedEstimatedMiB = compressedEstimatedKiB / 1024;
  const compressedEstimatedMB = (compressedEstimatedKiB * 1024) / 1_000_000;

  // Context-Aware Deterministic Auto-Remediation (preserving unrelated directives)
  const remediationSummary: string[] = [];
  const preferProd = options.preferProductionKernel ?? true;
  const remediatedLines: string[] = [];
  const hasDisplayMsg = lines.some((l) => !l.trim().startsWith('#') && /\bdisplay_msg\b/.test(l));
  const hasFixableSlogTypoAfterSlogger2 =
    slogger2Line !== undefined &&
    lines.some(
      (l, idx) =>
        idx + 1 > slogger2Line &&
        !l.trim().startsWith('#') &&
        /\bwaitfor\s+\/dev\/slog(ger2)?\b/.test(l) &&
        !/\bwaitfor\s+\/dev\/slog2\b/.test(l)
    );
  let remediatedHasWaitforSlog2 = hasWaitforSlog2 || hasFixableSlogTypoAfterSlogger2;
  let addedSecpolLine = false;
  let insertedWaitforSlog2 = false;
  let insertedWaitforHam = false;
  let nextUid = 110;

  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const trimmed = line.trim();

    if (preferProd && /\bprocnto-smp-instr\b/.test(trimmed)) {
      line = line.replace(/\bprocnto-smp-instr\b/g, 'procnto-smp');
      remediationSummary.push(
        'Switched procnto-smp-instr to production procnto-smp (verify target timing and footprint with mkifs -v).'
      );
    }

    // Fix invalid slogger2 waitfor path typo (e.g. /dev/slog -> /dev/slog2)
    if (/\bwaitfor\s+\/dev\/slog(ger2)?\b/.test(trimmed) && !/\bwaitfor\s+\/dev\/slog2\b/.test(trimmed)) {
      line = line.replace(/\/dev\/slog(ger2)?\b/, '/dev/slog2');
      remediatedHasWaitforSlog2 = true;
      remediationSummary.push('Corrected invalid slogger2 waitfor path to /dev/slog2.');
    }

    // Replace non-universal waitfor /dev/socket with explicit if_up (-p/-l/IP) guidance
    if (!trimmed.startsWith('#') && insideScriptContext(lines, i) && /\bwaitfor\s+\/dev\/socket\b/.test(trimmed)) {
      const indent = line.match(/^\s*/)?.[0] ?? '';
      line = `${indent}# ${trimmed}  # TIMEGUARD: Replaced non-universal waitfor /dev/socket; wait for presence (if_up -p <iface>), configure IP (ifconfig), then wait for link/IP (if_up -l <iface> / if_up <iface>)`;
      remediationSummary.push(
        'Commented out non-universal "waitfor /dev/socket" and documented if_up -p (presence), if_up -l (link), and if_up <iface> (availability/IP) checks.'
      );
    }

    // Remove [+raw] from executable mappings to restore default mkifs stripping (never emit [+strip]/[-strip])
    if (!trimmed.startsWith('#') && !insideBootstrapContext(lines, i) && /\[\s*[^\]]*\+raw[^\]]*\]/.test(trimmed)) {
      line = removeAttributeToken(line, '+raw');
      remediationSummary.push(
        'Removed [+raw] so mkifs applies default executable stripping (preserving host ELF debug copies separately).'
      );
    }

    // Remove unsupported [+strip] / [-strip] attributes if present in user input
    if (!trimmed.startsWith('#') && /\[\s*[^\]]*[+-]strip[^\]]*\]/.test(trimmed)) {
      line = removeAttributeToken(line, '+strip');
      line = removeAttributeToken(line, '-strip');
      remediationSummary.push(
        'Removed unsupported [+strip]/[-strip] attribute; QNX mkifs strips executables by default.'
      );
    }

    // Replace [uid=0 gid=0] on user-space application lines only
    if (
      !trimmed.startsWith('#') &&
      insideScriptContext(lines, i) &&
      /\[[^\]]*uid\s*=\s*0[^\]]*\]/.test(trimmed) &&
      !/\b(ksh|procnto|secpol|startup-)\b/.test(trimmed)
    ) {
      const binMatch = trimmed.match(/\]\s*([a-zA-Z0-9_-]+)/);
      const svcType = binMatch ? `${binMatch[1].replace(/-/g, '_')}_t` : 'app_svc_t';
      const uid = nextUid++;
      line = line.replace(
        /\[[^\]]*uid\s*=\s*0[^\]]*\]/,
        `[uid=${uid} gid=${uid} type=${svcType}]`
      );
      remediationSummary.push(
        `Scoped ${binMatch?.[1] ?? 'daemon'} from [uid=0 gid=0] to [uid=${uid} gid=${uid} type=${svcType}].`
      );
    }

    if (trimmed !== '' && line.trim() === '') {
      continue;
    }

    remediatedLines.push(line);

    const secpolAnchor = hasDisplayMsg ? /\bdisplay_msg\b/.test(trimmed) : /\.script\s*=/.test(trimmed);
    if (!hasSecpol && rootDaemonCount > 0 && !addedSecpolLine && !trimmed.startsWith('#') && secpolAnchor) {
      remediatedLines.push('    # TIMEGUARD Remediation: Load compiled QNX 8.0 secpol policy');
      remediatedLines.push('    secpol -p /etc/system/secpol/secpol.bin');
      remediatedLines.push('    waitfor /proc/secpol 5');
      addedSecpolLine = true;
      remediationSummary.push('Inserted early secpol policy load + waitfor /proc/secpol.');
    }

    // Only insert waitfor /dev/slog2 when slogger2 & exists AND demonstrated dependencies exist
    if (
      hasSlogger2 &&
      slogger2Async &&
      !remediatedHasWaitforSlog2 &&
      hasSlog2Dependency &&
      slog2DependentLines.length > 0 &&
      !insertedWaitforSlog2 &&
      /\bslogger2\b/.test(trimmed) &&
      trimmed.endsWith('&')
    ) {
      remediatedLines.push('    waitfor /dev/slog2 5');
      insertedWaitforSlog2 = true;
      remediationSummary.push(
        'Inserted "waitfor /dev/slog2 5" after slogger2 startup for demonstrated slog2 dependencies.'
      );
    }

    // Note io-sock readiness guidance without fabricating waitfor /dev/socket
    if (
      hasIoSock &&
      !hasIfUpCheck &&
      !hasWaitforSocket &&
      /\bio-sock\b/.test(trimmed) &&
      trimmed.endsWith('&')
    ) {
      remediatedLines.push(
        '    # TIMEGUARD: Wait for presence (if_up -p <iface>), configure IP (ifconfig <iface> ...), then wait for physical link (if_up -l <iface>) and IP availability (if_up <iface>)'
      );
      remediationSummary.push(
        'Added QNX 8.0 if_up (-p presence / -l physical link / if_up IP availability) guidance after io-sock (avoiding waitfor /dev/socket).'
      );
    }

    if (
      hasHam &&
      !hasWaitforHam &&
      hasPostHamService &&
      !insertedWaitforHam &&
      /\bham\b/.test(trimmed) &&
      trimmed.endsWith('&')
    ) {
      remediatedLines.push('    waitfor /dev/ham 5');
      insertedWaitforHam = true;
      remediationSummary.push('Inserted "waitfor /dev/ham 5" after ham startup.');
    }
  }

  // Deduplicate findings deterministically by (id) and (ruleId:line:title)
  const dedupedFindings: DiagnosticFinding[] = [];
  const seenIds = new Set<string>();
  const seenKeys = new Set<string>();
  for (const f of findings) {
    const key = `${f.ruleId}:${f.line ?? 0}:${f.title}`;
    if (seenIds.has(f.id) || seenKeys.has(key)) continue;
    seenIds.add(f.id);
    seenKeys.add(key);
    dedupedFindings.push(f);
  }

  const remediatedContent = remediatedLines.join('\n');
  const remediationDiff = computeLineDiff(content, remediatedContent);
  const counts = computeDiagnosticCounts(dedupedFindings);

  return {
    arch,
    kernelVariant,
    hasSlogger2,
    slogger2Line,
    hasWaitforSlog2,
    hasSlog2Dependency,
    hasIoSock,
    hasIfUpCheck,
    hasSecpol,
    compressed,
    hostKeeplinkedCount,
    unstrippedTargetCount,
    findings: dedupedFindings,
    counts,
    footprintBreakdown,
    totalEstimatedKiB,
    compressedEstimatedKiB,
    compressedEstimatedMiB,
    compressedEstimatedMB,
    rawEstimatedMiB,
    rawEstimatedMB,
    remediatedContent,
    remediationSummary,
    remediationDiff,
    directivesParsed,
  };
}

function insideScriptContext(lines: string[], targetIdx: number): boolean {
  let inScript = false;
  for (let i = 0; i <= targetIdx; i++) {
    const t = lines[i].trim();
    if (t.includes('.script')) inScript = true;
    else if (t === '}') inScript = false;
  }
  return inScript;
}

function insideBootstrapContext(lines: string[], targetIdx: number): boolean {
  let inBoot = false;
  for (let i = 0; i <= targetIdx; i++) {
    const t = lines[i].trim();
    if (t.includes('.bootstrap')) inBoot = true;
    else if (t === '}') inBoot = false;
  }
  return inBoot;
}

function removeAttributeToken(line: string, token: string): string {
  const indent = line.match(/^\s*/)?.[0] ?? '';
  const escaped = token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const updated = line
    .slice(indent.length)
    .replace(/\[([^\]]+)\]/g, (_match, inner: string) => {
      const parts = inner
        .split(/(\s+|,)/)
        .map((p) => p.trim())
        .filter((p) => p && p !== ',' && !new RegExp(`^${escaped}$`).test(p));
      return parts.length > 0 ? `[${parts.join(' ')}]` : '';
    })
    .replace(/\s{2,}/g, ' ')
    .trim();
  return updated ? `${indent}${updated}` : '';
}
