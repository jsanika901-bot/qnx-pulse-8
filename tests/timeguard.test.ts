import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { analyzeIfsBuildfile } from '../src/engines/ifsAnalyzer.ts';
import { analyzeIpcCode } from '../src/engines/ipcAnalyzer.ts';
import { analyzeTraceLogs, MAX_TRACE_BYTES, MAX_TRACE_LINES } from '../src/engines/traceAnalyzer.ts';
import { IFS_PRESETS, IPC_PRESETS, TRACE_PRESETS } from '../src/data/presets.ts';
import { CODELAB_LESSONS } from '../src/data/codelabLessons.ts';
import { validateCodelabLesson, validateCodelabLessons } from '../src/engines/codelabValidator.ts';
import { aggregateCombinedFindings, computeLineDiff } from '../src/engines/diffUtils.ts';
import { buildOfflineDeterministicAdvice } from '../src/engines/offlineAdvisor.ts';
import {
  MAX_UPLOAD_TRACE_BYTES,
  MAX_UPLOAD_TRACE_LINES,
  buildTraceReportJsonPayload,
  computeTraceChartGeometry,
  resolveTraceExportSlug,
  validateTraceTextSize,
  validateTraceUploadFile,
} from '../src/components/TraceAnalyzerModule.tsx';

import {
  analyzeToolchainBundle,
  generateBuildTemplate,
  generateMakefile,
  generatePythonCliBundle,
  generateQemuCommand,
  generateSecpolSnippet,
} from '../src/engines/toolchainGenerator.ts';
import { createServerApp } from '../server.ts';
import { evaluateAdvisorRequest, getHealthPayload } from '../api/_advisorCore.ts';

test('1. [+keeplinked] preserves host .sym for relocated bootstrap binaries and does not inflate target IFS RAM', () => {
  const bootstrapKeeplinked = `
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    [+keeplinked] procnto-smp -v
}
[+script] .script = {
    display_msg "Boot"
}
libc.so
/proc/boot/app = ./build/aarch64le/app
`;
  const bootstrapPlain = bootstrapKeeplinked.replace('[+keeplinked] procnto-smp -v', 'procnto-smp -v');

  const resBootWith = analyzeIfsBuildfile(bootstrapKeeplinked);
  const resBootWithout = analyzeIfsBuildfile(bootstrapPlain);

  assert.equal(resBootWith.hostKeeplinkedCount, 1);
  assert.equal(resBootWith.unstrippedTargetCount, 0);
  assert.equal(
    resBootWith.totalEstimatedKiB,
    resBootWithout.totalEstimatedKiB,
    '[+keeplinked] on bootstrap must not inflate target IFS footprint heuristic'
  );
  const bootFinding = resBootWith.findings.find((f) => f.ruleId === 'TG-IFS-005');
  assert.ok(bootFinding, 'Expected TG-IFS-005 info finding for bootstrap [+keeplinked]');
  assert.equal(bootFinding.severity, 'INFO');
  assert.match(bootFinding.implication, /host-side \.sym/i);
  assert.match(bootFinding.implication, /relocated bootstrap/i);
  assert.ok(
    resBootWith.remediatedContent.includes('[+keeplinked] procnto-smp'),
    'Auto-remediation must preserve legitimate [+keeplinked] on relocated bootstrap binary'
  );

  // Also verify [+keeplinked] on an ordinary non-relocated application binary is NOT flagged as target RAM inflation
  const appKeeplinked = `
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    display_msg "Boot"
}
libc.so
[+keeplinked] /proc/boot/app = ./build/aarch64le/app
`;
  const appPlain = appKeeplinked.replace('[+keeplinked] /proc/boot/app', '/proc/boot/app');
  const resAppWith = analyzeIfsBuildfile(appKeeplinked);
  const resAppWithout = analyzeIfsBuildfile(appPlain);

  assert.equal(
    resAppWith.totalEstimatedKiB,
    resAppWithout.totalEstimatedKiB,
    '[+keeplinked] on ordinary application binary must NOT inflate target IFS RAM'
  );
  const appFinding = resAppWith.findings.find((f) => f.ruleId === 'TG-IFS-005');
  assert.ok(appFinding, 'Expected TG-IFS-005 INFO clarification for [+keeplinked] on ordinary app binary');
  assert.equal(appFinding.severity, 'INFO');
  assert.match(appFinding.implication, /does not inflate target IFS RAM/i);
  assert.match(appFinding.implication, /relocated bootstrap binaries/i);
});

test('2A. [+raw] flags default mkifs stripping override, preserves [virtual=...,raw], and remediates without [+strip]/[-strip]', () => {
  const buildWithRaw = `
[+compress]
[virtual=x86_64,bios] .bootstrap = {
    startup-x86
    [+keeplinked] procnto-smp -v
}
[+script] .script = {
    display_msg "Boot"
}
libc.so
[+raw] /proc/boot/pump_ctrl = ./build/x86_64/pump_ctrl
`;

  const res = analyzeIfsBuildfile(buildWithRaw);
  assert.equal(res.unstrippedTargetCount, 1);
  assert.equal(res.hostKeeplinkedCount, 1);

  const rawFinding = res.findings.find((f) => f.ruleId === 'TG-IFS-004');
  assert.ok(rawFinding, 'Expected TG-IFS-004 warning for [+raw]');
  assert.equal(rawFinding.severity, 'WARNING');
  assert.match(rawFinding.implication, /strips debugging information by default/i);
  assert.doesNotMatch(rawFinding.remediation, /\[\+strip\]|\[-strip\]/);

  // Auto-remediation removes [+raw] and never generates [+strip]/[-strip]
  assert.doesNotMatch(res.remediatedContent, /\[\+raw\]/);
  assert.doesNotMatch(res.remediatedContent, /\[\+strip\]|\[-strip\]/);
  assert.ok(res.remediatedContent.includes('/proc/boot/pump_ctrl = ./build/x86_64/pump_ctrl'));
  assert.ok(res.remediatedContent.includes('[+keeplinked] procnto-smp -v'));

  // Ensure [virtual=aarch64le,raw] on .bootstrap is NOT flagged as TG-IFS-004
  const cleanAarchBuild = `
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    [+keeplinked] procnto-smp -v
}
[+script] .script = {
    display_msg "Boot"
}
libc.so
/proc/boot/app = ./build/aarch64le/app
`;
  const resClean = analyzeIfsBuildfile(cleanAarchBuild);
  assert.equal(resClean.unstrippedTargetCount, 0);
  assert.equal(
    resClean.findings.some((f) => f.ruleId === 'TG-IFS-004'),
    false,
    '[virtual=aarch64le,raw] must not trigger TG-IFS-004 stripping warning'
  );
  assert.ok(resClean.remediatedContent.includes('[virtual=aarch64le,raw]'));
});

test('2B. Unsupported [+strip] / [-strip] attributes are flagged as invalid and stripped by remediation', () => {
  const invalidBuild = `
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    display_msg "Boot"
}
libc.so
[-strip] /proc/boot/legacy_app = ./build/aarch64le/legacy_app
[+strip] /proc/boot/other_app = ./build/aarch64le/other_app
`;

  const res = analyzeIfsBuildfile(invalidBuild);
  const invalidFindings = res.findings.filter((f) => f.ruleId === 'TG-IFS-004');
  assert.equal(invalidFindings.length, 2);
  assert.doesNotMatch(res.remediatedContent, /\[\+strip\]|\[-strip\]/);
  assert.ok(res.remediatedContent.includes('/proc/boot/legacy_app = ./build/aarch64le/legacy_app'));
  assert.ok(res.remediatedContent.includes('/proc/boot/other_app = ./build/aarch64le/other_app'));
});

test('3. procnto-smp-instr diagnostics avoid fabricated fixed percentages and require target measurement', () => {
  const instrBuild = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp-instr -v
}
[+script] .script = {
    display_msg "Instr"
}
libc.so
`;

  const res = analyzeIfsBuildfile(instrBuild);
  const instrFinding = res.findings.find((f) => f.ruleId === 'TG-IFS-001');
  assert.ok(instrFinding, 'Expected TG-IFS-001 finding for procnto-smp-instr');
  assert.equal(instrFinding.severity, 'WARNING');
  assert.doesNotMatch(instrFinding.implication, /4[–-]9%/);
  assert.doesNotMatch(instrFinding.implication, /520\s*KB/i);
  assert.match(instrFinding.implication, /measured on target/i);
});

test('4A. slogger2 flags race ONLY when libslog2/slog2 dependency is demonstrated', () => {
  const withDep = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    display_msg "Boot"
    slogger2 -s 2048k &
    lidar_fusion_node --slog2 &
}
libc.so
libslog2.so
`;

  const resWithDep = analyzeIfsBuildfile(withDep);
  assert.equal(resWithDep.hasSlog2Dependency, true);
  assert.ok(
    resWithDep.findings.some((f) => f.ruleId === 'TG-IFS-002' && f.severity === 'CRITICAL'),
    'Expected CRITICAL slogger2 boot race when libslog2.so dependency exists without waitfor /dev/slog2'
  );
  assert.ok(
    resWithDep.remediatedContent.includes('waitfor /dev/slog2 5'),
    'Expected auto-remediation to insert waitfor /dev/slog2 5 for demonstrated slog2 dependency'
  );

  const withoutDep = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    display_msg "Boot"
    slogger2 -s 2048k &
    devb-ahci blk &
}
libc.so
`;

  const resWithoutDep = analyzeIfsBuildfile(withoutDep);
  assert.equal(resWithoutDep.hasSlog2Dependency, false);
  assert.equal(
    resWithoutDep.findings.some((f) => f.ruleId === 'TG-IFS-002'),
    false,
    'Must NOT falsely assume standalone driver depends on slogger2'
  );
  assert.equal(
    resWithoutDep.remediatedContent.includes('waitfor /dev/slog2'),
    false,
    'Must NOT inject waitfor /dev/slog2 when no dependency is demonstrated'
  );
});

test('4B. slogger2 validates exact /dev/slog2 device path and catches typos', () => {
  const badPath = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    slogger2 &
    waitfor /dev/slog 5
    lidar_fusion_node &
}
libc.so
libslog2.so
`;

  const res = analyzeIfsBuildfile(badPath);
  assert.ok(
    res.findings.some((f) => f.ruleId === 'TG-IFS-002B' && f.severity === 'CRITICAL'),
    'Expected TG-IFS-002B for invalid waitfor /dev/slog path'
  );
  assert.ok(
    res.remediatedContent.includes('waitfor /dev/slog2 5'),
    'Expected typo /dev/slog to remediate to /dev/slog2'
  );
});

test('5. io-sock rejects waitfor /dev/socket as universal readiness and recommends if_up -p', () => {
  const devSocketBuild = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    io-sock -d dwc_eqos &
    waitfor /dev/socket 5
    telemetry_gw &
}
libc.so
`;

  const resDevSocket = analyzeIfsBuildfile(devSocketBuild);
  const badSockFinding = resDevSocket.findings.find((f) => f.ruleId === 'TG-IFS-006B');
  assert.ok(badSockFinding, 'Expected TG-IFS-006B warning when waitfor /dev/socket is used');
  assert.match(badSockFinding.remediation, /if_up -p/);

  const noIfUpBuild = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    io-sock -d dwc_eqos &
    telemetry_gw &
}
libc.so
`;
  const resNoIfUp = analyzeIfsBuildfile(noIfUpBuild);
  assert.ok(
    resNoIfUp.findings.some((f) => f.ruleId === 'TG-IFS-006'),
    'Expected TG-IFS-006 warning when io-sock lacks if_up -p readiness check'
  );
  assert.equal(
    resNoIfUp.remediatedContent.includes('waitfor /dev/socket'),
    false,
    'Auto-remediation must NOT emit waitfor /dev/socket'
  );
});

test('6. Diagnostic counts match the exact rendered findings array across all presets', () => {
  for (const preset of IFS_PRESETS) {
    const res = analyzeIfsBuildfile(preset.content);
    const crit = res.findings.filter((f) => f.severity === 'CRITICAL').length;
    const warn = res.findings.filter((f) => f.severity === 'WARNING').length;
    const info = res.findings.filter((f) => f.severity === 'INFO').length;
    assert.equal(res.counts.critical, crit, `${preset.id} critical count mismatch`);
    assert.equal(res.counts.warning, warn, `${preset.id} warning count mismatch`);
    assert.equal(res.counts.info, info, `${preset.id} info count mismatch`);
    assert.equal(res.counts.total, res.findings.length, `${preset.id} total mismatch`);
    assert.equal(crit + warn + info, res.counts.total);
  }

  for (const preset of IPC_PRESETS) {
    const res = analyzeIpcCode(preset.code);
    assert.equal(
      res.counts.critical + res.counts.warning + res.counts.info,
      res.findings.length
    );
    assert.equal(res.counts.total, res.findings.length);
  }

  for (const preset of TRACE_PRESETS) {
    const res = analyzeTraceLogs(preset.logs, preset.deadlineMs);
    assert.equal(
      res.counts.critical + res.counts.warning + res.counts.info,
      res.findings.length
    );
    assert.equal(res.counts.total, res.findings.length);
  }
});

test('7. Footprint reporting distinguishes binary MiB from decimal MB', () => {
  const res = analyzeIfsBuildfile(IFS_PRESETS[0].content);
  const expectedMiB = res.compressedEstimatedKiB / 1024;
  const expectedMB = (res.compressedEstimatedKiB * 1024) / 1_000_000;

  assert.equal(res.compressedEstimatedMiB, expectedMiB);
  assert.equal(res.compressedEstimatedMB, expectedMB);
  assert.notEqual(
    res.compressedEstimatedMiB.toFixed(4),
    res.compressedEstimatedMB.toFixed(4),
    'MiB (1024^2 bytes) and MB (10^6 bytes) must be numerically distinct'
  );
  assert.ok(
    res.footprintBreakdown.every((c) => /heuristic/i.test(c.notes)),
    'Every footprint category must be labeled heuristic'
  );
});

test('8. Auto-remediation preserves unrelated directives and produces accurate before/after diff', () => {
  const customBuild = `# Custom Header Comment
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    PATH=/proc/boot:/opt/custom/bin
    LD_LIBRARY_PATH=/proc/boot:/opt/custom/lib
    procnto-smp
}
[+script] .script = {
    display_msg "Custom Node"
    # Keep custom mount
    mount -t qnx6 /dev/hd0t177 /data
    [uid=0 gid=0] custom_sensor --port=5555 --calib=/data/cal.json &
}
libc.so
libsecpol.so
/proc/boot/custom_sensor = ./custom_sensor
`;

  const res = analyzeIfsBuildfile(customBuild);
  assert.ok(res.remediatedContent.includes('# Custom Header Comment'));
  assert.ok(res.remediatedContent.includes('PATH=/proc/boot:/opt/custom/bin'));
  assert.ok(res.remediatedContent.includes('mount -t qnx6 /dev/hd0t177 /data'));
  assert.ok(res.remediatedContent.includes('--port=5555 --calib=/data/cal.json &'));
  assert.doesNotMatch(res.remediatedContent, /\[\+strip\]|\[-strip\]/);
  assert.ok(
    res.remediationDiff.some((d) => d.type === 'removed' && d.content.includes('[uid=0 gid=0]')),
    'Diff must show removed [uid=0 gid=0] line'
  );
  assert.ok(
    res.remediationDiff.some((d) => d.type === 'added' && d.content.includes('type=custom_sensor_t')),
    'Diff must show added secpol-scoped line'
  );
});

test('9. IPC & Trace engines detect real QNX Neutrino hazards and compute percentiles accurately', () => {
  const roboticsIpc = analyzeIpcCode(IPC_PRESETS[0].code);
  assert.ok(roboticsIpc.findings.some((f) => f.ruleId === 'TG-IPC-001'));
  assert.ok(roboticsIpc.findings.some((f) => f.ruleId === 'TG-IPC-002'));
  assert.ok(roboticsIpc.findings.some((f) => f.ruleId === 'TG-IPC-006'));

  const cleanIpc = analyzeIpcCode(IPC_PRESETS[2].code);
  assert.equal(cleanIpc.counts.critical, 0, 'Clean bounded IPC preset must have 0 critical findings');

  const burstTrace = analyzeTraceLogs(TRACE_PRESETS[0].logs, TRACE_PRESETS[0].deadlineMs);
  assert.ok(burstTrace.bursts.length >= 1);
  assert.ok(burstTrace.metrics.p99Us > burstTrace.metrics.p50Us);
  assert.ok(burstTrace.metrics.replyBlockedCount >= 4);
});

test('10. Presets, remediated outputs, and toolchain templates never emit [+strip] or [-strip]', () => {
  for (const preset of IFS_PRESETS) {
    assert.doesNotMatch(preset.content, /\[\+strip\]|\[-strip\]/);
    const res = analyzeIfsBuildfile(preset.content);
    assert.doesNotMatch(res.remediatedContent, /\[\+strip\]|\[-strip\]/);
    for (const f of res.findings) {
      assert.doesNotMatch(f.remediation, /add \[\+strip\]|prefer \[\+strip\]|use \[\+strip\]/i);
    }
  }

  const tpl = generateBuildTemplate({
    arch: 'aarch64le',
    projectName: 'lidar_fusion',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
  });
  assert.doesNotMatch(tpl, /\[\+strip\]|\[-strip\]/);

  const pyCli = generatePythonCliBundle();
  assert.doesNotMatch(pyCli, /prefer \[\+strip\]|TG-IFS-010/i);
});

test('11. Robotics preset audit, slogger2 selective dependency check, and auto-remediated .build verification', () => {
  const robotics = IFS_PRESETS[0];
  const res = analyzeIfsBuildfile(robotics.content);

  assert.equal(res.arch, 'aarch64le');
  assert.equal(res.kernelVariant, 'procnto-smp-instr');
  assert.equal(res.hasSlogger2, true);
  assert.equal(res.hasWaitforSlog2, false);
  assert.equal(res.hasSlog2Dependency, true);
  assert.equal(res.hasIoSock, true);
  assert.equal(res.hasIfUpCheck, false);
  assert.equal(res.hasSecpol, false);
  assert.equal(res.hostKeeplinkedCount, 2);
  assert.equal(res.unstrippedTargetCount, 1);

  // Verify devc-ser8250 is NOT falsely flagged as slog2-dependent, while io-sock & app services ARE flagged
  const slogRaceFindings = res.findings.filter((f) => f.ruleId === 'TG-IFS-002');
  assert.equal(
    slogRaceFindings.some((f) => f.evidence.includes('devc-ser8250')),
    false,
    'Generic devc-ser8250 without slog2 flag must not be falsely flagged as slogger2 dependent'
  );
  assert.ok(slogRaceFindings.some((f) => f.evidence.includes('io-sock')));
  assert.ok(slogRaceFindings.some((f) => f.evidence.includes('lidar_fusion_node')));
  assert.ok(slogRaceFindings.some((f) => f.evidence.includes('telemetry_gw')));

  // Verify exact counter consistency
  const crit = res.findings.filter((f) => f.severity === 'CRITICAL').length;
  const warn = res.findings.filter((f) => f.severity === 'WARNING').length;
  const info = res.findings.filter((f) => f.severity === 'INFO').length;
  assert.equal(res.counts.critical, crit);
  assert.equal(res.counts.warning, warn);
  assert.equal(res.counts.info, info);
  assert.equal(res.counts.total, res.findings.length);

  // Verify generated .build output (remediatedContent) resolves all CRITICAL issues
  const reanalyzed = analyzeIfsBuildfile(res.remediatedContent);
  assert.equal(reanalyzed.counts.critical, 0, 'Remediated Robotics .build must have 0 CRITICAL issues');
  assert.equal(reanalyzed.kernelVariant, 'procnto-smp');
  assert.equal(reanalyzed.hasWaitforSlog2, true);
  assert.equal(reanalyzed.hasSecpol, true);
  assert.equal(reanalyzed.unstrippedTargetCount, 0);
  assert.ok(reanalyzed.remediatedContent.includes('[+keeplinked] procnto-smp -v'));
});

test('12. Valid vs invalid Buildfile configurations (hardened baseline, empty input, /dev/slog typo, waitfor /dev/socket)', () => {
  // Valid hardened production baseline
  const clean = analyzeIfsBuildfile(IFS_PRESETS[2].content);
  assert.equal(clean.counts.total, 0);
  assert.equal(clean.remediationSummary.length, 0);
  assert.equal(clean.remediatedContent, IFS_PRESETS[2].content);

  // Empty buildfile must report 0 heuristic KiB rather than fabricated defaults
  const empty = analyzeIfsBuildfile('');
  assert.equal(empty.totalEstimatedKiB, 0);
  assert.equal(empty.compressedEstimatedKiB, 0);
  assert.equal(empty.counts.total, 0);

  // Invalid /dev/slog typo must leave hasWaitforSlog2=false on input and fix cleanly in remediation
  const typoRes = analyzeIfsBuildfile(`
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    slogger2 &
    waitfor /dev/slog 5
    lidar_fusion_node --slog2 &
}
libc.so
libslog2.so
`);
  assert.equal(typoRes.hasWaitforSlog2, false, 'Input with /dev/slog typo must not report hasWaitforSlog2=true');
  assert.ok(typoRes.findings.some((f) => f.ruleId === 'TG-IFS-002B'));
  const fixedWaitforMatches = typoRes.remediatedContent.match(/waitfor \/dev\/slog2 5/g) ?? [];
  assert.equal(fixedWaitforMatches.length, 1, 'Must fix typo in-place without inserting duplicate waitfor');

  // waitfor /dev/socket must be commented out and replaced with configurable timeout-bounded if_up sequence
  const sockRes = analyzeIfsBuildfile(`
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp
}
[+script] .script = {
    io-sock -d dwc_eqos &
    waitfor /dev/socket 5
}
libc.so
`);
  assert.ok(sockRes.findings.some((f) => f.ruleId === 'TG-IFS-006B'));
  assert.ok(
    sockRes.remediatedContent.includes('# waitfor /dev/socket 5') &&
      sockRes.remediatedContent.includes('if_up -p -r 5 -s 1 <TARGET_IF>') &&
      sockRes.remediatedContent.includes('if_up -l -r 5 -s 1 <TARGET_IF>') &&
      sockRes.remediatedContent.includes('if_up -r 5 -s 1 <TARGET_IF>'),
    'Expected waitfor /dev/socket to be commented out and replaced with timeout-bounded if_up (-p / -l / IP) sequence'
  );
});

test('13. Before/after remediationDiff mathematically reconstructs original and remediated .build outputs', () => {
  for (const preset of IFS_PRESETS) {
    const res = analyzeIfsBuildfile(preset.content);
    const reconstructedBefore = res.remediationDiff
      .filter((d) => d.type === 'context' || d.type === 'removed')
      .map((d) => d.content)
      .join('\n');
    const reconstructedAfter = res.remediationDiff
      .filter((d) => d.type === 'context' || d.type === 'added')
      .map((d) => d.content)
      .join('\n');

    assert.equal(reconstructedBefore, preset.content, `${preset.id} diff before mismatch`);
    assert.equal(reconstructedAfter, res.remediatedContent, `${preset.id} diff after mismatch`);
  }
});

test('14. Autonomous Robotics IPC preset verifies transitive priority inheritance, hazards, counters, and remediation', () => {
  const robotics = analyzeIpcCode(IPC_PRESETS[0].code);

  const motion = robotics.threads.find((t) => t.id === 'motion_control_thread');
  const fusion = robotics.threads.find((t) => t.id === 'sensor_fusion_thread');
  const planner = robotics.threads.find((t) => t.id === 'path_planner_thread');
  const logger = robotics.threads.find((t) => t.id === 'telemetry_logger_thread');

  assert.ok(motion && fusion && planner && logger);
  // Transitive QNX native PI: Motion(220) -> Sensor(180->220) -> Planner(100->220)
  assert.equal(fusion.effectivePriority, 220, 'Sensor_Fusion must inherit Prio 220');
  assert.equal(planner.effectivePriority, 220, 'Path_Planner must transitively inherit Prio 220');
  assert.equal(logger.effectivePriority, 220, 'Telemetry_Logger inherits Prio 220 during synchronous MsgSend');

  assert.ok(robotics.findings.some((f) => f.ruleId === 'TG-IPC-001'));
  assert.ok(robotics.findings.some((f) => f.ruleId === 'TG-IPC-002'));
  assert.ok(robotics.findings.some((f) => f.ruleId === 'TG-IPC-003'));
  assert.ok(robotics.findings.some((f) => f.ruleId === 'TG-IPC-003B'));
  assert.ok(robotics.findings.some((f) => f.ruleId === 'TG-IPC-006'));
  assert.ok(robotics.findings.some((f) => f.ruleId === 'TG-IPC-008'));

  // Telemetry remediation must explain ring buffer + pulse payload limits, never blind MsgSendPulse swap
  const telemFinding = robotics.findings.find((f) => f.ruleId === 'TG-IPC-006')!;
  assert.match(telemFinding.remediation, /8-bit code \+ 32-bit value/i);
  assert.match(telemFinding.remediation, /ring buffer/i);

  // Deduplication + exact counter parity
  const keys = robotics.findings.map((f) => `${f.ruleId}:${f.line ?? 0}:${f.evidence}`);
  assert.equal(new Set(keys).size, keys.length, 'No duplicate diagnostic findings permitted');
  assert.equal(
    robotics.counts.critical + robotics.counts.warning + robotics.counts.info,
    robotics.counts.total
  );
  assert.equal(robotics.counts.total, robotics.findings.length);

  // Before/After diff mathematical consistency & re-analysis of remediated C/C++
  const before = robotics.remediationDiff
    .filter((d) => d.type === 'context' || d.type === 'removed')
    .map((d) => d.content)
    .join('\n');
  const after = robotics.remediationDiff
    .filter((d) => d.type === 'context' || d.type === 'added')
    .map((d) => d.content)
    .join('\n');
  assert.equal(before, IPC_PRESETS[0].code);
  assert.equal(after, robotics.remediatedCode);

  const reanalyzed = analyzeIpcCode(robotics.remediatedCode);
  assert.equal(
    reanalyzed.counts.critical,
    0,
    'Remediated Robotics IPC code must resolve all CRITICAL findings'
  );
});

test('15. Bounded vs unbounded MsgSend (one-shot TimerTimeout + SEND-blocked vs REPLY-blocked distinction)', () => {
  const multiSendCode = `
#include <sys/neutrino.h>
static int g_chid = -1;
void* srv(void* a) {
    struct sched_param sp = { .sched_priority = 100 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    g_chid = ChannelCreate(0);
    while (1) {
        int rcvid = MsgReceive(g_chid, &m, sizeof(m), NULL);
        if (rcvid == -1) continue;
        if (rcvid == 0) continue;
        MsgReply(rcvid, EOK, NULL, 0);
    }
}
void* cli(void* a) {
    struct sched_param sp = { .sched_priority = 200 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    int c1 = ConnectAttach(0, 0, g_chid, _NTO_SIDE_CHANNEL, 0);
    uint64_t ns = 1000000ULL;
    // Protects ONLY the first MsgSend (one-shot), and only SEND-blocked phase!
    TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND, NULL, &ns, NULL);
    MsgSend(c1, &req, sizeof(req), &resp, sizeof(resp));
    // Second MsgSend is UNBOUNDED because TimerTimeout was consumed by the first MsgSend!
    MsgSend(c1, &req, sizeof(req), &resp, sizeof(resp));
}
`;
  const res = analyzeIpcCode(multiSendCode);
  const partial = res.findings.filter((f) => f.ruleId === 'TG-IPC-001B');
  const unbounded = res.findings.filter((f) => f.ruleId === 'TG-IPC-001');
  assert.equal(partial.length, 1, 'First MsgSend with _NTO_TIMEOUT_SEND only must trigger TG-IPC-001B');
  assert.match(partial[0].evidence, /REPLY-blocked phase remains unbounded/i);
  assert.equal(unbounded.length, 1, 'Second MsgSend must trigger TG-IPC-001 due to one-shot consumption');
  assert.match(unbounded[0].implication, /SEND-blocked.*REPLY-blocked/i);
});

test('16. _NTO_CHF_FIXED_PRIORITY disables native PI and remediates cleanly', () => {
  const fixedRes = analyzeIpcCode(IPC_PRESETS[1].code);
  const busSrv = fixedRes.threads.find((t) => t.id === 'bus_server');
  assert.ok(busSrv);
  assert.equal(
    busSrv.effectivePriority,
    busSrv.basePriority,
    '_NTO_CHF_FIXED_PRIORITY must prevent priority inheritance elevation'
  );
  assert.ok(fixedRes.findings.some((f) => f.ruleId === 'TG-IPC-004'));
  assert.equal(fixedRes.edges.every((e) => e.inheritsPriority === false), true);

  const reanalyzed = analyzeIpcCode(fixedRes.remediatedCode);
  const fixedSrv = reanalyzed.threads.find((t) => t.id === 'bus_server')!;
  assert.equal(fixedSrv.effectivePriority, 240, 'Remediated channel must restore PI from Actuator_Loop (240)');
  assert.equal(reanalyzed.counts.critical, 0);
});

test('17. Per-mutex pthread_mutexattr_setprotocol validation and condition-variable risk detection', () => {
  const mixedMutexCode = `
#include <sys/neutrino.h>
#include <pthread.h>
static pthread_mutex_t g_good_mtx;
static pthread_mutex_t g_bad_mtx;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_chid = -1;

void init_locks(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&g_good_mtx, &attr);
    pthread_mutex_init(&g_bad_mtx, NULL); // Missing PI attr!
}

void* server_loop(void* a) {
    struct sched_param sp = { .sched_priority = 190 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    g_chid = ChannelCreate(0);
    while (1) {
        int rcvid = MsgReceive(g_chid, &m, sizeof(m), NULL);
        if (rcvid == -1) continue;
        if (rcvid == 0) continue;
        pthread_mutex_lock(&g_good_mtx);
        pthread_mutex_lock(&g_bad_mtx);
        pthread_cond_wait(&g_cv, &g_good_mtx);
        pthread_mutex_unlock(&g_bad_mtx);
        pthread_mutex_unlock(&g_good_mtx);
        MsgReply(rcvid, EOK, NULL, 0);
    }
}
`;
  const res = analyzeIpcCode(mixedMutexCode);
  const mutexFindings = res.findings.filter((f) => f.ruleId === 'TG-IPC-002');
  assert.equal(mutexFindings.length, 1, 'Only g_bad_mtx should fail PTHREAD_PRIO_INHERIT check');
  assert.match(mutexFindings[0].title, /g_bad_mtx/);
  assert.ok(
    res.findings.some((f) => f.ruleId === 'TG-IPC-007' && f.severity === 'CRITICAL'),
    'pthread_cond_wait inside MsgReceive server must emit CRITICAL TG-IPC-007'
  );
});

test('18. MsgReceive pulse/error validation, missing MsgReply detection, and clean IPC preset verification', () => {
  const missingReplyCode = `
#include <sys/neutrino.h>
static int g_chid = -1;
void* broken_srv(void* a) {
    struct sched_param sp = { .sched_priority = 160 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    g_chid = ChannelCreate(0);
    while (1) {
        int id = MsgReceive(g_chid, &buf, sizeof(buf), NULL);
        process_msg(&buf);
    }
}
`;
  const brokenRes = analyzeIpcCode(missingReplyCode);
  assert.ok(brokenRes.findings.some((f) => f.ruleId === 'TG-IPC-003'), 'Must flag missing id == -1 and id == 0');
  assert.ok(brokenRes.findings.some((f) => f.ruleId === 'TG-IPC-003B'), 'Must flag completely missing MsgReply/MsgError');

  const fixedBroken = analyzeIpcCode(brokenRes.remediatedCode);
  assert.equal(fixedBroken.counts.critical, 0, 'Remediated server must have 0 critical missing-reply hazards');
  assert.equal(fixedBroken.counts.warning, 0, 'Remediated server must handle id == -1 and id == 0');

  // Clean bounded IPC preset must have 0 findings across all severities
  const cleanRes = analyzeIpcCode(IPC_PRESETS[2].code);
  assert.equal(cleanRes.counts.total, 0, 'Hardened Bounded-Timeout QNX IPC preset must have 0 findings');
  assert.equal(cleanRes.remediationSummary.length, 0);
});

test('19. Trace empty, comment-only, and single-event inputs handle percentiles and jitter honestly', () => {
  const emptyRes = analyzeTraceLogs('', 2.0);
  assert.equal(emptyRes.detectedFormat, 'empty');
  assert.equal(emptyRes.metrics.sampleCount, 0);
  assert.equal(emptyRes.metrics.p50Us, 0);
  assert.equal(emptyRes.metrics.p95Us, 0);
  assert.equal(emptyRes.metrics.p99Us, 0);
  assert.equal(emptyRes.metrics.jitterUs, 0);
  assert.equal(emptyRes.counts.critical, 0);
  assert.equal(emptyRes.counts.warning, 0);
  assert.equal(emptyRes.counts.info, 1);
  assert.equal(emptyRes.findings[0].ruleId, 'TG-TRC-000');

  const commentOnly = analyzeTraceLogs('# only a comment\n   # another comment\n', 2.0);
  assert.equal(commentOnly.detectedFormat, 'empty');
  assert.equal(commentOnly.metrics.sampleCount, 0);

  const singleNominal = analyzeTraceLogs(
    '0.001000s [CPU0] COMM motion_ctrl_rt/1 prio=220 state=RUNNING lat=450us target=sensor_fusion',
    2.0
  );
  assert.equal(singleNominal.metrics.sampleCount, 1);
  assert.equal(singleNominal.metrics.p50Us, 450);
  assert.equal(singleNominal.metrics.p95Us, 450);
  assert.equal(singleNominal.metrics.p99Us, 450);
  assert.equal(singleNominal.metrics.jitterUs, 0);
  assert.equal(singleNominal.metrics.peakToPeakJitterUs, 0);
  assert.equal(singleNominal.metrics.sequentialJitterUs, 0);
  assert.equal(singleNominal.counts.total, 0);

  const singleMiss = analyzeTraceLogs(
    '0.001000s [CPU0] COMM motion_ctrl_rt/1 prio=220 state=RUNNING lat=3200us target=sensor_fusion',
    2.0
  );
  assert.equal(singleMiss.metrics.deadlineMissCount, 1);
  assert.equal(singleMiss.metrics.isolatedSpikeCount, 1);
  assert.equal(singleMiss.metrics.sustainedBurstCount, 0);
  assert.ok(singleMiss.findings.some((f) => f.ruleId === 'TG-TRC-005'));
});

test('20. Nearest-Rank P50/P95/P99 and jitter validation on odd, even, and known 100-sample datasets', () => {
  // Even N=4: [100, 200, 300, 400] -> P50=200 (idx 1), P95=400 (idx 3), P99=400 (idx 3)
  const evenLog = [100, 400, 200, 300]
    .map((lat, idx) => `0.00${idx + 1}000s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=${lat}us`)
    .join('\n');
  const evenRes = analyzeTraceLogs(evenLog, 2.0);
  assert.equal(evenRes.metrics.sampleCount, 4);
  assert.equal(evenRes.metrics.p50Us, 200);
  assert.equal(evenRes.metrics.p95Us, 400);
  assert.equal(evenRes.metrics.p99Us, 400);
  assert.equal(evenRes.metrics.jitterUs, 200);
  assert.equal(evenRes.metrics.peakToPeakJitterUs, 300);
  assert.match(evenRes.metrics.percentileMethod, /Nearest-Rank/i);
  assert.match(evenRes.metrics.jitterDefinition, /P99 - P50/);

  // Odd N=5: [100, 200, 300, 400, 500] -> P50=300 (idx 2), P95=500, P99=500
  const oddLog = [500, 100, 400, 200, 300]
    .map((lat, idx) => `0.00${idx + 1}000s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=${lat}us`)
    .join('\n');
  const oddRes = analyzeTraceLogs(oddLog, 2.0);
  assert.equal(oddRes.metrics.sampleCount, 5);
  assert.equal(oddRes.metrics.p50Us, 300);
  assert.equal(oddRes.metrics.p95Us, 500);
  assert.equal(oddRes.metrics.p99Us, 500);
  assert.equal(oddRes.metrics.jitterUs, 200);

  // Known N=100 dataset: 10, 20, ..., 1000 us -> P50=500, P95=950, P99=990, Jitter=490, PeakToPeak=990
  const lines100 = Array.from({ length: 100 }, (_, i) => {
    const lat = (i + 1) * 10;
    const tsSec = ((i + 1) * 0.001).toFixed(6);
    return `${tsSec}s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=${lat}us`;
  }).join('\n');
  const res100 = analyzeTraceLogs(lines100, 2.0);
  assert.equal(res100.metrics.sampleCount, 100);
  assert.equal(res100.metrics.p50Us, 500);
  assert.equal(res100.metrics.p95Us, 950);
  assert.equal(res100.metrics.p99Us, 990);
  assert.equal(res100.metrics.minUs, 10);
  assert.equal(res100.metrics.maxUs, 1000);
  assert.equal(res100.metrics.meanUs, 505);
  assert.equal(res100.metrics.jitterUs, 490);
  assert.equal(res100.metrics.peakToPeakJitterUs, 990);
  assert.equal(res100.metrics.sequentialJitterUs, 10);
});

test('21. Isolated latency spike vs sustained deadline-miss burst distinction', () => {
  const isolatedLog = `
0.001000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=180us
0.002000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=2650us
0.003000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=190us
0.004000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=175us
`;
  const isoRes = analyzeTraceLogs(isolatedLog, 2.0);
  assert.equal(isoRes.metrics.deadlineMissCount, 1);
  assert.equal(isoRes.metrics.isolatedSpikeCount, 1);
  assert.equal(isoRes.metrics.sustainedBurstCount, 0);
  assert.ok(isoRes.findings.some((f) => f.ruleId === 'TG-TRC-005'));
  assert.equal(isoRes.findings.some((f) => f.ruleId === 'TG-TRC-004'), false);

  const sustainedLog = `
0.001000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=180us
0.002000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=2500us
0.003000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=3100us
0.004000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=2800us
0.005000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=190us
`;
  const burRes = analyzeTraceLogs(sustainedLog, 2.0);
  assert.equal(burRes.metrics.deadlineMissCount, 3);
  assert.equal(burRes.metrics.sustainedBurstCount, 1);
  assert.equal(burRes.metrics.isolatedSpikeCount, 0);
  assert.ok(burRes.findings.some((f) => f.ruleId === 'TG-TRC-004' && f.severity === 'CRITICAL'));
  assert.equal(burRes.findings.some((f) => f.ruleId === 'TG-TRC-005'), false);
  assert.ok(burRes.remediationExamples.length >= 1);
});

test('22. Out-of-order timestamps, duplicate timestamps, missing timestamps, and missing-event gaps', () => {
  const messyTimestamps = `
0.001000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=180us
0.005000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=190us
0.003000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=200us
0.005000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=210us
[CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=220us
0.006000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=195us
0.007000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=185us
0.020000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=205us
0.021000s [CPU0] TRACE EVENTS_DROPPED count=3
`;
  const res = analyzeTraceLogs(messyTimestamps, 2.0);
  assert.equal(res.metrics.outOfOrderCount, 1, '0.003000s after 0.005000s must flag out-of-order');
  assert.equal(res.metrics.duplicateTimestampCount, 1, 'Repeated 0.005000s must flag duplicate');
  assert.equal(res.metrics.missingTimestampCount, 1, 'Line without leading ts must flag missing timestamp');
  assert.ok(res.metrics.missingEventGapCount >= 2, 'Should flag both 13ms cadence gap and EVENTS_DROPPED marker');

  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-007'));
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-007B'));
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-008'));
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-009'));

  // Normalization diff mathematically reconstructs before and after without inventing latencies
  const before = res.normalizationDiff
    .filter((d) => d.type === 'context' || d.type === 'removed')
    .map((d) => d.content)
    .join('\n');
  const after = res.normalizationDiff
    .filter((d) => d.type === 'context' || d.type === 'added')
    .map((d) => d.content)
    .join('\n');
  assert.equal(before, messyTimestamps);
  assert.equal(after, res.normalizedLogs);
  assert.ok(res.normalizedLogs.includes('[TIMEGUARD-MISSING-TS'));
});

test('23. Malformed records, mixed/missing units, unsupported .kev binary, and counter parity', () => {
  const mixedAndMalformed = `
1.000ms [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=0.25ms
2000us [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=250us
3000000ns [CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=200000ns
0.004000s [CPU0] COMM ctrl/1 prio=999 state=RUNNING lat=200us
0.005000s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=1500
0.006000s [CPU0] COMM ctrl/1 prio=200 state=BOGUS_STATE lat=200us
TOTALLY_CORRUPT_LOG_RECORD
`;
  const res = analyzeTraceLogs(mixedAndMalformed, 2.0);
  // Only the 3 valid lines (250us, 250us, 200us) should enter latency statistics!
  assert.equal(res.metrics.sampleCount, 3, 'Malformed/incomplete lines must not inject 0us into percentile pool');
  assert.equal(res.metrics.minUs, 200);
  assert.equal(res.metrics.maxUs, 250);
  assert.ok(res.metrics.malformedCount >= 4);
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-006'), 'Mixed units must trigger TG-TRC-006');
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-006B'), 'Unitless lat=1500 must trigger TG-TRC-006B');
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-011'), 'Invalid prio/state/corrupt record must trigger TG-TRC-011');

  // Exact counter parity & zero duplicate finding IDs/rules
  assert.equal(
    res.counts.critical + res.counts.warning + res.counts.info,
    res.findings.length
  );
  assert.equal(res.counts.total, res.findings.length);

  // Native binary .kev stream detection (does not fabricate metrics)
  const kevStream = 'QNX_KER\u0000\u0001\uFFFDbinary_trace_payload';
  const kevRes = analyzeTraceLogs(kevStream, 2.0);
  assert.equal(kevRes.detectedFormat, 'native_kev_binary');
  assert.equal(kevRes.metrics.sampleCount, 0);
  assert.ok(kevRes.findings.some((f) => f.ruleId === 'TG-TRC-010' && f.severity === 'CRITICAL'));
  assert.match(kevRes.findings[0].remediation, /traceprinter/i);
});

test('24. Different deadline configurations and clean trace diff invariance', () => {
  const trace = TRACE_PRESETS[2].logs; // Max lat = 380us
  const strictRes = analyzeTraceLogs(trace, 0.25); // 250us budget -> 380us misses deadline
  assert.ok(strictRes.metrics.deadlineMissCount >= 1);
  assert.ok(strictRes.findings.some((f) => f.ruleId === 'TG-TRC-003'));

  const relaxedRes = analyzeTraceLogs(trace, 2.0); // 2000us budget -> 0 misses, 0 findings
  assert.equal(relaxedRes.metrics.deadlineMissCount, 0);
  assert.equal(relaxedRes.counts.total, 0);
  assert.equal(relaxedRes.normalizedLogs, trace, 'Already-canonical clean trace must remain unchanged');
  assert.equal(relaxedRes.normalizationSummary.length, 0);

  // Invalid negative deadline configuration must be flagged honestly
  const invalidDl = analyzeTraceLogs(trace, -1);
  assert.ok(invalidDl.findings.some((f) => f.ruleId === 'TG-TRC-012'));
});

test('25. Toolchain aarch64le and x86_64 target configurations, host vs target compiler separation, and unverified labeling', () => {
  const arm = analyzeToolchainBundle({
    arch: 'aarch64le',
    projectName: 'lidar_fusion_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
  });
  assert.equal(arm.isSupportedArch, true);
  assert.equal(arm.counts.critical, 0);
  assert.equal(arm.counts.warning, 0);
  assert.ok(arm.artifacts.makefile.content.includes('HOST_CC := cc'));
  assert.ok(arm.artifacts.makefile.content.includes('CC      := qcc -Vgcc_ntoaarch64le'));
  assert.ok(arm.artifacts.makefile.content.includes('STRIP   := ntoaarch64-strip'));
  assert.ok(arm.artifacts.makefile.content.includes('AR      := ntoaarch64-ar'));
  assert.ok(arm.artifacts.makefile.content.includes('-march=armv8-a'));
  assert.ok(arm.artifacts.makefile.content.includes('UNVERIFIED TEMPLATE'));
  assert.ok(arm.artifacts.build.content.includes('startup-gic-v3'));
  assert.ok(arm.artifacts.qemu.content.includes('qemu-system-aarch64'));
  assert.ok(arm.artifacts.qemu.content.includes('UNVERIFIED QEMU Launch Template'));

  const x86 = analyzeToolchainBundle({
    arch: 'x86_64',
    projectName: 'pump_ctrl',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
  });
  assert.equal(x86.isSupportedArch, true);
  assert.ok(x86.artifacts.makefile.content.includes('CC      := qcc -Vgcc_ntox86_64'));
  assert.ok(x86.artifacts.makefile.content.includes('STRIP   := ntox86_64-strip'));
  assert.ok(x86.artifacts.makefile.content.includes('AR      := ntox86_64-ar'));
  assert.ok(x86.artifacts.build.content.includes('startup-x86'));
  assert.ok(x86.artifacts.qemu.content.includes('qemu-system-x86_64'));
  assert.ok(x86.artifacts.qemu.content.includes('-machine q35'));
});

test('26. Invalid architecture, empty project name, missing sources, and missing libraries', () => {
  const badArch = analyzeToolchainBundle({
    arch: 'armv7le',
    projectName: '',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: false,
    sourceFiles: [],
    libraries: [],
    protectExistingOutputs: false,
  });
  assert.equal(badArch.isSupportedArch, false);
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-001' && f.severity === 'CRITICAL'));
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-001B' && f.severity === 'CRITICAL'));
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-002' && f.severity === 'CRITICAL'));
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-003' && f.severity === 'WARNING'));
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-003B' && f.severity === 'WARNING'));
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-006' && f.severity === 'WARNING'));
  assert.ok(badArch.findings.some((f) => f.ruleId === 'TG-TCN-007' && f.severity === 'WARNING'));
  assert.match(badArch.artifacts.makefile.content, /ERROR: Unsupported QNX SDP 8\.0 target architecture/);
  assert.match(badArch.artifacts.qemu.content, /ERROR: Unsupported architecture/);

  // Counter parity & zero duplicate finding rules
  const keys = badArch.findings.map((f) => `${f.ruleId}:${f.title}`);
  assert.equal(new Set(keys).size, keys.length);
  assert.equal(
    badArch.counts.critical + badArch.counts.warning + badArch.counts.info,
    badArch.findings.length
  );
  assert.equal(badArch.counts.total, badArch.findings.length);
});

test('27. Shared, static, and mixed linking modes + Makefile dependency/ELF preservation & overwrite guards', () => {
  const sharedMk = generateMakefile({
    arch: 'aarch64le',
    projectName: 'nav_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    linkMode: 'shared',
  });
  assert.ok(sharedMk.includes('-MMD -MP'));
  assert.ok(sharedMk.includes('-include $(DEPS)'));
  assert.ok(sharedMk.includes('check-sources:'));
  assert.ok(sharedMk.includes('shared-lib:'));
  assert.ok(sharedMk.includes('static-lib:'));
  assert.ok(sharedMk.includes('TARGET_STRIPPED'));
  assert.ok(sharedMk.includes('Refusing to overwrite existing'));
  assert.ok(sharedMk.includes('CONFIRM_CLEAN'));
  assert.ok(sharedMk.includes('clean-preview:'));

  const staticBundle = analyzeToolchainBundle({
    arch: 'aarch64le',
    projectName: 'nav_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    linkMode: 'static',
  });
  assert.ok(staticBundle.artifacts.makefile.content.includes('-Wl,-Bstatic'));
  assert.ok(staticBundle.findings.some((f) => f.ruleId === 'TG-TCN-003C' && f.severity === 'INFO'));

  const mixedMk = generateMakefile({
    arch: 'x86_64',
    projectName: 'nav_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    linkMode: 'mixed',
  });
  assert.ok(mixedMk.includes('lib$(TARGET)_core.a'));
  assert.ok(mixedMk.includes('-Wl,-Bstatic -L"$(BUILD_DIR)" -l$(TARGET)_core -Wl,-Bdynamic'));
});

test('28. IFS buildfile, secpol source vs binary, QEMU, and bundle relative-path consistency', () => {
  const bundle = analyzeToolchainBundle({
    arch: 'aarch64le',
    projectName: 'sensor_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
  });

  // Ensure broken doubled `mkifs -r $(BUILD_DIR)` is NOT emitted alongside `build/aarch64le/...`
  assert.doesNotMatch(bundle.artifacts.makefile.content, /\$\(MKIFS\)\s+-v\s+-r\s+\$\(BUILD_DIR\)/);
  assert.ok(bundle.artifacts.makefile.content.includes('export MKIFS_PATH :='));
  assert.ok(bundle.artifacts.makefile.content.includes('$(MKIFS) -v "$(BUILDFILE)" "$(IFS_BIN)"'));

  // Cross-artifact exact path consistency
  assert.ok(bundle.artifacts.build.content.includes(bundle.bundlePaths.targetBinary));
  assert.ok(bundle.artifacts.build.content.includes(bundle.bundlePaths.secpolBinary));
  assert.ok(bundle.artifacts.secpol.content.includes(bundle.bundlePaths.secpolSource));
  assert.ok(bundle.artifacts.secpol.content.includes(bundle.bundlePaths.secpolBinary));
  assert.ok(bundle.artifacts.qemu.content.includes(bundle.bundlePaths.ifsImage));
  assert.ok(bundle.artifacts.qemu.content.includes('if [ ! -f "$IFS_IMAGE" ]'));
  assert.equal(
    bundle.findings.some((f) => f.ruleId === 'TG-TCN-009'),
    false,
    'Consistent bundle must have zero TG-TCN-009 mismatch findings'
  );

  // Build paths with spaces are properly quoted in buildfile, secpolcompile, and QEMU script
  const spacedSecpol = generateSecpolSnippet({
    arch: 'aarch64le',
    projectName: 'sensor_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    buildRoot: 'out dir/with spaces',
  });
  assert.ok(spacedSecpol.includes('"out dir/with spaces/aarch64le/secpol.bin"'));

  const spacedQemu = generateQemuCommand({
    arch: 'x86_64',
    projectName: 'sensor_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    buildRoot: 'out dir/with spaces',
  });
  assert.ok(spacedQemu.includes('"out dir/with spaces/x86_64/ifs-x86_64.bin"'));
});

test('29. Python CLI bundle executes cleanly with spaces in paths, --out overwrite protection, and error handling', () => {
  const pyCode = generatePythonCliBundle();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx pulse cli test '));
  try {
    const cliPath = path.join(tmpDir, 'qnx_pulse_cli.py');
    const buildPath = path.join(tmpDir, 'my robotics.build');
    const ipcPath = path.join(tmpDir, 'my ipc.c');
    const tracePath = path.join(tmpDir, 'my trace.log');
    const outJson = path.join(tmpDir, 'out report.json');

    fs.writeFileSync(cliPath, pyCode, 'utf-8');
    fs.writeFileSync(buildPath, IFS_PRESETS[0].content, 'utf-8');
    fs.writeFileSync(ipcPath, IPC_PRESETS[0].code, 'utf-8');
    fs.writeFileSync(tracePath, TRACE_PRESETS[2].logs, 'utf-8');

    // 1. Verify Python syntax & CLI trace command on path with spaces
    const trcRun = spawnSync('python3', [cliPath, 'trace', tracePath, '--deadline-ms', '2.0', '--json', '--out', outJson], {
      encoding: 'utf-8',
    });
    assert.equal(trcRun.status, 0, `Trace CLI failed: ${trcRun.stderr}`);
    const parsedTrace = JSON.parse(fs.readFileSync(outJson, 'utf-8'));
    assert.equal(parsedTrace.samples, 12);
    assert.equal(parsedTrace.p99_us, 380);
    assert.equal(parsedTrace.jitter_us, 208);
    assert.equal(parsedTrace.percentile_method, 'nearest_rank');
    assert.equal(parsedTrace.passed, true);

    // 2. Existing output file protection without --force must refuse (exit 2)
    const noForce = spawnSync('python3', [cliPath, 'trace', tracePath, '--json', '--out', outJson], {
      encoding: 'utf-8',
    });
    assert.equal(noForce.status, 2);
    assert.match(noForce.stderr, /Refusing to overwrite/i);

    // 3. With --force it succeeds
    const withForce = spawnSync('python3', [cliPath, 'trace', tracePath, '--json', '--out', outJson, '--force'], {
      encoding: 'utf-8',
    });
    assert.equal(withForce.status, 0);

    // 4. IFS & IPC subcommands on paths with spaces return exit 1 when CRITICAL findings exist
    const ifsRun = spawnSync('python3', [cliPath, 'ifs', buildPath, '--json'], { encoding: 'utf-8' });
    assert.equal(ifsRun.status, 1);
    const ifsJson = JSON.parse(ifsRun.stdout);
    assert.ok(ifsJson.findings.some((f: { rule: string }) => f.rule === 'TG-IFS-002'));

    const ipcRun = spawnSync('python3', [cliPath, 'ipc', ipcPath, '--json'], { encoding: 'utf-8' });
    assert.equal(ipcRun.status, 1);
    const ipcJson = JSON.parse(ipcRun.stdout);
    assert.ok(ipcJson.findings.some((f: { rule: string }) => f.rule === 'TG-IPC-001'));

    // 5. Missing file & invalid deadline error handling (clean exit 2, no Python traceback)
    const missingFile = spawnSync('python3', [cliPath, 'ifs', path.join(tmpDir, 'does not exist.build')], {
      encoding: 'utf-8',
    });
    assert.equal(missingFile.status, 2);
    assert.match(missingFile.stderr, /does not exist/i);
    assert.doesNotMatch(missingFile.stderr, /Traceback/);

    const badDeadline = spawnSync('python3', [cliPath, 'trace', tracePath, '--deadline-ms', '-5'], {
      encoding: 'utf-8',
    });
    assert.equal(badDeadline.status, 2);
    assert.match(badDeadline.stderr, /positive finite number/i);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('30. All 5 built-in Codelab lessons pass TIMEGUARD validation with valid quizzes and workbench targets', () => {
  assert.equal(CODELAB_LESSONS.length, 5);
  const res = validateCodelabLessons(CODELAB_LESSONS);

  assert.equal(res.counts.critical, 0, `Unexpected Codelab criticals: ${JSON.stringify(res.findings)}`);
  assert.equal(res.counts.warning, 0, `Unexpected Codelab warnings: ${JSON.stringify(res.findings)}`);
  assert.equal(res.counts.total, 0);
  assert.equal(res.findings.length, 0);
  assert.equal(res.lessons.length, 5);

  const ids = new Set<string>();
  for (const lesson of CODELAB_LESSONS) {
    assert.ok(!ids.has(lesson.id), `Duplicate lesson id ${lesson.id}`);
    ids.add(lesson.id);

    assert.ok(lesson.checkOptions.length >= 2);
    assert.ok(lesson.correctOptionIdx >= 0 && lesson.correctOptionIdx < lesson.checkOptions.length);
    assert.ok(lesson.placeholdersAndAssumptions.length >= 2);

    const perLesson = res.lessons.find((v) => v.lessonId === lesson.id);
    assert.ok(perLesson, `Missing validation entry for ${lesson.id}`);
    assert.ok(perLesson.passedChecks.length >= 4, `${lesson.id} should record >= 4 passed checks`);
    assert.equal(perLesson.counts.total, 0);

    // Verify workbenchTarget preset IDs resolve against real module presets
    if (lesson.workbenchTarget.module === 'ifs') {
      assert.ok(IFS_PRESETS.some((p) => p.id === lesson.workbenchTarget.presetId));
    } else if (lesson.workbenchTarget.module === 'ipc') {
      assert.ok(IPC_PRESETS.some((p) => p.id === lesson.workbenchTarget.presetId));
    } else {
      assert.ok(TRACE_PRESETS.some((p) => p.id === lesson.workbenchTarget.presetId));
    }
  }
});

test('31. Codelab Lesson 01 (IFS) & Lesson 02 (secpol) technical accuracy and snippet cross-checks', () => {
  const ifsLesson = CODELAB_LESSONS[0];
  assert.equal(ifsLesson.topic, 'ifs');
  assert.ok(ifsLesson.codeSnippet.includes('.bootstrap'));
  assert.ok(ifsLesson.codeSnippet.includes('[+script] .script'));
  assert.ok(ifsLesson.codeSnippet.includes('waitfor /dev/slog2'));
  assert.ok(ifsLesson.codeSnippet.includes('if_up -p dwc0'));
  assert.ok(ifsLesson.codeSnippet.includes('if_up -l dwc0'));
  assert.ok(ifsLesson.codeSnippet.includes('if_up dwc0'));
  assert.doesNotMatch(ifsLesson.codeSnippet, /waitfor\s+\/dev\/socket/);
  assert.doesNotMatch(ifsLesson.codeSnippet, /\[\s*[+-]strip\b/i);
  assert.match(ifsLesson.explanation.join(' '), /continues booting/i);
  assert.match(ifsLesson.explanation.join(' '), /interface presence.*physical link state.*IP configuration/is);

  // Cross-check Lesson 01 IFS snippet with TIMEGUARD IFS analyzer
  const ifsCheck = analyzeIfsBuildfile(ifsLesson.codeSnippet);
  assert.equal(ifsCheck.counts.critical, 0);
  assert.equal(ifsCheck.hasWaitforSlog2, true);
  assert.equal(ifsCheck.findings.some((f) => f.ruleId === 'TG-IFS-006C'), false);
  assert.equal(ifsCheck.findings.some((f) => f.ruleId === 'TG-IFS-008'), false);

  const secpolLesson = CODELAB_LESSONS[1];
  assert.equal(secpolLesson.topic, 'secpol');
  assert.ok(secpolLesson.codeSnippet.includes('.secpol'));
  assert.ok(secpolLesson.codeSnippet.includes('secpolcompile'));
  assert.ok(secpolLesson.codeSnippet.includes('secpol.bin'));
  assert.match(secpolLesson.explanation.join(' '), /unverified/i);
});

test('32. Codelab Lesson 03 (IPC), Lesson 04 (Priority/Timeout), & Lesson 05 (Trace) QNX API accuracy', () => {
  const ipcLesson = CODELAB_LESSONS[2];
  assert.equal(ipcLesson.topic, 'ipc');
  for (const api of ['ChannelCreate(', 'ConnectAttach(', 'MsgSend(', 'MsgReceive(', 'MsgReply(', 'MsgError(']) {
    assert.ok(ipcLesson.codeSnippet.includes(api), `Missing ${api} in Lesson 03`);
  }
  assert.ok(ipcLesson.codeSnippet.includes('rcvid == -1'));
  assert.ok(ipcLesson.codeSnippet.includes('rcvid == 0'));
  assert.ok(ipcLesson.codeSnippet.includes('rcvid > 0'));
  assert.match(ipcLesson.explanation.join(' '), /SEND-blocked/i);
  assert.match(ipcLesson.explanation.join(' '), /REPLY-blocked/i);

  const prioLesson = CODELAB_LESSONS[3];
  assert.equal(prioLesson.topic, 'priority');
  assert.ok(prioLesson.codeSnippet.includes('PTHREAD_PRIO_INHERIT'));
  assert.ok(prioLesson.codeSnippet.includes('pthread_mutex_init('));
  assert.ok(prioLesson.codeSnippet.includes('_NTO_CHF_FIXED_PRIORITY'));
  assert.ok(prioLesson.codeSnippet.includes('_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY'));
  assert.match(prioLesson.explanation.join(' '), /one-shot/i);
  assert.match(prioLesson.explanation.join(' '), /NOT a measured target execution time/i);

  const traceLesson = CODELAB_LESSONS[4];
  assert.equal(traceLesson.topic, 'trace');
  assert.ok(traceLesson.codeSnippet.includes('REPLY-BLOCKED'));
  assert.ok(traceLesson.codeSnippet.includes('SEND-BLOCKED'));
  assert.match(traceLesson.explanation.join(' '), /\.kev/);
  assert.match(traceLesson.explanation.join(' '), /traceprinter/);
  assert.match(traceLesson.explanation.join(' '), /Nearest-Rank/i);

  // Cross-check Lesson 05 snippet lines parse cleanly with TIMEGUARD Trace Analyzer
  const traceCheck = analyzeTraceLogs(traceLesson.codeSnippet, 2.0);
  assert.equal(traceCheck.metrics.sampleCount, 4);
  assert.equal(traceCheck.metrics.malformedCount, 0);
  assert.equal(traceCheck.metrics.deadlineMissCount, 2);
  assert.equal(
    traceCheck.findings.some((f) => f.ruleId === 'TG-TRC-011'),
    false,
    'Lesson 05 trace snippet lines must parse cleanly without malformed-line findings'
  );
});

test('33. Codelab validator detects invalid, incomplete, unverified, and deprecated lesson snippets', () => {
  const brokenIfs = {
    ...CODELAB_LESSONS[0],
    objective: '',
    placeholdersAndAssumptions: [],
    correctOptionIdx: 99,
    codeSnippet: '[+strip] /proc/boot/app\nslogger2 &\nwaitfor /dev/socket 5',
  };
  const ifsRes = validateCodelabLesson(brokenIfs);
  assert.ok(ifsRes.findings.some((f) => f.ruleId === 'TG-LAB-000'));
  assert.ok(ifsRes.findings.some((f) => f.ruleId === 'TG-LAB-000B'));
  assert.ok(ifsRes.findings.some((f) => f.ruleId === 'TG-LAB-006'));
  assert.ok(ifsRes.findings.some((f) => f.ruleId === 'TG-LAB-001B'));
  assert.ok(ifsRes.findings.some((f) => f.ruleId === 'TG-LAB-001'));
  assert.ok(ifsRes.findings.some((f) => f.ruleId === 'TG-LAB-001C'));

  const brokenSecpol = {
    ...CODELAB_LESSONS[1],
    explanation: ['Always run secpol -p /etc/secpol.txt on target.'],
    codeSnippet: 'secpol -p /etc/secpol.txt',
  };
  assert.ok(validateCodelabLesson(brokenSecpol).findings.some((f) => f.ruleId === 'TG-LAB-002'));

  const brokenIpc = {
    ...CODELAB_LESSONS[2],
    explanation: ['Call MsgSend and MsgReply.'],
    codeSnippet: 'int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);\nMsgReply(rcvid, EOK, &resp, sizeof(resp));',
  };
  const ipcRes = validateCodelabLesson(brokenIpc);
  assert.ok(ipcRes.findings.some((f) => f.ruleId === 'TG-LAB-003'));
  assert.ok(ipcRes.findings.some((f) => f.ruleId === 'TG-LAB-003B'));

  const brokenPrio = {
    ...CODELAB_LESSONS[3],
    explanation: ['TimerTimeout guarantees 1.5ms measured WCET on target.'],
    codeSnippet: 'TimerTimeout(CLOCK_MONOTONIC, 0, NULL, &ns, NULL);\nMsgSend(coid, &req, sizeof(req), &resp, sizeof(resp));',
  };
  const prioRes = validateCodelabLesson(brokenPrio);
  assert.ok(prioRes.findings.some((f) => f.ruleId === 'TG-LAB-004'));
  assert.ok(prioRes.findings.some((f) => f.ruleId === 'TG-LAB-004B'));

  const brokenTrace = {
    ...CODELAB_LESSONS[4],
    objective: 'Check average latency.',
    explanation: ['Mean latency looks fine across logs.'],
    codeSnippet: 'mean_latency=200us',
    checkQuestion: 'Does mean latency suffice?',
    checkOptions: ['Yes', 'No'],
    checkFeedback: 'Review metrics.',
  };
  assert.ok(validateCodelabLesson(brokenTrace).findings.some((f) => f.ruleId === 'TG-LAB-005'));
});

test('34. Codelab duplicate ID detection, finding deduplication, and diagnostic counter parity', () => {
  const dupBundle = validateCodelabLessons([
    CODELAB_LESSONS[0],
    {
      ...CODELAB_LESSONS[0],
      codeSnippet: '[+strip]\nwaitfor /dev/socket 5',
    },
    CODELAB_LESSONS[2],
  ]);

  assert.ok(dupBundle.findings.some((f) => f.ruleId === 'TG-LAB-DUP' && f.severity === 'CRITICAL'));
  const keys = dupBundle.findings.map((f) => `${f.ruleId}:${f.id}:${f.title}`);
  assert.equal(new Set(keys).size, keys.length, 'Codelab findings must never contain duplicates');
  assert.equal(
    dupBundle.counts.critical + dupBundle.counts.warning + dupBundle.counts.info,
    dupBundle.findings.length
  );
  assert.equal(dupBundle.counts.total, dupBundle.findings.length);
});

test('35. QNX if_up (-p presence, -l physical link, if_up availability/IP) accuracy across IFS, Codelab, and Python CLI', () => {
  // Presence-only (if_up -p without -l or if_up <iface>) must trigger TG-IFS-006C warning
  const presenceOnlyBuild = `
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp -mr
}
[+script] .script = {
    io-sock -d dwc_eqos &
    if_up -p dwc0
    telemetry_gw &
}
libc.so
`;
  const presenceRes = analyzeIfsBuildfile(presenceOnlyBuild);
  assert.ok(presenceRes.findings.some((f) => f.ruleId === 'TG-IFS-006C' && f.severity === 'WARNING'));

  // Full sequence (-p, ifconfig, -l, if_up <iface>) must have 0 TG-IFS-006* findings
  const fullIfUpBuild = `
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp -mr
}
[+script] .script = {
    io-sock -d dwc_eqos &
    if_up -p dwc0
    ifconfig dwc0 192.168.10.20/24 up
    if_up -l dwc0
    if_up dwc0
    telemetry_gw &
}
libc.so
`;
  const fullRes = analyzeIfsBuildfile(fullIfUpBuild);
  assert.equal(fullRes.findings.some((f) => f.ruleId.startsWith('TG-IFS-006')), false);

  // Codelab validator rejects conflating if_up -p with link readiness
  const conflatedLesson = {
    ...CODELAB_LESSONS[0],
    explanation: ['if_up -p checks physical link state on the NIC.'],
  };
  assert.ok(validateCodelabLesson(conflatedLesson).findings.some((f) => f.ruleId === 'TG-LAB-001C'));

  // Python CLI audit_ifs also detects presence-only if_up -p
  const pyCode = generatePythonCliBundle();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-ifup-'));
  try {
    const cliPath = path.join(tmpDir, 'qnx_pulse_cli.py');
    const buildPath = path.join(tmpDir, 'presence.build');
    fs.writeFileSync(cliPath, pyCode, 'utf-8');
    fs.writeFileSync(buildPath, presenceOnlyBuild, 'utf-8');
    const run = spawnSync('python3', [cliPath, 'ifs', buildPath, '--json'], { encoding: 'utf-8' });
    assert.equal(run.status, 0);
    const parsed = JSON.parse(run.stdout);
    assert.ok(parsed.findings.some((f: { rule: string }) => f.rule === 'TG-IFS-006C'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('36. Cross-module integration: all 5 modules, presets, and Codelab Workbench links resolve consistently', () => {
  // Verify every IFS, IPC, and Trace preset analyzes cleanly with counter parity
  for (const preset of IFS_PRESETS) {
    const res = analyzeIfsBuildfile(preset.content);
    assert.equal(res.counts.total, res.findings.length);
  }
  for (const preset of IPC_PRESETS) {
    const res = analyzeIpcCode(preset.code);
    assert.equal(res.counts.total, res.findings.length);
  }
  for (const preset of TRACE_PRESETS) {
    const res = analyzeTraceLogs(preset.logs, preset.deadlineMs);
    assert.equal(res.counts.total, res.findings.length);
  }

  // Verify every Codelab lesson Workbench action points to an existing preset and produces expected diagnostics
  for (const lesson of CODELAB_LESSONS) {
    const t = lesson.workbenchTarget;
    if (t.module === 'ifs') {
      const p = IFS_PRESETS.find((x) => x.id === t.presetId);
      assert.ok(p, `Missing IFS preset ${t.presetId}`);
      const res = analyzeIfsBuildfile(p.content);
      assert.equal(res.counts.critical + res.counts.warning + res.counts.info, res.counts.total);
    } else if (t.module === 'ipc') {
      const p = IPC_PRESETS.find((x) => x.id === t.presetId);
      assert.ok(p, `Missing IPC preset ${t.presetId}`);
      const res = analyzeIpcCode(p.code);
      assert.equal(res.counts.critical + res.counts.warning + res.counts.info, res.counts.total);
    } else {
      const p = TRACE_PRESETS.find((x) => x.id === t.presetId);
      assert.ok(p, `Missing Trace preset ${t.presetId}`);
      const res = analyzeTraceLogs(p.logs, p.deadlineMs);
      assert.equal(res.counts.critical + res.counts.warning + res.counts.info, res.counts.total);
    }
  }
});

test('37. Global TIMEGUARD cross-module finding aggregation, ID uniqueness, counter parity, and offline advisor', () => {
  const ifsRes = analyzeIfsBuildfile(IFS_PRESETS[0].content);
  const ipcRes = analyzeIpcCode(IPC_PRESETS[0].code);
  const traceRes = analyzeTraceLogs(TRACE_PRESETS[0].logs, TRACE_PRESETS[0].deadlineMs);
  const toolchainRes = analyzeToolchainBundle({
    arch: 'aarch64le',
    projectName: 'lidar_fusion_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
  });
  const codelabRes = validateCodelabLessons(CODELAB_LESSONS);

  const combined = aggregateCombinedFindings(
    ifsRes.findings,
    ipcRes.findings,
    traceRes.findings,
    toolchainRes.findings,
    codelabRes.findings
  );

  // Every finding ID across all 5 modules must be strictly unique
  const ids = combined.findings.map((f) => f.id);
  assert.equal(new Set(ids).size, ids.length, 'Combined diagnostic IDs across all 5 modules must be unique');

  // Exact mathematical consistency with combined findings array
  const crit = combined.findings.filter((f) => f.severity === 'CRITICAL').length;
  const warn = combined.findings.filter((f) => f.severity === 'WARNING').length;
  const info = combined.findings.filter((f) => f.severity === 'INFO').length;
  assert.equal(combined.counts.critical, crit);
  assert.equal(combined.counts.warning, warn);
  assert.equal(combined.counts.info, info);
  assert.equal(combined.counts.total, combined.findings.length);
  assert.equal(crit + warn + info, combined.counts.total);

  // Passing duplicate arrays must be deduplicated cleanly
  const dedupCheck = aggregateCombinedFindings(ifsRes.findings, ifsRes.findings);
  assert.equal(dedupCheck.counts.total, ifsRes.findings.length);

  // Offline advisor snapshot must consume all 5 modules without fabricating target execution claims
  const advice = buildOfflineDeterministicAdvice({
    activeFocus: 'ifs',
    ifsResult: ifsRes,
    ipcResult: ipcRes,
    traceResult: traceRes,
    toolchainResult: toolchainRes,
    codelabResult: codelabRes,
  });
  assert.equal(advice.mode, 'offline_fallback');
  assert.ok(advice.deterministicEvidence.length > 0);
  assert.doesNotMatch(advice.deterministicEvidence, /ISO 26262 certified|hardware verified/i);
});

test('38. Empty inputs across all modules never fabricate metrics, findings, or QNX target execution claims', () => {
  const emptyIfs = analyzeIfsBuildfile('');
  assert.equal(emptyIfs.totalEstimatedKiB, 0);
  assert.equal(emptyIfs.counts.total, 0);

  const emptyIpc = analyzeIpcCode('');
  assert.equal(emptyIpc.threads.length, 0);
  assert.equal(emptyIpc.edges.length, 0);
  assert.equal(emptyIpc.counts.total, 0);
  assert.equal(emptyIpc.remediatedCode, '');
  assert.equal(emptyIpc.remediationSummary.length, 0);

  const emptyTrace = analyzeTraceLogs('', 2.0);
  assert.equal(emptyTrace.metrics.sampleCount, 0);
  assert.equal(emptyTrace.metrics.p99Us, 0);
  assert.equal(emptyTrace.counts.critical, 0);
  assert.ok(emptyTrace.findings.some((f) => f.ruleId === 'TG-TRC-000' && f.severity === 'INFO'));

  const emptyToolchain = analyzeToolchainBundle({
    arch: 'invalid_arch',
    projectName: '',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    sourceFiles: [],
    libraries: [],
  });
  assert.equal(emptyToolchain.isSupportedArch, false);
  assert.ok(emptyToolchain.counts.critical >= 3);
  assert.equal(emptyToolchain.counts.total, emptyToolchain.findings.length);

  const emptyCodelab = validateCodelabLessons([]);
  assert.equal(emptyCodelab.lessons.length, 0);
  assert.equal(emptyCodelab.counts.total, 0);
});

test('39. Reversible before/after remediation & UNVERIFIED labeling across IFS, IPC, Trace, and Toolchain', () => {
  // IFS before/after diff reconstructs original & remediated identically
  const ifsRes = analyzeIfsBuildfile(IFS_PRESETS[0].content);
  assert.equal(
    ifsRes.remediationDiff.filter((d) => d.type === 'context' || d.type === 'removed').map((d) => d.content).join('\n'),
    IFS_PRESETS[0].content
  );
  assert.equal(
    ifsRes.remediationDiff.filter((d) => d.type === 'context' || d.type === 'added').map((d) => d.content).join('\n'),
    ifsRes.remediatedContent
  );

  // IPC before/after diff reconstructs original & remediated identically
  const ipcRes = analyzeIpcCode(IPC_PRESETS[0].code);
  assert.equal(
    ipcRes.remediationDiff.filter((d) => d.type === 'context' || d.type === 'removed').map((d) => d.content).join('\n'),
    IPC_PRESETS[0].code
  );
  assert.equal(
    ipcRes.remediationDiff.filter((d) => d.type === 'context' || d.type === 'added').map((d) => d.content).join('\n'),
    ipcRes.remediatedCode
  );

  // Toolchain outputs retain explicit UNVERIFIED / host-template labeling
  const bundle = analyzeToolchainBundle({
    arch: 'aarch64le',
    projectName: 'motion_node',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
  });
  assert.match(bundle.artifacts.makefile.content, /UNVERIFIED TEMPLATE/);
  assert.match(bundle.artifacts.build.content, /UNVERIFIED TEMPLATE/);
  assert.match(bundle.artifacts.secpol.content, /UNVERIFIED TEMPLATE/);
  assert.match(bundle.artifacts.qemu.content, /UNVERIFIED QEMU/);
});

test('40. Express server & shared Advisor core handle /api/health, malformed JSON, and missing GEMINI_API_KEY without leaking secrets', async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  delete process.env.GEMINI_API_KEY;
  try {
    const health = getHealthPayload();
    assert.equal(health.ok, true);
    assert.equal(health.geminiConfigured, false);
    assert.equal(typeof health.model, 'string');

    const missingKeyRes = await evaluateAdvisorRequest({
      question: 'Audit findings',
      activeFocus: 'ifs',
      summary: {},
    });
    assert.equal(missingKeyRes.status, 503);
    assert.ok('error' in missingKeyRes.body);
    assert.match(missingKeyRes.body.error, /not configured/i);

    const app = await createServerApp({ withVite: false });
    const server = await new Promise<import('node:http').Server>((resolve) => {
      const s = app.listen(0, '127.0.0.1', () => resolve(s));
    });
    try {
      const addr = server.address();
      assert.ok(addr && typeof addr !== 'string');
      const baseUrl = `http://127.0.0.1:${addr.port}`;

      const healthResp = await fetch(`${baseUrl}/api/health`);
      assert.equal(healthResp.status, 200);
      const healthJson = (await healthResp.json()) as { geminiConfigured: boolean; ok: boolean };
      assert.equal(healthJson.ok, true);
      assert.equal(healthJson.geminiConfigured, false);

      const badJsonResp = await fetch(`${baseUrl}/api/advisor`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{bad json',
      });
      assert.equal(badJsonResp.status, 400);
      const badJsonBody = (await badJsonResp.json()) as { error: string };
      assert.match(badJsonBody.error, /Invalid JSON/i);

      const advResp = await fetch(`${baseUrl}/api/advisor`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: 'Summarize', activeFocus: 'ifs', summary: {} }),
      });
      assert.equal(advResp.status, 503);
      const advBody = (await advResp.json()) as { error: string };
      assert.match(advBody.error, /GEMINI_API_KEY/);

      const notFoundApi = await fetch(`${baseUrl}/api/nonexistent`);
      assert.equal(notFoundApi.status, 404);
      const nfBody = (await notFoundApi.json()) as { error: string };
      assert.match(nfBody.error, /not found/i);
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve()))
      );
    }
  } finally {
    if (prevKey !== undefined) process.env.GEMINI_API_KEY = prevKey;
  }
});

test('41. Offline advisor deduplicates findings strictly and supports codelab focus with provenance', () => {
  const cleanIfs = analyzeIfsBuildfile(`
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp -mr
}
[+script] .script = {
    secpolpush /proc/boot/secpol.bin
    slogger2 -s 4096k &
    waitfor /dev/slog2 5
    [uid=110 gid=110 type=app_t] /proc/boot/app --slog2 &
}
libc.so
libslog2.so
libsecpol.so
[perms=0444] /proc/boot/secpol.bin = ./config/secpol.bin
`);
  const singleCritIpc = analyzeIpcCode(`
// Thread: Ctrl | prio=200 | SCHED_FIFO
void* ctrl(void* a) {
    MsgSend(coid, &req, sizeof(req), &resp, sizeof(resp));
    return NULL;
}
`);
  assert.equal(singleCritIpc.counts.total, 1);

  const ipcAdvice = buildOfflineDeterministicAdvice({
    activeFocus: 'ipc',
    activeSourceLabel: 'Custom Single-Fault IPC Buffer',
    question: 'What is wrong?',
    ifsResult: cleanIfs,
    ipcResult: singleCritIpc,
    traceResult: analyzeTraceLogs(TRACE_PRESETS[2].logs, TRACE_PRESETS[2].deadlineMs),
    toolchainResult: analyzeToolchainBundle({
      arch: 'aarch64le',
      projectName: 'app',
      kernelVariant: 'procnto-smp',
      secpolProfile: 'secpol-strict',
      enableHardening: true,
    }),
    codelabResult: validateCodelabLessons(CODELAB_LESSONS),
  });

  const occ = ipcAdvice.deterministicEvidence.match(/TG-IPC-001/g) ?? [];
  assert.equal(occ.length, 1, 'Single finding must NOT be repeated 3 times in offline advisor');
  assert.ok(ipcAdvice.deterministicEvidence.includes('[Provenance:'));
  assert.ok(ipcAdvice.deterministicEvidence.includes('Custom Single-Fault IPC Buffer'));

  const labAdvice = buildOfflineDeterministicAdvice({
    activeFocus: 'codelab',
    activeSourceLabel: 'Lesson 02: Security Policy',
    question: 'Verify Codelab status',
    ifsResult: cleanIfs,
    ipcResult: singleCritIpc,
    traceResult: analyzeTraceLogs(TRACE_PRESETS[2].logs, TRACE_PRESETS[2].deadlineMs),
    toolchainResult: analyzeToolchainBundle({
      arch: 'aarch64le',
      projectName: 'app',
      kernelVariant: 'procnto-smp',
      secpolProfile: 'secpol-strict',
      enableHardening: true,
    }),
    codelabResult: validateCodelabLessons(CODELAB_LESSONS),
  });
  assert.match(labAdvice.deterministicEvidence, /Active=CODELAB \(Lesson 02: Security Policy\)/);
  assert.ok(labAdvice.engineeringImplication.includes('[Heuristic / Unverified Caveats]'));
});

test('42. IFS premature waitfor /dev/slog2 ordering, inline comments, and secpolpush staging', () => {
  const prematureBuild = `
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    procnto-smp -mr
}
[+script] .script = {
    waitfor /dev/slog2 5 # premature waitfor before slogger2
    slogger2 -s 2048k & # start logger
    [uid=0 gid=0] lidar_fusion_node --slog2 &
}
libc.so
libslog2.so
`;
  const res = analyzeIfsBuildfile(prematureBuild);
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-IFS-002D' && f.severity === 'WARNING'));
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-IFS-002' && f.severity === 'CRITICAL'));
  assert.equal(res.hasWaitforSlog2, false, 'Premature waitfor before slogger2 must not satisfy hasWaitforSlog2');
  assert.match(res.remediatedContent, /secpolpush \/proc\/boot\/secpol\.bin/);
  assert.match(res.remediatedContent, /\[perms=0444\] \/proc\/boot\/secpol\.bin = \.\/config\/secpol\.bin/);
  assert.match(res.remediatedContent, /# TIMEGUARD: Removed premature waitfor \/dev\/slog2 before slogger2 startup/);

  const recheck = analyzeIfsBuildfile(res.remediatedContent);
  assert.equal(recheck.counts.critical, 0, `Remediated IFS should have 0 criticals, got: ${JSON.stringify(recheck.findings)}`);
  assert.equal(recheck.hasWaitforSlog2, true);
});

test('43. IPC remediation completeness: clears TG-IPC-008/009, uses pthread_once, and catches multi-line TG-IPC-003B', () => {
  // IPC_PRESETS[0] remediated code resolves both CRITICAL and TG-IPC-008 slow-I/O WARNING
  const preset0 = analyzeIpcCode(IPC_PRESETS[0].code);
  assert.ok(preset0.remediatedCode.includes('pthread_once(&tg_pi_once, timeguard_init_pi_mutexes)'));
  assert.ok(preset0.remediatedCounts);
  assert.equal(preset0.remediatedCounts.critical, 0);
  assert.equal(
    preset0.remediatedCounts.warning,
    0,
    `Expected 0 warnings after IPC_PRESETS[0] remediation, got: ${JSON.stringify(analyzeIpcCode(preset0.remediatedCode).findings)}`
  );

  // Bounded MsgSend without rc == -1 check triggers TG-IPC-009
  const uncheckedTimedCode = `
// Thread: Ctrl_Thread | prio=210 | SCHED_FIFO
void* ctrl_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 210 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    while (1) {
        uint64_t timeout_ns = 1000000ULL;
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL);
        MsgSend(sensor_coid, &req, sizeof(req), &resp, sizeof(resp));
    }
}
`;
  const uncheckedRes = analyzeIpcCode(uncheckedTimedCode);
  assert.ok(uncheckedRes.findings.some((f) => f.ruleId === 'TG-IPC-009' && f.severity === 'WARNING'));
  const rechecked = analyzeIpcCode(uncheckedRes.remediatedCode);
  assert.equal(rechecked.findings.some((f) => f.ruleId === 'TG-IPC-009'), false);

  // Multi-line early exit without MsgReply/MsgError triggers TG-IPC-003B
  const multilineEarlyExit = `
// Thread: Server_Thread | prio=150 | SCHED_FIFO
void* server_thread(void* arg) {
    int chid = ChannelCreate(0);
    while (1) {
        int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) continue;
        if (rcvid == 0) continue;
        if (!msg.valid) {
            log_bad_msg();
            continue;
        }
        MsgReply(rcvid, EOK, &resp, sizeof(resp));
    }
}
`;
  const earlyRes = analyzeIpcCode(multilineEarlyExit);
  assert.ok(earlyRes.findings.some((f) => f.ruleId === 'TG-IPC-003B' && f.severity === 'CRITICAL'));
});

test('44. Trace Analyzer separates SEND-BLOCKED vs REPLY-BLOCKED bursts, preserves distinct bursts, and keeps TRACE_PRESETS[0] exact', () => {
  // Regression check on TRACE_PRESETS[0]
  const p0 = analyzeTraceLogs(TRACE_PRESETS[0].logs, TRACE_PRESETS[0].deadlineMs);
  assert.equal(p0.metrics.p50Us, 240);
  assert.equal(p0.metrics.p95Us, 5940);
  assert.equal(p0.metrics.p99Us, 6410);
  assert.equal(p0.metrics.jitterUs, 6170);

  // Mixed SEND-BLOCKED + two separate REPLY-BLOCKED bursts in one log
  const mixedBursts = `
0.001000s [CPU0] COMM ctrl/1 prio=220 state=SEND-BLOCKED  lat=2500us target=srv_a
0.004000s [CPU0] COMM ctrl/1 prio=220 state=SEND-BLOCKED  lat=2600us target=srv_a
0.007000s [CPU0] COMM ctrl/1 prio=220 state=REPLY-BLOCKED lat=3100us target=srv_b
0.011000s [CPU0] COMM ctrl/1 prio=220 state=RUNNING       lat=150us  target=srv_b
0.012000s [CPU0] COMM ctrl/1 prio=220 state=REPLY-BLOCKED lat=3200us target=srv_b
0.016000s [CPU0] COMM ctrl/1 prio=220 state=REPLY-BLOCKED lat=3300us target=srv_b
`;
  const res = analyzeTraceLogs(mixedBursts, 2.0);
  assert.equal(res.metrics.sendBlockedCount, 2);
  assert.equal(res.metrics.replyBlockedCount, 3);
  assert.equal(res.bursts.length, 3, 'SEND-BLOCKED burst + two separate REPLY-BLOCKED bursts');
  assert.equal(res.bursts[0].state, 'SEND-BLOCKED');
  assert.equal(res.bursts[1].state, 'REPLY-BLOCKED');
  assert.equal(res.bursts[2].state, 'REPLY-BLOCKED');
  const trc001Findings = res.findings.filter((f) => f.ruleId === 'TG-TRC-001');
  assert.equal(trc001Findings.length, 3, 'All 3 distinct bursts must emit TG-TRC-001 findings');
  assert.match(trc001Findings[0].title, /SEND-BLOCKED/);
});

test('45. Toolchain Makefile executes GNU Make dry-run (-n) cleanly with vpath, obj-pic -fPIC, and duplicate basename checks', () => {
  const bundle = analyzeToolchainBundle({
    arch: 'aarch64le',
    projectName: 'fusion_app',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    sourceFiles: ['src/main.c', 'lib/ring_buffer.c'],
    libraries: ['secpol', 'slog2'],
    linkMode: 'mixed',
  });
  assert.ok(bundle.artifacts.build.content.includes('secpolpush /proc/boot/secpol.bin'));
  assert.ok(bundle.artifacts.makefile.content.includes('vpath %.c'));
  assert.ok(bundle.artifacts.makefile.content.includes('$(BUILD_DIR)/obj-pic/%.o'));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-make-dryrun-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'lib'), { recursive: true });
    fs.mkdirSync(path.join(tmpDir, 'secpol'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'Makefile'), bundle.artifacts.makefile.content, 'utf-8');
    fs.writeFileSync(path.join(tmpDir, bundle.artifacts.build.filename), bundle.artifacts.build.content, 'utf-8');
    fs.writeFileSync(path.join(tmpDir, bundle.bundlePaths.secpolSource), bundle.artifacts.secpol.content, 'utf-8');
    fs.writeFileSync(path.join(tmpDir, 'src/main.c'), 'int main(void) { return 0; }\n', 'utf-8');
    fs.writeFileSync(path.join(tmpDir, 'lib/ring_buffer.c'), 'int ring_init(void) { return 0; }\n', 'utf-8');

    const makeDry = spawnSync(
      'make',
      ['-n', 'all', 'shared-lib', 'static-lib', 'clean-preview'],
      {
        cwd: tmpDir,
        encoding: 'utf-8',
        env: { ...process.env, QNX_TARGET: '/tmp/qnx_target_mock', QNX_HOST: '/tmp/qnx_host_mock' },
      }
    );
    assert.equal(makeDry.status, 0, `GNU Make dry-run failed: ${makeDry.stderr}\n${makeDry.stdout}`);
    assert.match(makeDry.stdout, /-fPIC/);
    assert.match(makeDry.stdout, /obj-pic\/main\.o/);
    assert.match(makeDry.stdout, /obj-pic\/ring_buffer\.o/);
    assert.match(makeDry.stdout, /-l\$\(TARGET\)_core|-lfusion_app_core/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // Duplicate basename & non-.c checks
  const warnBundle = analyzeToolchainBundle({
    arch: 'x86_64',
    projectName: 'fusion_app',
    kernelVariant: 'procnto-smp',
    secpolProfile: 'secpol-strict',
    enableHardening: true,
    sourceFiles: ['src/util.c', 'lib/util.c', 'src/node.cpp'],
  });
  assert.ok(warnBundle.findings.some((f) => f.ruleId === 'TG-TCN-002B' && f.severity === 'WARNING'));
  assert.ok(warnBundle.findings.some((f) => f.ruleId === 'TG-TCN-002C' && f.severity === 'WARNING'));
});

test('46. Python CLI detects premature waitfor (TG-IFS-002D), legacy /dev/slog, and SEND-BLOCKED trace counts', () => {
  const pyCode = generatePythonCliBundle();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-py-audit-'));
  try {
    const cliPath = path.join(tmpDir, 'qnx_pulse_cli.py');
    const buildPath = path.join(tmpDir, 'premature.build');
    const tracePath = path.join(tmpDir, 'sendblocked.log');
    fs.writeFileSync(cliPath, pyCode, 'utf-8');
    fs.writeFileSync(
      buildPath,
      `
[+script] .script = {
    waitfor /dev/slog2 5
    waitfor /dev/slog 5
    slogger2 & # backgrounded logger
    lidar_node --slog2 &
}
libslog2.so
`,
      'utf-8'
    );
    fs.writeFileSync(
      tracePath,
      `0.001000s [CPU1] SLOG2 ui/1 prio=60 state=SEND-BLOCKED lat=900us target=slogger2\n`,
      'utf-8'
    );

    const ifsRun = spawnSync('python3', [cliPath, 'ifs', buildPath, '--json'], { encoding: 'utf-8' });
    assert.equal(ifsRun.status, 1);
    const ifsJson = JSON.parse(ifsRun.stdout);
    assert.ok(ifsJson.findings.some((f: { rule: string }) => f.rule === 'TG-IFS-002D'));
    assert.ok(ifsJson.findings.some((f: { rule: string }) => f.rule === 'TG-IFS-002B'));
    assert.ok(ifsJson.findings.some((f: { rule: string }) => f.rule === 'TG-IFS-002'));

    const trcRun = spawnSync('python3', [cliPath, 'trace', tracePath, '--json'], { encoding: 'utf-8' });
    assert.equal(trcRun.status, 1);
    const trcJson = JSON.parse(trcRun.stdout);
    assert.equal(trcJson.send_blocked, 1);
    assert.equal(trcJson.passed, false);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('47. IFS Remediation Output: non-bootstrap [+keeplinked] removal, configurable if_up sequence, stale comment cleanup, recalculated footprint & remaining findings, and secpol NOT VERIFIED', () => {
  const roboticsRes = analyzeIfsBuildfile(IFS_PRESETS[0].content);

  // 1. [+keeplinked] removed from path_planner_svc while preserved on procnto-smp in .bootstrap
  assert.ok(
    roboticsRes.remediatedContent.includes('[+keeplinked] procnto-smp -v'),
    'Bootstrap [+keeplinked] on procnto-smp must be preserved'
  );
  assert.ok(
    roboticsRes.remediatedContent.includes('/proc/boot/path_planner_svc = ./build/aarch64le/path_planner_svc'),
    'path_planner_svc mapping must be preserved'
  );
  assert.doesNotMatch(
    roboticsRes.remediatedContent,
    /\[\+keeplinked\]\s+\/proc\/boot\/path_planner_svc/,
    'Incorrect [+keeplinked] must be removed from ordinary application binary path_planner_svc'
  );

  // 2. io-sock readiness emits configurable, timeout-bounded QNX 8.0 sequence without inventing NIC names/drivers
  assert.ok(roboticsRes.remediatedContent.includes('if_up -p -r 5 -s 1 <TARGET_IF>'));
  assert.ok(roboticsRes.remediatedContent.includes('ifconfig <TARGET_IF> <IP_ADDR>/<PREFIX_LEN> up'));
  assert.ok(roboticsRes.remediatedContent.includes('if_up -l -r 5 -s 1 <TARGET_IF>'));
  assert.ok(roboticsRes.remediatedContent.includes('if_up -r 5 -s 1 <TARGET_IF>'));
  assert.doesNotMatch(roboticsRes.remediatedContent, /\b(eth0|en0|wm0|dwc0)\b/);

  // 3. Stale comments claiming waitfor /dev/slog2 or interface readiness or root UID=0 is missing must be updated
  assert.doesNotMatch(roboticsRes.remediatedContent, /HAZARD:\s*no waitfor \/dev\/slog2/i);
  assert.doesNotMatch(roboticsRes.remediatedContent, /started without interface readiness checks/i);
  assert.doesNotMatch(roboticsRes.remediatedContent, /Broad root UID\/GID instead of secpol type scoping/i);
  assert.ok(roboticsRes.remediatedContent.includes('waitfor /dev/slog2 5'));

  // 4 & 5. Heuristic footprint & remaining diagnostics recalculated directly from Remediated .build
  assert.ok(roboticsRes.remediatedMetrics, 'Expected recalculated remediatedMetrics');
  const rem = roboticsRes.remediatedMetrics;
  assert.equal(rem.unstrippedTargetCount, 0, 'Remediated footprint must reflect 0 [+raw] entries');
  assert.equal(rem.hostKeeplinkedCount, 1, 'Remediated footprint must reflect only bootstrap [+keeplinked] (1, not source 2)');
  assert.ok(
    rem.totalEstimatedKiB < roboticsRes.totalEstimatedKiB,
    'Remediated heuristic footprint must be recalculated lower after removing procnto-smp-instr and [+raw]'
  );
  assert.ok(
    rem.footprintBreakdown.every((c) => /heuristic/i.test(c.notes)),
    'Recalculated footprint categories must remain explicitly labeled heuristic'
  );
  assert.equal(rem.counts.critical, 0, 'Remediated buildfile must have 0 remaining CRITICAL findings');
  assert.equal(rem.counts.warning, 0, 'Remediated buildfile must have 0 remaining WARNING findings');
  assert.equal(
    rem.findings.some((f) => ['TG-IFS-001', 'TG-IFS-002', 'TG-IFS-003', 'TG-IFS-004', 'TG-IFS-006', 'TG-IFS-008'].includes(f.ruleId)),
    false,
    'Original source findings fixed by remediation must not appear in remaining remediated findings'
  );

  // 6. secpolpush and secpol.bin staging preserved with explicit NOT VERIFIED reporting
  assert.ok(roboticsRes.remediatedContent.includes('secpolpush /proc/boot/secpol.bin'));
  assert.ok(roboticsRes.remediatedContent.includes('[perms=0444] /proc/boot/secpol.bin = ./config/secpol.bin'));
  assert.match(roboticsRes.remediatedContent, /NOT VERIFIED/);
  assert.ok(roboticsRes.remediationSummary.some((s) => /NOT VERIFIED/.test(s)));

  // 7. Before/After Diff accurately reflects every changed line including [+keeplinked], if_up, and stale comment updates
  assert.ok(
    roboticsRes.remediationDiff.some(
      (d) => d.type === 'removed' && d.content.includes('[+keeplinked] /proc/boot/path_planner_svc')
    )
  );
  assert.ok(
    roboticsRes.remediationDiff.some(
      (d) => d.type === 'added' && d.content.includes('if_up -p -r 5 -s 1 <TARGET_IF>')
    )
  );
  assert.equal(
    roboticsRes.remediationDiff.filter((d) => d.type === 'context' || d.type === 'added').map((d) => d.content).join('\n'),
    roboticsRes.remediatedContent
  );

  // Idempotency: analyzing remediatedContent directly yields identical remaining counts and zero further edits
  const reanalyzed = analyzeIfsBuildfile(roboticsRes.remediatedContent);
  assert.deepEqual(reanalyzed.counts, rem.counts);
  assert.equal(reanalyzed.remediationSummary.length, 0);
});

test('48. IFS Heuristic Footprint Accounting: exact executable item counts, bootstrap [+keeplinked] on Kernel row only, secpol.bin separated from Application Binaries, and consistent subsystem sums', () => {
  const roboticsRes = analyzeIfsBuildfile(IFS_PRESETS[0].content);
  assert.ok(roboticsRes.remediatedMetrics);
  const rem = roboticsRes.remediatedMetrics;

  const kernelRow = rem.footprintBreakdown.find((r) => r.category.startsWith('Kernel & Startup'));
  const driverRow = rem.footprintBreakdown.find((r) => r.category.startsWith('Drivers & Resource'));
  const appRow = rem.footprintBreakdown.find((r) => r.category.startsWith('Application Binaries'));
  const libRow = rem.footprintBreakdown.find((r) => r.category.startsWith('Shared Libraries'));
  const cfgRow = rem.footprintBreakdown.find((r) => r.category.startsWith('Policy & Config'));

  assert.ok(kernelRow && driverRow && appRow && libRow && cfgRow);

  // 1 & 2. Exact executable count (5: lidar_fusion_node, path_planner_svc, motion_ctrl_rt, telemetry_gw, ksh), excluding procnto-smp & secpol.bin
  assert.equal(appRow.itemCount, 5);
  assert.equal(appRow.estimatedKiB, 2100);

  // 3. Do not report [+keeplinked] as an application binary excluded from target RAM
  assert.equal(rem.appKeeplinkedCount, 0);
  assert.equal(rem.bootstrapKeeplinkedCount, 1);
  assert.doesNotMatch(appRow.notes, /\+keeplinked/i);
  assert.doesNotMatch(appRow.notes, /excluded from target RAM/i);

  // 4. Kernel & Startup row accounts for bootstrap [+keeplinked] and bootstrap items accurately
  assert.equal(kernelRow.itemCount, 2);
  assert.equal(kernelRow.estimatedKiB, 1240);
  assert.match(kernelRow.notes, /1 bootstrap \[\+keeplinked\]/i);
  assert.match(kernelRow.notes, /does not inflate target RAM/i);

  // Drivers, Shared Libraries, and Policy/Config rows
  assert.equal(driverRow.itemCount, 3);
  assert.equal(driverRow.estimatedKiB, 1020);
  assert.equal(libRow.itemCount, 6);
  assert.equal(libRow.estimatedKiB, 3720);
  assert.equal(cfgRow.itemCount, 1);
  assert.equal(cfgRow.estimatedKiB, 32);

  // 5. All subsystem item counts add up consistently with parsed bootstrap + target entries (2+3+5+6+1 = 17)
  const totalSubsystemItems = rem.footprintBreakdown.reduce((acc, r) => acc + r.itemCount, 0);
  assert.equal(totalSubsystemItems, 17);
  assert.equal(
    rem.footprintBreakdown.reduce((acc, r) => acc + r.estimatedKiB, 0),
    rem.totalEstimatedKiB
  );

  // 6. Updated heuristic total (8,112 KiB -> 7.92 MiB / 8.31 MB) since secpol.bin is not a 420 KiB application binary
  assert.equal(rem.totalEstimatedKiB, 8112);
  assert.equal(rem.compressedEstimatedMiB.toFixed(2), '7.92');
  assert.equal(rem.compressedEstimatedMB.toFixed(2), '8.31');

  // 7. All categories retain heuristic labeling
  assert.ok(rem.footprintBreakdown.every((r) => /heuristic/i.test(r.notes)));

  // Verify Hardened Baseline (IFS_PRESETS[2]) also separates secpol.bin from its 3 Application Binaries
  const hardened = analyzeIfsBuildfile(IFS_PRESETS[2].content);
  const hApp = hardened.footprintBreakdown.find((r) => r.category.startsWith('Application Binaries'));
  const hCfg = hardened.footprintBreakdown.find((r) => r.category.startsWith('Policy & Config'));
  assert.equal(hApp?.itemCount, 3);
  assert.equal(hCfg?.itemCount, 1);
  assert.equal(
    hardened.footprintBreakdown.reduce((acc, r) => acc + r.itemCount, 0),
    15
  );
  assert.equal(hardened.counts.total, 0);
});

test('49. Module 2 Remediated C/C++ passes standalone C11 compilation, race-free attach/refcount, central 6-step shutdown lifecycle, non-destructive ChannelDestroy, and NOT VERIFIED write_flash_slogger', () => {
  const res0 = analyzeIpcCode(IPC_PRESETS[0].code);
  const rem0 = res0.remediatedCode;

  // 1. Self-contained headers, external prototypes, TgIpcMsg struct, globals, and helpers precede thread functions
  const extProtoIdx = rem0.indexOf('extern void write_flash_slogger(');
  const msgStructIdx = rem0.indexOf('} TgIpcMsg;');
  const lockDeclIdx = rem0.indexOf('static pthread_mutex_t g_fusion_lock');
  const ringDeclIdx = rem0.indexOf('static TelemSpscRing g_telem_ring');
  const ringHelperIdx = rem0.indexOf('static bool ring_enqueue_nonblocking(');
  const waitChIdx = rem0.indexOf('static int timeguard_wait_for_channels(');
  const acquireIdx = rem0.indexOf('static int timeguard_acquire_channel_coid(');
  const detachCoidIdx = rem0.indexOf('static int timeguard_detach_coid(');
  const shutdownPulseIdx = rem0.indexOf('static int timeguard_send_shutdown_pulse(');
  const wakeAllIdx = rem0.indexOf('static int timeguard_wake_all_servers(');
  const destroyChIdx = rem0.indexOf('static int timeguard_destroy_channel(');
  const reqShutdownIdx = rem0.indexOf('static void timeguard_request_shutdown(');
  const piInitIdx = rem0.indexOf('static void timeguard_init_pi_mutexes(');
  const firstThreadIdx = rem0.indexOf('void* motion_control_thread(');
  assert.ok(extProtoIdx > 0 && extProtoIdx < firstThreadIdx);
  assert.ok(msgStructIdx > extProtoIdx && msgStructIdx < firstThreadIdx);
  assert.ok(lockDeclIdx > 0 && lockDeclIdx < firstThreadIdx);
  assert.ok(ringDeclIdx > 0 && ringDeclIdx < firstThreadIdx);
  assert.ok(ringHelperIdx > ringDeclIdx && ringHelperIdx < firstThreadIdx);
  assert.ok(waitChIdx > 0 && waitChIdx < firstThreadIdx);
  assert.ok(acquireIdx > waitChIdx && acquireIdx < firstThreadIdx);
  assert.ok(detachCoidIdx > acquireIdx && detachCoidIdx < firstThreadIdx);
  assert.ok(shutdownPulseIdx > detachCoidIdx && shutdownPulseIdx < firstThreadIdx);
  assert.ok(wakeAllIdx > shutdownPulseIdx && wakeAllIdx < firstThreadIdx);
  assert.ok(destroyChIdx > wakeAllIdx && destroyChIdx < firstThreadIdx);
  assert.ok(reqShutdownIdx > destroyChIdx && reqShutdownIdx < firstThreadIdx);
  assert.ok(piInitIdx > reqShutdownIdx && piInitIdx < firstThreadIdx);
  assert.match(rem0, /#include <sched\.h>/);
  assert.match(rem0, /#include <errno\.h>/);
  assert.match(rem0, /#include <stdatomic\.h>/);
  assert.match(rem0, /#include <stdbool\.h>/);

  // 1b. Non-destructive ChannelDestroy, race-free ref acquisition before ConnectAttach, checked shutdown calls, and central coordinator
  const destroyBody = rem0.slice(destroyChIdx, reqShutdownIdx);
  const remIfBlock = destroyBody.match(/if\s*\(remaining\s*>\s*0U\)\s*\{[^}]*\}/)?.[0] ?? '';
  assert.match(remIfBlock, /preserving channel instead of unsafe ChannelDestroy\(\)/);
  assert.match(remIfBlock, /errno = EBUSY;\s*return -1;/);
  assert.doesNotMatch(remIfBlock, /ChannelDestroy\(\s*\*chid_ptr\s*\)/);
  assert.match(destroyBody, /if\s*\(ChannelDestroy\(\*chid_ptr\) == -1\)/);

  const acquireBody = rem0.slice(acquireIdx, detachCoidIdx);
  const refIncPos = acquireBody.indexOf('atomic_fetch_add_explicit(ref_cnt, 1U, memory_order_seq_cst);');
  const readyMaskCheckPos = acquireBody.indexOf('g_channels_ready_mask');
  const attachCallPos = acquireBody.indexOf('ConnectAttach(');
  assert.ok(refIncPos > 0 && readyMaskCheckPos > refIncPos && attachCallPos > readyMaskCheckPos);

  const pulseBody = rem0.slice(shutdownPulseIdx, wakeAllIdx);
  assert.doesNotMatch(pulseBody, /\(void\)\s*MsgSendPulse/);
  assert.match(pulseBody, /if\s*\(MsgSendPulse\(/);
  assert.match(pulseBody, /int\s+wake_coid\s*=\s*ConnectAttach\(/);
  assert.match(pulseBody, /if\s*\(wake_coid\s*==\s*-1\)/);
  assert.match(pulseBody, /if\s*\(ConnectDetach\(/);
  assert.match(pulseBody, /if\s*\(wake_detach_failed\)\s*\{[\s\S]*?\}\s*else\s*\{[\s\S]*?atomic_fetch_sub_explicit\(ref_cnt,\s*1U/);
  assert.match(pulseBody, /timeguard_detach_pending_wake_coids/);

  const detachCoidBody = rem0.slice(detachCoidIdx, shutdownPulseIdx);
  assert.match(detachCoidBody, /if\s*\(ref_cnt\s*!=\s*tracked_ref\)/);
  assert.doesNotMatch(detachCoidBody, /g_tg_client_coids\[slot_idx\]\.ref_cnt\s*=\s*ref_cnt/);
  assert.match(detachCoidBody, /if\s*\(tracked_ref\s*!=\s*NULL\)\s*\{\s*atomic_fetch_sub_explicit\(tracked_ref,\s*1U/);
  assert.match(pulseBody, /TgWakeOverflowNode/);
  assert.match(pulseBody, /calloc\(1U,\s*sizeof\(TgWakeOverflowNode\)\)/);
  assert.match(pulseBody, /g_tg_wake_overflow_head/);
  assert.match(pulseBody, /g_tg_wake_overflow_active/);
  assert.match(pulseBody, /timeguard_lock_wake_table\(\)/);
  assert.match(rem0, /_Atomic\(atomic_uint \*\) ref_cnt;/);
  assert.match(rem0, /static pthread_mutex_t g_tg_wake_lock;/);
  assert.match(rem0, /static void timeguard_init_wake_lock\(void\)/);
  assert.match(rem0, /static int timeguard_lock_wake_table\(void\)/);
  assert.match(rem0, /static uint64_t g_tg_wake_fail_pass\[TG_WAKE_COID_SLOTS\]/);

  const lifecycleIdx = rem0.indexOf('int timeguard_shutdown_lifecycle(void)');
  const startIdx = rem0.indexOf('int timeguard_start_pipeline(void)');
  assert.ok(lifecycleIdx > firstThreadIdx && startIdx > lifecycleIdx);
  const lifecycleBody = rem0.slice(lifecycleIdx, startIdx);
  const lSelfGuardPos = lifecycleBody.indexOf('pthread_equal(self, g_tg_threads[i])');
  const lReqPos = lifecycleBody.indexOf('atomic_store_explicit(&g_shutdown_requested, 1');
  const lWakePos = lifecycleBody.indexOf('timeguard_wake_all_servers()');
  const lJoinPos = lifecycleBody.indexOf('pthread_join(g_tg_threads[i], NULL)');
  const lAbortPos = lifecycleBody.indexOf('if (!all_threads_joined)');
  const lDetachPos = lifecycleBody.indexOf('timeguard_detach_remaining_connections()');
  const lDetachAbortPos = lifecycleBody.indexOf('aborting ChannelDestroy() because remaining connection detachment did not complete');
  const lDestroyPos = lifecycleBody.indexOf('timeguard_destroy_channel(');
  assert.ok(
    lSelfGuardPos > 0 &&
      lReqPos > lSelfGuardPos &&
      lWakePos > lReqPos &&
      lJoinPos > lWakePos &&
      lAbortPos > lJoinPos &&
      lDetachPos > lAbortPos &&
      lDetachAbortPos > lDetachPos &&
      lDestroyPos > lDetachAbortPos
  );
  assert.match(rem0.slice(startIdx), /rejecting start while previous cleanup remains incomplete/);
  assert.match(rem0.slice(startIdx), /g_tg_wake_coids\[w\]\.coid/);
  assert.match(rem0.slice(startIdx), /g_tg_wake_overflow_active/);
  assert.match(rem0.slice(startIdx), /pthread_create\(&g_tg_threads\[i\],\s*NULL,\s*tg_fns\[i\],\s*NULL\)/);
  assert.match(rem0.slice(startIdx), /timeguard_shutdown_lifecycle\(\)/);

  // External target dependency never claimed bounded/interruptible
  assert.match(rem0, /write_flash_slogger[\s\S]*WCET, blocking bounds & interruptibility NOT VERIFIED/);
  assert.doesNotMatch(rem0, /write_flash_slogger[\s\S]{0,120}(is bounded|guaranteed interruptible|WCET verified)/i);

  // 2. Every TimerTimeout return value is checked and backoff/shutdown is bounded on repeated arming failure
  const timeoutChecks = rem0.match(/if\s*\(\s*TimerTimeout\([^)]+\)\s*==\s*-1\s*\)/g) ?? [];
  assert.ok(timeoutChecks.length >= 3, `Expected checked TimerTimeout calls, got ${timeoutChecks.length}`);
  assert.doesNotMatch(rem0, /^\s*TimerTimeout\(/m);
  assert.match(rem0, /tg_tt_fail_streak\+\+/);
  assert.match(rem0, /if\s*\(tg_tt_fail_streak\s*>=\s*5U\)\s*\{\s*timeguard_request_shutdown\(\);\s*break;\s*\}/);
  assert.match(rem0, /if\s*\(tg_sf_tt_fail_streak\s*>=\s*5U\)/);
  assert.match(rem0, /if\s*\(tg_rcv_tt_fail_streak\s*>=\s*5U\)/);
  assert.match(rem0, /if\s*\(tg_logger_tt_fail_streak\s*>=\s*10U\)/);

  // 3. PI mutex attribute init/protocol/init/destroy, pthread_once, lock, and fatal unlock failure handling
  assert.match(rem0, /pthread_mutexattr_init\(&tg_pi_attr\)/);
  assert.match(rem0, /pthread_mutexattr_setprotocol\(&tg_pi_attr,\s*PTHREAD_PRIO_INHERIT\)/);
  assert.match(rem0, /pthread_mutex_init\(&g_fusion_lock,\s*&tg_pi_attr\)/);
  assert.match(rem0, /pthread_mutexattr_destroy\(&tg_pi_attr\)/);
  assert.match(rem0, /pthread_once\(&tg_pi_once,\s*timeguard_init_pi_mutexes\)/);
  assert.match(rem0, /int\s+tg_lock_rc_g_fusion_lock\s*=\s*pthread_mutex_lock\(&g_fusion_lock\)/);
  assert.match(rem0, /int\s+tg_unlock_rc_g_fusion_lock\s*=\s*pthread_mutex_unlock\(&g_fusion_lock\)/);
  // Mutex unlock failure must terminate safely (never `continue;` with unresolved mutex ownership)
  assert.match(
    rem0,
    /if\s*\(tg_unlock_rc_g_fusion_lock\s*!=\s*0\)\s*\{[\s\S]*?MsgError\(rcvid,\s*tg_err\)[\s\S]*?timeguard_request_shutdown\(\);\s*break;\s*\}/
  );

  // 4. Every positive rcvid path in Sensor_Fusion & Path_Planner gets exactly one MsgReply or MsgError,
  //    and Path_Planner retries EINTR (or armed ETIMEDOUT) only while breaking fatally on other errors.
  const sfStart = rem0.indexOf('void* sensor_fusion_thread(');
  const ppStart = rem0.indexOf('void* path_planner_thread(');
  const tlStart = rem0.indexOf('void* telemetry_logger_thread(');
  const sfBody = rem0.slice(sfStart, ppStart);
  const ppBody = rem0.slice(ppStart, tlStart);
  assert.match(sfBody, /MsgError\(rcvid,\s*tg_err\)/);
  assert.match(sfBody, /MsgReply\(rcvid,\s*EOK,\s*&pose_out,\s*sizeof\(pose_out\)\)/);
  assert.match(sfBody, /if\s*\(tg_lock_rc_g_fusion_lock\s*!=\s*0\)\s*\{[\s\S]*?MsgError\(rcvid,\s*tg_lock_rc_g_fusion_lock\)/);
  assert.match(ppBody, /if\s*\(errno\s*==\s*EINTR\)/);
  assert.match(ppBody, /if\s*\(tg_rcv_tt_armed\s*&&\s*errno\s*==\s*ETIMEDOUT\)/);
  assert.match(ppBody, /perror\("Path_Planner: fatal MsgReceive error"\);\s*timeguard_request_shutdown\(\);\s*break;/);
  assert.match(ppBody, /if\s*\(rcvid\s*==\s*0\)\s*\{\s*if\s*\(scan\.pulse\.code\s*==\s*PULSE_CODE_SHUTDOWN\)\s*break;\s*continue;\s*\}/);
  assert.match(ppBody, /if\s*\(scan\.points\s*==\s*0\)\s*\{[\s\S]*?MsgError\(rcvid,\s*EINVAL\)[\s\S]*?continue;/);
  assert.match(ppBody, /MsgReply\(rcvid,\s*EOK,\s*&plan,\s*sizeof\(plan\)\)/);

  // 5 & 6. Actual bounded SPSC ring buffer validation, coalesced pulse & bounded 5ms/50ms wakeup on pulse failure
  assert.match(rem0, /#define TELEM_RING_CAPACITY 256U/);
  assert.match(rem0, /_Static_assert\(\(TELEM_RING_CAPACITY & \(TELEM_RING_CAPACITY - 1U\)\) == 0U/);
  assert.match(rem0, /_Static_assert\(sizeof\(TgIpcMsg\) <= TELEM_MAX_RECORD_BYTES/);
  assert.match(rem0, /atomic_size_t head;/);
  assert.match(rem0, /atomic_size_t tail;/);
  assert.match(rem0, /atomic_uint_least64_t dropped_count;/);
  assert.match(rem0, /atomic_uint_least64_t consumer_discard_count;/);
  assert.match(rem0, /if\s*\(rec_len == 0U \|\| rec_len > TELEM_MAX_RECORD_BYTES \|\| rec_len > dst_cap\)/);
  assert.match(rem0, /memory_order_acquire/);
  assert.match(rem0, /memory_order_release/);
  assert.match(rem0, /atomic_exchange_explicit\(&g_telem_ring\.pulse_pending,\s*1,\s*memory_order_seq_cst\)\s*==\s*0/);
  assert.match(rem0, /atomic_fetch_add_explicit\(&g_telem_ring\.pulse_errors,\s*1ULL,\s*memory_order_relaxed\)/);
  assert.match(rem0, /atomic_store_explicit\(&g_telem_ring\.pulse_pending,\s*0,\s*memory_order_seq_cst\)/);
  assert.match(rem0, /atomic_thread_fence\(memory_order_seq_cst\)/);
  assert.match(rem0, /if\s*\(!ring_has_data\(&g_telem_ring\)\)\s*\{\s*break;\s*\}/);

  // 7. Telemetry_Logger uses bounded-timeout MsgReceivePulse, respects PULSE_CODE_SHUTDOWN, and drains SPSC ring
  const tlBody = rem0.slice(tlStart, lifecycleIdx);
  assert.match(tlBody, /uint64_t tg_wake_ns = tg_pulse_err_active \? 5000000ULL : 50000000ULL;/);
  assert.match(tlBody, /TimerTimeout\(CLOCK_MONOTONIC,\s*_NTO_TIMEOUT_RECEIVE,\s*NULL,\s*&tg_wake_ns,\s*NULL\)/);
  assert.match(tlBody, /MsgReceivePulse\(g_logger_chid,\s*&tg_pulse,\s*sizeof\(tg_pulse\),\s*NULL\)/);
  assert.match(tlBody, /if\s*\(tg_pulse\.code == PULSE_CODE_SHUTDOWN\)\s*\{\s*break;\s*\}/);
  assert.match(tlBody, /ring_dequeue_nonblocking\(&g_telem_ring,\s*&log_pkt,\s*sizeof\(log_pkt\),\s*&tg_pkt_len\)/);
  assert.doesNotMatch(tlBody, /MsgReceive\(/);

  // 8. Startup channel readiness sync, race-free acquire, thread exit cleanup -> central join/destroy
  assert.match(rem0, /TG_CH_READY_G_FUSION_CHID/);
  assert.match(rem0, /timeguard_wait_for_channels\(TG_CH_READY_G_FUSION_CHID\s*\|\s*TG_CH_READY_G_LOGGER_CHID,\s*1000U\)/);
  assert.match(rem0, /timeguard_wait_for_channels\(TG_CH_READY_G_PLANNER_CHID,\s*1000U\)/);
  assert.match(rem0, /timeguard_acquire_channel_coid\(&g_fusion_chid/);
  assert.match(rem0, /timeguard_acquire_channel_coid\(&g_logger_chid/);
  assert.match(rem0, /if\s*\(g_fusion_chid\s*==\s*-1\)/);
  assert.match(rem0, /ConnectDetach\(/);
  assert.match(rem0, /ChannelDestroy\(/);
  assert.match(sfBody, /timeguard_detach_coid\(&planner_coid,\s*2U,\s*&g_tg_refs_g_planner_chid\)[\s\S]*atomic_store_explicit\(&g_tg_thread_exited\[1U\],\s*1,\s*memory_order_release\)/);
  assert.doesNotMatch(sfBody, /ChannelDestroy\(/);

  // 9. pthread_setschedparam results are checked in all 4 threads
  const schedChecks = rem0.match(/int\s+tg_sched_rc\s*=\s*pthread_setschedparam\(/g) ?? [];
  assert.equal(schedChecks.length, 4);

  // 10. Standalone host C11 syntax/object compilation check via gcc -Wall -Wextra -Werror WITH NO preambles
  // (Only local <sys/neutrino.h> header stub is supplied; QNX SDP 8.0 target qcc & Neutrino execution remain NOT VERIFIED.)
  const gccCheck = spawnSync('gcc', ['--version'], { encoding: 'utf8' });
  if (gccCheck.status === 0) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-pulse-ipc-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'sys'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, 'sys', 'neutrino.h'),
        `#pragma once
#include <stdint.h>
#include <stddef.h>
#include <pthread.h>
#include <sched.h>
#define EOK 0
#define _NTO_SIDE_CHANNEL 0x40000000
#define _NTO_CHF_DISCONNECT 0x00000002
#define _NTO_CHF_FIXED_PRIORITY 0x00000020
#define _NTO_TIMEOUT_SEND (1 << 1)
#define _NTO_TIMEOUT_REPLY (1 << 2)
#define _NTO_TIMEOUT_RECEIVE (1 << 3)
#define _PULSE_CODE_DISCONNECT (-32)
#define _PULSE_CODE_MINAVAIL 0
union sigval { int sival_int; void* sival_ptr; };
struct _pulse { uint16_t type; uint16_t subtype; int8_t code; uint8_t zero[3]; union sigval value; int32_t scoid; };
int ChannelCreate(unsigned flags);
int ChannelDestroy(int chid);
int ConnectAttach(uint32_t nd, pid_t pid, int chid, unsigned index, int flags);
int ConnectDetach(int coid);
int MsgSend(int coid, const void* smsg, size_t sbytes, void* rmsg, size_t rbytes);
int MsgSendPulse(int coid, int prio, int code, int value);
int MsgReceive(int chid, void* msg, size_t bytes, void* info);
int MsgReceivePulse(int chid, void* pulse, size_t bytes, void* info);
int MsgReply(int rcvid, int status, const void* msg, size_t bytes);
int MsgError(int rcvid, int error);
int TimerTimeout(int clock_id, int flags, const void* notify, const uint64_t* ntime, uint64_t* otime);
#ifndef PTHREAD_PRIO_INHERIT
#define PTHREAD_PRIO_INHERIT 1
int pthread_mutexattr_setprotocol(pthread_mutexattr_t* attr, int protocol);
#endif
`
      );
      const res1 = analyzeIpcCode(IPC_PRESETS[1].code);
      const file0 = path.join(tmpDir, 'preset0.c');
      const file1 = path.join(tmpDir, 'preset1.c');
      fs.writeFileSync(file0, rem0);
      fs.writeFileSync(file1, res1.remediatedCode);

      for (const [label, cPath] of [
        ['IPC_PRESETS[0]', file0],
        ['IPC_PRESETS[1]', file1],
      ]) {
        const res = spawnSync(
          'gcc',
          ['-std=c11', '-D_POSIX_C_SOURCE=200809L', '-Wall', '-Wextra', '-Werror', '-pthread', '-c', cPath, '-o', `${cPath}.o`, '-I', tmpDir],
          { encoding: 'utf8' }
        );
        assert.equal(res.status, 0, `${label} standalone C11 compilation failed:\n${res.stderr}`);
        assert.equal(res.stderr.trim(), '', `${label} produced gcc warnings:\n${res.stderr}`);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  }
});

test('50. Module 2 recalculates complete Kernel/POSIX Primitives table and honest remaining Info findings from Remediated C/C++', () => {
  const res0 = analyzeIpcCode(IPC_PRESETS[0].code);
  assert.ok(res0.remediatedMetrics, 'Expected remediatedMetrics to be populated');
  assert.deepEqual(res0.remediatedMetrics.counts, res0.remediatedCounts);
  assert.equal(res0.remediatedMetrics.counts.critical, 0);
  assert.equal(res0.remediatedMetrics.counts.warning, 0);
  assert.equal(res0.remediatedMetrics.counts.info, 3);
  assert.deepEqual(
    res0.remediatedMetrics.findings.map((f) => f.ruleId),
    ['TG-IPC-010', 'TG-IPC-010B', 'TG-IPC-012']
  );

  // Verify complete recalculated primitive table (counts + exact line numbers) directly from Remediated C/C++
  const primMap = new Map(res0.remediatedMetrics.detectedPrimitives.map((p) => [p.primitive, p]));
  const expectedPrimitives: Record<string, number[]> = {
    ChannelCreate: [794, 921, 984],
    ChannelDestroy: [573],
    ConnectAttach: [143, 472],
    ConnectDetach: [195, 229, 287, 337, 485, 1076],
    MsgSend: [750, 866],
    MsgSendPulse: [479, 757],
    MsgReceive: [835, 945],
    MsgReceivePulse: [1029],
    MsgReply: [897, 962],
    MsgError: [847, 853, 874, 881, 959],
    TimerTimeout: [740, 822, 862, 932, 1016],
    pthread_create: [1236],
    pthread_join: [1121],
    pthread_setschedparam: [707, 786, 913, 976],
    SCHED_FIFO: [707, 786, 976],
    SCHED_RR: [913],
    pthread_once: [88, 777],
    pthread_mutexattr_init: [67, 592],
    pthread_mutexattr_setprotocol: [72, 597],
    PTHREAD_PRIO_INHERIT: [72, 597],
    pthread_mutex_init: [78, 606],
    pthread_mutexattr_destroy: [74, 79, 599, 608, 615],
    pthread_mutex_lock: [96, 289, 339, 377, 432, 496, 851],
    pthread_mutex_unlock: [286, 336, 372, 389, 424, 449, 459, 462, 508, 514, 531, 534, 871, 1168, 1212, 1220, 1225],
  };
  const remLines = res0.remediatedCode.split(/\r?\n/);
  for (const [primName, expLines] of Object.entries(expectedPrimitives)) {
    const entry = primMap.get(primName);
    assert.ok(entry, `Expected primitive ${primName} in detectedPrimitives`);
    assert.equal(entry.count, expLines.length, `${primName} count mismatch`);
    assert.deepEqual(entry.lines, expLines, `${primName} line numbers mismatch`);
    for (const ln of expLines) {
      assert.match(remLines[ln - 1] ?? '', new RegExp(`\\b${primName}\\b`), `Line ${ln} should contain ${primName}`);
    }
  }

  // Ensure comments/strings inside code do not inflate primitive counts
  const stringCommentProbe = `
// MsgSend(a, b, 1, c, 1); TimerTimeout();
const char* err = "MsgSend failed without TimerTimeout";
ChannelCreate(0);
`;
  const probeRes = analyzeIpcCode(stringCommentProbe);
  assert.equal(
    probeRes.detectedPrimitives.find((p) => p.primitive === 'MsgSend')?.count ?? 0,
    0
  );
  assert.equal(
    probeRes.detectedPrimitives.find((p) => p.primitive === 'TimerTimeout')?.count ?? 0,
    0
  );
  assert.equal(
    probeRes.detectedPrimitives.find((p) => p.primitive === 'ChannelCreate')?.count,
    1
  );

  // Preset 1 honestly retains 3 Info findings (TG-IPC-003C rcvid<=0, TG-IPC-010 external hook, TG-IPC-010B TgIpcMsg)
  const res1 = analyzeIpcCode(IPC_PRESETS[1].code);
  assert.ok(res1.remediatedMetrics);
  assert.deepEqual(res1.remediatedMetrics.counts, res1.remediatedCounts);
  assert.equal(res1.remediatedMetrics.counts.critical, 0);
  assert.equal(res1.remediatedMetrics.counts.warning, 0);
  assert.equal(res1.remediatedMetrics.counts.info, 3);
  assert.deepEqual(
    res1.remediatedMetrics.findings.map((f) => f.ruleId),
    ['TG-IPC-003C', 'TG-IPC-010', 'TG-IPC-010B']
  );

  // Verify IpcPriorityModule renders recalculated metrics & NOT VERIFIED runtime notice (rather than static counts)
  const uiPath = path.resolve(process.cwd(), 'src/components/IpcPriorityModule.tsx');
  const uiCode = fs.readFileSync(uiPath, 'utf8');
  assert.match(uiCode, /const rem = analysis\.remediatedMetrics;/);
  assert.match(uiCode, /rem\.detectedPrimitives/);
  assert.match(uiCode, /rem\.findings/);
  assert.match(uiCode, /From Remediated C\/C\+\+/);
  assert.match(uiCode, /NOT VERIFIED/);
  assert.match(uiCode, /qcc/);
});

test('51. Module 2 static analyzer regression checks for mutex unlock continue (TG-IPC-011), TimerTimeout failure branch vs unguarded nanosleep, and post-MsgError I/O', () => {
  // 1. Mutex unlock failure that calls `continue;` must trigger TG-IPC-011 WARNING
  const unlockContinueSnippet = `
#include <sys/neutrino.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
static pthread_mutex_t g_lock;
static int g_chid = -1;
void* srv_thread(void* arg) {
  (void)arg;
  struct sched_param sp = { .sched_priority = 120 };
  pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
  g_chid = ChannelCreate(0);
  int buf = 0;
  while (1) {
    int rcvid = MsgReceive(g_chid, &buf, sizeof(buf), NULL);
    if (rcvid == -1) continue;
    if (rcvid == 0) continue;
    if (pthread_mutex_lock(&g_lock) != 0) break;
    int unlock_rc = pthread_mutex_unlock(&g_lock);
    if (unlock_rc != 0) {
      continue;
    }
    MsgReply(rcvid, 0, NULL, 0);
  }
  return NULL;
}`;
  const unlockRes = analyzeIpcCode(unlockContinueSnippet, { skipRemediatedVerification: true });
  assert.ok(
    unlockRes.findings.some((f) => f.ruleId === 'TG-IPC-011' && f.severity === 'WARNING'),
    'Expected TG-IPC-011 WARNING when mutex unlock failure uses continue;'
  );

  // 2. nanosleep inside `if (TimerTimeout(...) == -1)` error branch must NOT clear TimerTimeout protection for subsequent MsgSend,
  //    whereas nanosleep on the main fallthrough path AFTER TimerTimeout DOES disarm one-shot TimerTimeout (TG-IPC-001).
  const ttFailureSafeSnippet = `
#include <sys/neutrino.h>
#include <time.h>
void* cli_thread(void* arg) {
  (void)arg;
  int req = 0, resp = 0, coid = 1;
  uint64_t ns = 1000000ULL;
  if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL) == -1) {
    struct timespec ts = {0, 1000000L};
    nanosleep(&ts, NULL);
    return NULL;
  }
  int rc = MsgSend(coid, &req, sizeof(req), &resp, sizeof(resp));
  if (rc == -1) return NULL;
  return NULL;
}`;
  const ttSafeRes = analyzeIpcCode(ttFailureSafeSnippet, { skipRemediatedVerification: true });
  assert.equal(
    ttSafeRes.findings.some((f) => f.ruleId === 'TG-IPC-001'),
    false,
    'Failure-branch nanosleep before return/continue must not false-trigger TG-IPC-001'
  );

  const ttDisarmedSnippet = `
#include <sys/neutrino.h>
#include <time.h>
void* cli_thread(void* arg) {
  (void)arg;
  int req = 0, resp = 0, coid = 1;
  uint64_t ns = 1000000ULL;
  TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &ns, NULL);
  struct timespec ts = {0, 1000000L};
  nanosleep(&ts, NULL);
  int rc = MsgSend(coid, &req, sizeof(req), &resp, sizeof(resp));
  if (rc == -1) return NULL;
  return NULL;
}`;
  const ttDisarmRes = analyzeIpcCode(ttDisarmedSnippet, { skipRemediatedVerification: true });
  assert.equal(
    ttDisarmRes.findings.some((f) => f.ruleId === 'TG-IPC-001'),
    true,
    'Main-path nanosleep after TimerTimeout consumes one-shot timeout and must still trigger TG-IPC-001'
  );
});

test('52. Module 2 live multi-threaded C11 runtime simulation verifies COID preservation/retry/no double-decrement, join-failure abort, ordered cleanup, restart rejection, and self-join guard', () => {
  const gccCheck = spawnSync('gcc', ['--version'], { encoding: 'utf8' });
  if (gccCheck.status !== 0) {
    // Host compiler unavailable in environment; skip live binary execution check cleanly
    return;
  }

  const res0 = analyzeIpcCode(IPC_PRESETS[0].code);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-pulse-lifecycle-sim-'));
  try {
    fs.mkdirSync(path.join(tmpDir, 'sys'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'preset0_remediated.c'), res0.remediatedCode, 'utf8');

    fs.writeFileSync(
      path.join(tmpDir, 'sys', 'neutrino.h'),
      `#pragma once
#include <stdint.h>
#include <stddef.h>
#include <pthread.h>
#include <sched.h>
#define EOK 0
#define _NTO_SIDE_CHANNEL 0x40000000
#define _NTO_CHF_DISCONNECT 0x00000002
#define _NTO_CHF_FIXED_PRIORITY 0x00000020
#define _NTO_TIMEOUT_SEND (1 << 1)
#define _NTO_TIMEOUT_REPLY (1 << 2)
#define _NTO_TIMEOUT_RECEIVE (1 << 3)
#define _PULSE_CODE_DISCONNECT (-32)
#define _PULSE_CODE_MINAVAIL 0
union sigval { int sival_int; void* sival_ptr; };
struct _pulse { uint16_t type; uint16_t subtype; int8_t code; uint8_t zero[3]; union sigval value; int32_t scoid; };
int ChannelCreate(unsigned flags);
int ChannelDestroy(int chid);
int ConnectAttach(uint32_t nd, pid_t pid, int chid, unsigned index, int flags);
int ConnectDetach(int coid);
int MsgSend(int coid, const void* smsg, size_t sbytes, void* rmsg, size_t rbytes);
int MsgSendPulse(int coid, int prio, int code, int value);
int MsgReceive(int chid, void* msg, size_t bytes, void* info);
int MsgReceivePulse(int chid, void* pulse, size_t bytes, void* info);
int MsgReply(int rcvid, int status, const void* msg, size_t bytes);
int MsgError(int rcvid, int error);
int TimerTimeout(int clock_id, int flags, const void* notify, const uint64_t* ntime, uint64_t* otime);
#ifndef PTHREAD_PRIO_INHERIT
#define PTHREAD_PRIO_INHERIT 1
int pthread_mutexattr_setprotocol(pthread_mutexattr_t* attr, int protocol);
#endif
`
    );

    const harnessCode = `
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/neutrino.h>

static void sim_sleep_ms(unsigned int ms) {
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000U);
    ts.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    (void)nanosleep(&ts, NULL);
}

enum {
    EV_PTHREAD_JOIN = 1,
    EV_CONNECT_DETACH = 2,
    EV_CHANNEL_DESTROY = 3
};

static pthread_mutex_t g_sim_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_sim_events[128];
static size_t g_sim_event_count = 0U;

static void sim_record_event(int ev) {
    pthread_mutex_lock(&g_sim_lock);
    if (g_sim_event_count < 128U) {
        g_sim_events[g_sim_event_count++] = ev;
    }
    pthread_mutex_unlock(&g_sim_lock);
}

static atomic_int g_sim_channel_destroy_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_connect_attach_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_connect_detach_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_connect_detach_ok_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_msg_send_pulse_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_pthread_create_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_pthread_join_calls = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_flash_write_calls = ATOMIC_VAR_INIT(0);

static atomic_int g_sim_fail_pulse = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_fail_detach = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_fail_destroy = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_fail_calloc = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_slow_wake_ops = ATOMIC_VAR_INIT(0);
static atomic_int g_sim_fail_create_after = ATOMIC_VAR_INIT(-1);
static atomic_int g_sim_fail_join_call_idx = ATOMIC_VAR_INIT(-1);
static atomic_int g_sim_watched_coid = ATOMIC_VAR_INIT(-1);
static atomic_int g_sim_watched_coid_detach_calls = ATOMIC_VAR_INIT(0);

#define SIM_MAX_CH 16
typedef struct {
    bool active;
    pthread_mutex_t mtx;
    pthread_cond_t cv;
    int pulse_codes[32];
    size_t p_head;
    size_t p_tail;
} SimChannel;

static SimChannel g_sim_ch[SIM_MAX_CH];
static int g_sim_next_chid = 1;
static int g_sim_coid_to_chid[256];
static int g_sim_next_coid = 1;
static __thread uint64_t tls_recv_timeout_ns = 0ULL;
static __thread bool tls_recv_timeout_armed = false;

static void sim_reset_neutrino(void) {
    pthread_mutex_lock(&g_sim_lock);
    g_sim_event_count = 0U;
    g_sim_next_chid = 1;
    g_sim_next_coid = 1;
    for (int i = 0; i < SIM_MAX_CH; i++) {
        g_sim_ch[i].active = false;
        pthread_mutex_init(&g_sim_ch[i].mtx, NULL);
        pthread_cond_init(&g_sim_ch[i].cv, NULL);
        g_sim_ch[i].p_head = 0U;
        g_sim_ch[i].p_tail = 0U;
    }
    for (int i = 0; i < 256; i++) g_sim_coid_to_chid[i] = -1;
    pthread_mutex_unlock(&g_sim_lock);

    atomic_store(&g_sim_channel_destroy_calls, 0);
    atomic_store(&g_sim_connect_attach_calls, 0);
    atomic_store(&g_sim_connect_detach_calls, 0);
    atomic_store(&g_sim_connect_detach_ok_calls, 0);
    atomic_store(&g_sim_msg_send_pulse_calls, 0);
    atomic_store(&g_sim_pthread_create_calls, 0);
    atomic_store(&g_sim_pthread_join_calls, 0);
    atomic_store(&g_sim_flash_write_calls, 0);
    atomic_store(&g_sim_fail_pulse, 0);
    atomic_store(&g_sim_fail_detach, 0);
    atomic_store(&g_sim_fail_destroy, 0);
    atomic_store(&g_sim_fail_calloc, 0);
    atomic_store(&g_sim_slow_wake_ops, 0);
    atomic_store(&g_sim_fail_create_after, -1);
    atomic_store(&g_sim_fail_join_call_idx, -1);
    atomic_store(&g_sim_watched_coid, -1);
    atomic_store(&g_sim_watched_coid_detach_calls, 0);
}

int ChannelCreate(unsigned flags) {
    (void)flags;
    pthread_mutex_lock(&g_sim_lock);
    int chid = g_sim_next_chid++;
    if (chid < SIM_MAX_CH) {
        g_sim_ch[chid].active = true;
        g_sim_ch[chid].p_head = 0U;
        g_sim_ch[chid].p_tail = 0U;
    }
    pthread_mutex_unlock(&g_sim_lock);
    return chid;
}

int ChannelDestroy(int chid) {
    atomic_fetch_add(&g_sim_channel_destroy_calls, 1);
    sim_record_event(EV_CHANNEL_DESTROY);
    if (atomic_load(&g_sim_fail_destroy) != 0) {
        errno = EIO;
        return -1;
    }
    pthread_mutex_lock(&g_sim_lock);
    if (chid > 0 && chid < SIM_MAX_CH) {
        pthread_mutex_lock(&g_sim_ch[chid].mtx);
        g_sim_ch[chid].active = false;
        pthread_cond_broadcast(&g_sim_ch[chid].cv);
        pthread_mutex_unlock(&g_sim_ch[chid].mtx);
    }
    pthread_mutex_unlock(&g_sim_lock);
    return 0;
}

int ConnectAttach(uint32_t nd, pid_t pid, int chid, unsigned index, int flags) {
    (void)nd; (void)pid; (void)index; (void)flags;
    if (atomic_load(&g_sim_slow_wake_ops) != 0) {
        sim_sleep_ms(1U);
    }
    atomic_fetch_add(&g_sim_connect_attach_calls, 1);
    pthread_mutex_lock(&g_sim_lock);
    int coid = g_sim_next_coid++;
    if (g_sim_next_coid >= 256) g_sim_next_coid = 1;
    g_sim_coid_to_chid[coid] = chid;
    pthread_mutex_unlock(&g_sim_lock);
    return coid;
}

int ConnectDetach(int coid) {
    if (atomic_load(&g_sim_slow_wake_ops) != 0) {
        sim_sleep_ms(1U);
    }
    atomic_fetch_add(&g_sim_connect_detach_calls, 1);
    if (coid >= 0 && coid == atomic_load(&g_sim_watched_coid)) {
        atomic_fetch_add(&g_sim_watched_coid_detach_calls, 1);
        sim_record_event(EV_CONNECT_DETACH);
    }
    if (atomic_load(&g_sim_fail_detach) != 0) {
        errno = EINVAL;
        return -1;
    }
    atomic_fetch_add(&g_sim_connect_detach_ok_calls, 1);
    return 0;
}

int TimerTimeout(int clock_id, int flags, const void* notify, const uint64_t* ntime, uint64_t* otime) {
    (void)clock_id; (void)notify; (void)otime;
    if ((flags & _NTO_TIMEOUT_RECEIVE) != 0 && ntime != NULL) {
        tls_recv_timeout_ns = *ntime;
        tls_recv_timeout_armed = true;
    }
    return 0;
}

int MsgSend(int coid, const void* smsg, size_t sbytes, void* rmsg, size_t rbytes) {
    (void)coid; (void)smsg; (void)sbytes;
    if (rmsg && rbytes >= sizeof(int)) {
        memset(rmsg, 0, rbytes);
    }
    sim_sleep_ms(2U);
    return 0;
}

int MsgSendPulse(int coid, int prio, int code, int value) {
    (void)prio; (void)value;
    atomic_fetch_add(&g_sim_msg_send_pulse_calls, 1);
    if (atomic_load(&g_sim_fail_pulse) != 0) {
        errno = EHOSTUNREACH;
        return -1;
    }
    pthread_mutex_lock(&g_sim_lock);
    int chid = (coid > 0 && coid < 256) ? g_sim_coid_to_chid[coid] : -1;
    pthread_mutex_unlock(&g_sim_lock);
    if (chid > 0 && chid < SIM_MAX_CH) {
        pthread_mutex_lock(&g_sim_ch[chid].mtx);
        size_t next_tail = (g_sim_ch[chid].p_tail + 1U) % 32U;
        if (next_tail != g_sim_ch[chid].p_head) {
            g_sim_ch[chid].pulse_codes[g_sim_ch[chid].p_tail] = code;
            g_sim_ch[chid].p_tail = next_tail;
        }
        pthread_cond_broadcast(&g_sim_ch[chid].cv);
        pthread_mutex_unlock(&g_sim_ch[chid].mtx);
    }
    return 0;
}

static int sim_wait_pulse_or_timeout(int chid, int* out_code) {
    bool armed = tls_recv_timeout_armed;
    uint64_t wait_ns = armed ? tls_recv_timeout_ns : 15000000ULL;
    tls_recv_timeout_armed = false;
    if (wait_ns > 15000000ULL) wait_ns = 15000000ULL;

    struct timespec abs_ts;
    clock_gettime(CLOCK_REALTIME, &abs_ts);
    abs_ts.tv_nsec += (long)wait_ns;
    while (abs_ts.tv_nsec >= 1000000000L) {
        abs_ts.tv_sec += 1;
        abs_ts.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&g_sim_ch[chid].mtx);
    while (g_sim_ch[chid].p_head == g_sim_ch[chid].p_tail && g_sim_ch[chid].active) {
        int rc = pthread_cond_timedwait(&g_sim_ch[chid].cv, &g_sim_ch[chid].mtx, &abs_ts);
        if (rc == ETIMEDOUT) {
            pthread_mutex_unlock(&g_sim_ch[chid].mtx);
            errno = ETIMEDOUT;
            return -1;
        }
    }
    if (g_sim_ch[chid].p_head != g_sim_ch[chid].p_tail) {
        *out_code = g_sim_ch[chid].pulse_codes[g_sim_ch[chid].p_head];
        g_sim_ch[chid].p_head = (g_sim_ch[chid].p_head + 1U) % 32U;
        pthread_mutex_unlock(&g_sim_ch[chid].mtx);
        return 0;
    }
    pthread_mutex_unlock(&g_sim_ch[chid].mtx);
    errno = EBADF;
    return -1;
}

int MsgReceive(int chid, void* msg, size_t bytes, void* info) {
    (void)info;
    int code = 0;
    if (chid > 0 && chid < SIM_MAX_CH) {
        if (sim_wait_pulse_or_timeout(chid, &code) == 0) {
            if (msg && bytes >= sizeof(struct _pulse)) {
                struct _pulse* p = (struct _pulse*)msg;
                p->code = (int8_t)code;
            }
            return 0;
        }
        return -1;
    }
    errno = EBADF;
    return -1;
}

int MsgReceivePulse(int chid, void* pulse, size_t bytes, void* info) {
    (void)info;
    int code = 0;
    if (chid > 0 && chid < SIM_MAX_CH) {
        if (sim_wait_pulse_or_timeout(chid, &code) == 0) {
            if (pulse && bytes >= sizeof(struct _pulse)) {
                struct _pulse* p = (struct _pulse*)pulse;
                p->code = (int8_t)code;
            }
            return 0;
        }
        return -1;
    }
    errno = EBADF;
    return -1;
}

int MsgReply(int rcvid, int status, const void* msg, size_t bytes) {
    (void)rcvid; (void)status; (void)msg; (void)bytes;
    return 0;
}

int MsgError(int rcvid, int error) {
    (void)rcvid; (void)error;
    return 0;
}

void write_flash_slogger(const void* arg0) {
    (void)arg0;
    atomic_fetch_add(&g_sim_flash_write_calls, 1);
}

static int sim_pthread_setschedparam(pthread_t t, int policy, const struct sched_param* p) {
    (void)t; (void)policy; (void)p;
    return 0;
}
static int sim_pthread_mutexattr_setprotocol(pthread_mutexattr_t* a, int proto) {
    (void)a; (void)proto;
    return 0;
}
static int sim_pthread_create(pthread_t* th, const pthread_attr_t* attr, void* (*fn)(void*), void* arg) {
    int idx = atomic_fetch_add(&g_sim_pthread_create_calls, 1);
    int limit = atomic_load(&g_sim_fail_create_after);
    if (limit >= 0 && idx >= limit) {
        return EAGAIN;
    }
    return pthread_create(th, attr, fn, arg);
}
static int sim_pthread_join(pthread_t th, void** retval) {
    int call_idx = atomic_fetch_add(&g_sim_pthread_join_calls, 1);
    sim_record_event(EV_PTHREAD_JOIN);
    if (call_idx == atomic_load(&g_sim_fail_join_call_idx)) {
        /* Simulated join failure leaves thread join unresolved for retry testing */
        return EINVAL;
    }
    return pthread_join(th, retval);
}

static void* sim_calloc(size_t nmemb, size_t size);

#define calloc sim_calloc
#define pthread_setschedparam sim_pthread_setschedparam
#define pthread_mutexattr_setprotocol sim_pthread_mutexattr_setprotocol
#define pthread_create sim_pthread_create
#define pthread_join sim_pthread_join

#include "preset0_remediated.c"

#undef calloc
#undef pthread_create
#undef pthread_join
#undef pthread_setschedparam
#undef pthread_mutexattr_setprotocol

static void* sim_calloc(size_t nmemb, size_t size) {
    if (atomic_load(&g_sim_fail_calloc) != 0) {
        errno = ENOMEM;
        return NULL;
    }
    return calloc(nmemb, size);
}

static void sim_reset_pipeline_globals_for_test(void) {
    sim_reset_neutrino();
    atomic_store(&g_shutdown_requested, 0);
    atomic_store(&g_tg_cleanup_failures, 0U);
    atomic_store(&g_channels_ready_mask, 0U);
    g_fusion_chid = -1;
    g_planner_chid = -1;
    g_logger_chid = -1;
    atomic_store(&g_tg_refs_g_fusion_chid, 0U);
    atomic_store(&g_tg_refs_g_planner_chid, 0U);
    atomic_store(&g_tg_refs_g_logger_chid, 0U);
    for (size_t i = 0U; i < TG_MAX_CLIENT_COIDS; i++) {
        atomic_store(&g_tg_client_coids[i].coid, -1);
        atomic_store(&g_tg_client_coids[i].ref_cnt, NULL);
    }
    assert(timeguard_lock_wake_table() == 0);
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        atomic_store(&g_tg_wake_coids[w].coid, -1);
        atomic_store(&g_tg_wake_coids[w].ref_cnt, NULL);
        g_tg_wake_fail_pass[w] = 0ULL;
    }
    TgWakeOverflowNode *ov = (TgWakeOverflowNode *)atomic_exchange(&g_tg_wake_overflow_head, (uintptr_t)0);
    while (ov != NULL) {
        TgWakeOverflowNode *nx = ov->next;
        free(ov);
        ov = nx;
    }
    atomic_store(&g_tg_wake_overflow_active, 0U);
    atomic_store(&g_tg_wake_pass_seq, 0ULL);
    (void)pthread_mutex_unlock(&g_tg_wake_lock);
    for (size_t i = 0U; i < TG_THREAD_COUNT; i++) {
        g_tg_thread_created[i] = false;
        atomic_store(&g_tg_thread_exited[i], 0);
    }
}

static atomic_int g_race_stop = ATOMIC_VAR_INIT(0);
static atomic_int g_race_in_use_when_destroyed = ATOMIC_VAR_INIT(0);

static void* sim_attach_race_worker(void* arg) {
    size_t slot_idx = (size_t)(uintptr_t)arg;
    for (int i = 0; i < 40 && atomic_load(&g_race_stop) == 0; i++) {
        int coid = -1;
        if (timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, slot_idx, &coid) == 0) {
            if (g_fusion_chid == -1) {
                atomic_fetch_add(&g_race_in_use_when_destroyed, 1);
            }
            sim_sleep_ms(1U);
            assert(timeguard_detach_coid(&coid, slot_idx, &g_tg_refs_g_fusion_chid) == 0);
        }
    }
    return NULL;
}

static void* sim_dummy_worker(void* arg) {
    size_t idx = (size_t)(uintptr_t)arg;
    while (atomic_load_explicit(&g_shutdown_requested, memory_order_acquire) == 0) {
        sim_sleep_ms(1U);
    }
    atomic_store_explicit(&g_tg_thread_exited[idx], 1, memory_order_release);
    return NULL;
}

static atomic_int g_self_join_guard_rc = ATOMIC_VAR_INIT(0);
static atomic_int g_self_join_guard_errno = ATOMIC_VAR_INIT(0);
static void* sim_self_shutdown_worker(void* arg) {
    size_t idx = (size_t)(uintptr_t)arg;
    while (!g_tg_thread_created[idx]) {
        sim_sleep_ms(1U);
    }
    errno = 0;
    int rc = timeguard_shutdown_lifecycle();
    atomic_store(&g_self_join_guard_errno, errno);
    atomic_store(&g_self_join_guard_rc, rc);
    atomic_store_explicit(&g_tg_thread_exited[idx], 1, memory_order_release);
    return NULL;
}

static atomic_int g_wake_race_go = ATOMIC_VAR_INIT(0);

typedef struct {
    int *chid_ptr;
    unsigned int ready_bit;
    atomic_uint *ref_cnt;
    int rc;
} SimPulseWorkerArg;

static void* sim_pulse_race_worker(void* arg) {
    SimPulseWorkerArg *w = (SimPulseWorkerArg *)arg;
    while (atomic_load(&g_wake_race_go) == 0) {
        sched_yield();
    }
    w->rc = timeguard_send_shutdown_pulse(w->chid_ptr, w->ready_bit, w->ref_cnt);
    return NULL;
}

typedef struct {
    atomic_uint *filter_ref_cnt;
    int iterations;
    int last_rc;
} SimCleanupWorkerArg;

static void* sim_cleanup_race_worker(void* arg) {
    SimCleanupWorkerArg *w = (SimCleanupWorkerArg *)arg;
    while (atomic_load(&g_wake_race_go) == 0) {
        sched_yield();
    }
    for (int i = 0; i < w->iterations; i++) {
        w->last_rc = timeguard_detach_pending_wake_coids(w->filter_ref_cnt);
        sim_sleep_ms(1U);
    }
    return NULL;
}

int main(void) {
    /* TEST A & B & C:
     * A: ConnectDetach failure preserves COID, slot association, and ref_cnt.
     * B: Successful retry clears COID, clears association, and decrements ref_cnt once.
     * C: Repeated cleanup (including stale local COID & timeguard_detach_remaining_connections) never double-detaches or double-decrements.
     */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = 77;
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    int test_coid = -1;
    assert(timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 0U, &test_coid) == 0);
    int saved_coid = test_coid;
    assert(saved_coid >= 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);

    /* Invalid negative COID (< -1) must fail with EINVAL without touching ref_cnt or ConnectDetach */
    int invalid_coid = -5;
    errno = 0;
    assert(timeguard_detach_coid(&invalid_coid, 0U, &g_tg_refs_g_fusion_chid) == -1);
    assert(errno == EINVAL);
    assert(invalid_coid == -5);
    assert(atomic_load(&g_sim_connect_detach_calls) == 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);

    /* Test A: Failed ConnectDetach preserves both local COID, tracked slot COID, ref_cnt pointer, and ref_cnt == 1 */
    atomic_store(&g_sim_fail_detach, 1);
    assert(timeguard_detach_coid(&test_coid, 0U, &g_tg_refs_g_fusion_chid) == -1);
    assert(test_coid == saved_coid);
    assert(atomic_load(&g_tg_client_coids[0].coid) == saved_coid);
    assert(g_tg_client_coids[0].ref_cnt == &g_tg_refs_g_fusion_chid);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(atomic_load(&g_tg_cleanup_failures) >= 1U);
    /* Also verify timeguard_detach_remaining_connections preserves COID & ref_cnt when ConnectDetach fails */
    assert(timeguard_detach_remaining_connections() == -1);
    assert(atomic_load(&g_tg_client_coids[0].coid) == saved_coid);
    assert(g_tg_client_coids[0].ref_cnt == &g_tg_refs_g_fusion_chid);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    /* Restart must be rejected while COID & cleanup failure remain unresolved (Test G subcase) */
    errno = 0;
    assert(timeguard_start_pipeline() == -1);
    assert(errno == EBUSY);
    assert(atomic_load(&g_sim_pthread_create_calls) == 0);

    /* Test B: Successful retry clears COID & slot association and decrements ref_cnt exactly once */
    atomic_store(&g_sim_fail_detach, 0);
    int stale_copy = saved_coid;
    int detach_calls_before_retry = atomic_load(&g_sim_connect_detach_calls);
    assert(timeguard_detach_coid(&test_coid, 0U, &g_tg_refs_g_fusion_chid) == 0);
    assert(test_coid == -1);
    assert(atomic_load(&g_tg_client_coids[0].coid) == -1);
    assert(g_tg_client_coids[0].ref_cnt == NULL);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_calls_before_retry + 1);

    /* Test C: Repeated cleanup (including stale copy & remaining-connections sweep) never double-detaches or double-decrements */
    int detach_calls_after_retry = atomic_load(&g_sim_connect_detach_calls);
    assert(timeguard_detach_coid(&test_coid, 0U, &g_tg_refs_g_fusion_chid) == 0);
    assert(timeguard_detach_coid(&stale_copy, 0U, &g_tg_refs_g_fusion_chid) == 0);
    assert(stale_copy == -1);
    assert(timeguard_detach_remaining_connections() == 0);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_calls_after_retry);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);

    /* Also verify timeguard_detach_remaining_connections() retry path when it performs the recovery itself */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = 88;
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    int rem_coid = -1;
    assert(timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 1U, &rem_coid) == 0);
    atomic_store(&g_sim_fail_detach, 1);
    assert(timeguard_detach_remaining_connections() == -1);
    assert(atomic_load(&g_tg_client_coids[1].coid) == rem_coid);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    atomic_store(&g_sim_fail_detach, 0);
    assert(timeguard_detach_remaining_connections() == 0);
    assert(atomic_load(&g_tg_client_coids[1].coid) == -1);
    assert(g_tg_client_coids[1].ref_cnt == NULL);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);

    /* TEST D & E & F & G:
     * D: One pthread_join failure prevents ALL remaining-connection detachment.
     * E: One pthread_join failure prevents EVERY ChannelDestroy call.
     * G: Restart is rejected when previous cleanup remains incomplete (preserving existing chid & failures).
     * F: Retry after join resolves joins -> detaches remaining COIDs -> destroys channels in strict order, then allows clean restart.
     */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    g_planner_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID | TG_CH_READY_G_PLANNER_CHID);
    int held_coid = -1;
    assert(timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 0U, &held_coid) == 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    atomic_store(&g_sim_watched_coid, held_coid);
    atomic_store(&g_sim_watched_coid_detach_calls, 0);

    /* Start two dummy worker threads */
    assert(pthread_create(&g_tg_threads[0], NULL, sim_dummy_worker, (void*)(uintptr_t)0U) == 0);
    g_tg_thread_created[0] = true;
    assert(pthread_create(&g_tg_threads[1], NULL, sim_dummy_worker, (void*)(uintptr_t)1U) == 0);
    g_tg_thread_created[1] = true;

    /* Fail ONLY the first pthread_join call (call index 0), while second thread (call index 1) joins normally */
    atomic_store(&g_sim_fail_join_call_idx, 0);
    int saved_fusion_chid = g_fusion_chid;
    int saved_planner_chid = g_planner_chid;
    assert(timeguard_shutdown_lifecycle() == -1);
    assert(atomic_load(&g_sim_pthread_join_calls) == 2); /* Both created threads attempted */
    assert(g_tg_thread_created[0] == true);
    assert(g_tg_thread_created[1] == false);
    /* REQ D: One pthread_join failure prevented ALL remaining-connection detachment */
    assert(atomic_load(&g_sim_watched_coid_detach_calls) == 0);
    assert(atomic_load(&g_tg_client_coids[0].coid) == held_coid);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    /* REQ E: One pthread_join failure prevented EVERY ChannelDestroy call */
    assert(atomic_load(&g_sim_channel_destroy_calls) == 0);
    assert(g_fusion_chid == saved_fusion_chid);
    assert(g_planner_chid == saved_planner_chid);
    assert(atomic_load(&g_tg_cleanup_failures) > 0U);

    /* REQ G: Restart MUST be rejected when previous cleanup remains incomplete; existing channels & cleanup failures must NOT be overwritten */
    errno = 0;
    assert(timeguard_start_pipeline() == -1);
    assert(errno == EBUSY);
    assert(g_fusion_chid == saved_fusion_chid);
    assert(g_planner_chid == saved_planner_chid);
    assert(atomic_load(&g_tg_cleanup_failures) > 0U);
    assert(atomic_load(&g_sim_pthread_create_calls) == 0);

    /* REQ F: Now clear join fault and retry timeguard_shutdown_lifecycle() -> join -> detach -> ChannelDestroy in strict order */
    pthread_mutex_lock(&g_sim_lock);
    g_sim_event_count = 0U;
    pthread_mutex_unlock(&g_sim_lock);
    atomic_store(&g_sim_fail_join_call_idx, -1);
    assert(timeguard_shutdown_lifecycle() == 0);
    assert(g_tg_thread_created[0] == false);
    assert(atomic_load(&g_tg_client_coids[0].coid) == -1);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(g_fusion_chid == -1 && g_planner_chid == -1);
    assert(atomic_load(&g_tg_cleanup_failures) == 0U);
    assert(atomic_load(&g_sim_watched_coid_detach_calls) == 1);
    assert(atomic_load(&g_sim_channel_destroy_calls) == 2);
    int p_join_idx = -1, p_detach_idx = -1, p_destroy_idx = -1;
    for (size_t i = 0U; i < g_sim_event_count; i++) {
        if (g_sim_events[i] == EV_PTHREAD_JOIN && p_join_idx == -1) p_join_idx = (int)i;
        if (g_sim_events[i] == EV_CONNECT_DETACH && p_detach_idx == -1) p_detach_idx = (int)i;
        if (g_sim_events[i] == EV_CHANNEL_DESTROY && p_destroy_idx == -1) p_destroy_idx = (int)i;
    }
    assert(p_join_idx >= 0 && p_detach_idx > p_join_idx && p_destroy_idx > p_detach_idx);

    /* Self-join guard: worker thread invoking timeguard_shutdown_lifecycle() must fail EDEADLK without calling pthread_join on itself */
    sim_reset_pipeline_globals_for_test();
    atomic_store(&g_self_join_guard_rc, 0);
    atomic_store(&g_self_join_guard_errno, 0);
    assert(pthread_create(&g_tg_threads[0], NULL, sim_self_shutdown_worker, (void*)(uintptr_t)0U) == 0);
    g_tg_thread_created[0] = true;
    while (atomic_load(&g_tg_thread_exited[0]) == 0) {
        sim_sleep_ms(1U);
    }
    assert(atomic_load(&g_self_join_guard_rc) == -1);
    assert(atomic_load(&g_self_join_guard_errno) == EDEADLK);
    assert(atomic_load(&g_sim_pthread_join_calls) == 0);
    assert(timeguard_shutdown_lifecycle() == 0);

    /* Concurrent attach vs destroy race + non-destructive ChannelDestroy refcount preservation */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = 42;
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    atomic_store(&g_tg_refs_g_fusion_chid, 1U);
    errno = 0;
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == -1);
    assert(errno == EBUSY);
    assert(g_fusion_chid == 42);
    assert(atomic_load(&g_sim_channel_destroy_calls) == 0);
    atomic_store(&g_tg_refs_g_fusion_chid, 0U);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);

    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    atomic_store(&g_race_stop, 0);
    atomic_store(&g_race_in_use_when_destroyed, 0);
    pthread_t w1, w2;
    assert(pthread_create(&w1, NULL, sim_attach_race_worker, (void*)(uintptr_t)0U) == 0);
    assert(pthread_create(&w2, NULL, sim_attach_race_worker, (void*)(uintptr_t)1U) == 0);
    sim_sleep_ms(6U);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 200U) == 0);
    atomic_store(&g_race_stop, 1);
    assert(pthread_join(w1, NULL) == 0);
    assert(pthread_join(w2, NULL) == 0);
    assert(atomic_load(&g_race_in_use_when_destroyed) == 0);

    /* Full pipeline start + active run + central shutdown ordering + failed pulse recovery + partial startup rollback */
    sim_reset_pipeline_globals_for_test();
    assert(timeguard_start_pipeline() == 0);
    sim_sleep_ms(25U);
    assert(timeguard_shutdown_lifecycle() == 0);
    assert(atomic_load(&g_tg_cleanup_failures) == 0U);
    assert(atomic_load(&g_sim_pthread_join_calls) == (int)TG_THREAD_COUNT);
    assert(g_fusion_chid == -1 && g_planner_chid == -1 && g_logger_chid == -1);

    /* Failed shutdown pulse still wakes all servers/logger via bounded 50 ms _NTO_TIMEOUT_RECEIVE, joins all, and cleans up */
    sim_reset_pipeline_globals_for_test();
    assert(timeguard_start_pipeline() == 0);
    sim_sleep_ms(15U);
    atomic_store(&g_sim_fail_pulse, 1);
    assert(timeguard_shutdown_lifecycle() == -1);
    assert(atomic_load(&g_tg_cleanup_failures) > 0U);
    assert(atomic_load(&g_sim_pthread_join_calls) == (int)TG_THREAD_COUNT);
    assert(g_fusion_chid == -1 && g_planner_chid == -1 && g_logger_chid == -1);
    /* Restart rejected while cleanup failure from failed pulse remains unacknowledged */
    assert(timeguard_start_pipeline() == -1);

    /* Partial startup failure after 2 threads rolls back cleanly and allows subsequent clean start */
    sim_reset_pipeline_globals_for_test();
    atomic_store(&g_sim_fail_create_after, 2);
    assert(timeguard_start_pipeline() == -1);
    assert(atomic_load(&g_sim_pthread_join_calls) == 2);
    assert(g_fusion_chid == -1 && g_planner_chid == -1 && g_logger_chid == -1);
    atomic_store(&g_sim_fail_create_after, -1);
    assert(timeguard_start_pipeline() == 0);
    sim_sleep_ms(10U);
    assert(timeguard_shutdown_lifecycle() == 0);

    /* TEST H: Failed shutdown-wake ConnectDetach(wake_coid) preserves ref_cnt, cleanup failure, blocks ChannelDestroy(), and recovers cleanly on retry */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    atomic_store(&g_sim_fail_detach, 1);
    assert(timeguard_send_shutdown_pulse(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid) == -1);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(atomic_load(&g_tg_cleanup_failures) >= 1U);
    assert(atomic_load(&g_tg_wake_coids[0].coid) >= 0);
    assert(g_tg_wake_coids[0].ref_cnt == &g_tg_refs_g_fusion_chid);
    /* Retry send_shutdown_pulse while still failing must NOT open duplicate wake COIDs or inflate ref_cnt */
    int attach_calls_before_wake_retry = atomic_load(&g_sim_connect_attach_calls);
    assert(timeguard_send_shutdown_pulse(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid) == -1);
    assert(atomic_load(&g_sim_connect_attach_calls) == attach_calls_before_wake_retry);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    /* Failed wake-up cleanup must prevent unsafe ChannelDestroy() */
    errno = 0;
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == -1);
    assert(errno == EBUSY);
    assert(g_fusion_chid != -1);
    assert(atomic_load(&g_sim_channel_destroy_calls) == 0);
    /* Clear fault and recover pending wake COID without double-decrement or leak */
    atomic_store(&g_sim_fail_detach, 0);
    assert(timeguard_send_shutdown_pulse(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid) == 0);
    assert(atomic_load(&g_tg_wake_coids[0].coid) == -1);
    assert(g_tg_wake_coids[0].ref_cnt == NULL);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(timeguard_detach_remaining_connections() == 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);
    assert(g_fusion_chid == -1);

    /* TEST I: Failed remaining-connection detachment in timeguard_shutdown_lifecycle() aborts ALL ChannelDestroy() calls and permits clean retry */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    g_planner_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID | TG_CH_READY_G_PLANNER_CHID);
    int held_coid2 = -1;
    assert(timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 0U, &held_coid2) == 0);
    int saved_fus2 = g_fusion_chid;
    int saved_pln2 = g_planner_chid;
    atomic_store(&g_sim_fail_detach, 1);
    assert(timeguard_shutdown_lifecycle() == -1);
    assert(atomic_load(&g_sim_channel_destroy_calls) == 0);
    assert(g_fusion_chid == saved_fus2 && g_planner_chid == saved_pln2);
    assert(atomic_load(&g_tg_client_coids[0].coid) == held_coid2);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) >= 1U);
    assert(atomic_load(&g_tg_cleanup_failures) > 0U);
    errno = 0;
    assert(timeguard_start_pipeline() == -1);
    assert(errno == EBUSY);
    /* Retry after clearing detach fault completes remaining detach + ChannelDestroy() cleanly */
    atomic_store(&g_sim_fail_detach, 0);
    assert(timeguard_shutdown_lifecycle() == 0);
    assert(atomic_load(&g_tg_client_coids[0].coid) == -1);
    assert(atomic_load(&g_tg_wake_coids[0].coid) == -1);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U && atomic_load(&g_tg_refs_g_planner_chid) == 0U);
    assert(g_fusion_chid == -1 && g_planner_chid == -1);
    assert(atomic_load(&g_sim_channel_destroy_calls) == 2);
    assert(atomic_load(&g_tg_cleanup_failures) == 0U);

    /* TEST J: timeguard_detach_coid() rejects mismatched ref_cnt (EINVAL) without detaching or decrementing wrong channel */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    int mm_coid = -1;
    assert(timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 0U, &mm_coid) == 0);
    atomic_store(&g_tg_refs_g_planner_chid, 1U);
    int detach_calls_before_mm = atomic_load(&g_sim_connect_detach_calls);
    errno = 0;
    assert(timeguard_detach_coid(&mm_coid, 0U, &g_tg_refs_g_planner_chid) == -1);
    assert(errno == EINVAL);
    assert(mm_coid != -1);
    assert(atomic_load(&g_tg_client_coids[0].coid) == mm_coid);
    assert(g_tg_client_coids[0].ref_cnt == &g_tg_refs_g_fusion_chid);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_calls_before_mm);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 1U);
    assert(timeguard_detach_coid(&mm_coid, 0U, &g_tg_refs_g_fusion_chid) == 0);
    assert(mm_coid == -1);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 1U);

    /* TEST K: timeguard_detach_coid() rejects NULL/non-NULL ref_cnt mismatches strictly */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    int null_tracked_coid = ConnectAttach(0, 0, g_fusion_chid, _NTO_SIDE_CHANNEL, 0);
    assert(null_tracked_coid >= 0);
    int saved_null_tracked = null_tracked_coid;
    g_tg_client_coids[0].ref_cnt = NULL;
    atomic_store(&g_tg_client_coids[0].coid, null_tracked_coid);
    atomic_store(&g_tg_refs_g_planner_chid, 1U);
    int detach_before_k1 = atomic_load(&g_sim_connect_detach_calls);
    errno = 0;
    assert(timeguard_detach_coid(&null_tracked_coid, 0U, &g_tg_refs_g_planner_chid) == -1);
    assert(errno == EINVAL);
    assert(null_tracked_coid == saved_null_tracked);
    assert(atomic_load(&g_tg_client_coids[0].coid) == saved_null_tracked);
    assert(g_tg_client_coids[0].ref_cnt == NULL);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_before_k1);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 1U);
    /* Detach same slot with exact NULL ref_cnt succeeds without modifying unrelated counter */
    assert(timeguard_detach_coid(&null_tracked_coid, 0U, NULL) == 0);
    assert(null_tracked_coid == -1);
    assert(atomic_load(&g_tg_client_coids[0].coid) == -1);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 1U);
    /* Conversely, non-NULL tracked_ref must reject supplied NULL ref_cnt without detaching or decrementing */
    int null_arg_coid = -1;
    assert(timeguard_acquire_channel_coid(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 0U, &null_arg_coid) == 0);
    int detach_before_k2 = atomic_load(&g_sim_connect_detach_calls);
    errno = 0;
    assert(timeguard_detach_coid(&null_arg_coid, 0U, NULL) == -1);
    assert(errno == EINVAL);
    assert(null_arg_coid != -1);
    assert(atomic_load(&g_tg_client_coids[0].coid) == null_arg_coid);
    assert(g_tg_client_coids[0].ref_cnt == &g_tg_refs_g_fusion_chid);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_before_k2);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(timeguard_detach_coid(&null_arg_coid, 0U, &g_tg_refs_g_fusion_chid) == 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);

    /* TEST L: Full g_tg_wake_coids table uses overflow tracking, preserves ref_cnt & blocks ChannelDestroy/start, and recovers cleanly on retry */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        g_tg_wake_coids[w].ref_cnt = &g_tg_refs_g_planner_chid;
        atomic_store(&g_tg_wake_coids[w].coid, 200 + (int)w);
    }
    atomic_store(&g_tg_refs_g_planner_chid, (unsigned int)TG_WAKE_COID_SLOTS);
    atomic_store(&g_sim_fail_detach, 1);
    assert(timeguard_send_shutdown_pulse(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid) == -1);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(atomic_load(&g_tg_wake_overflow_active) == 1U);
    assert(atomic_load(&g_tg_wake_overflow_head) != (uintptr_t)0);
    assert(atomic_load(&g_tg_cleanup_failures) >= 1U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == (unsigned int)TG_WAKE_COID_SLOTS);
    /* Blocked ChannelDestroy() & restart while overflow wake COID remains open */
    errno = 0;
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == -1);
    assert(errno == EBUSY);
    assert(g_fusion_chid != -1);
    assert(atomic_load(&g_sim_channel_destroy_calls) == 0);
    errno = 0;
    assert(timeguard_start_pipeline() == -1);
    assert(errno == EBUSY);
    /* Retry send_shutdown_pulse while still failing must NOT open duplicate wake COIDs or increment ref_cnt */
    int attach_before_ov_retry = atomic_load(&g_sim_connect_attach_calls);
    assert(timeguard_send_shutdown_pulse(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid) == -1);
    assert(atomic_load(&g_sim_connect_attach_calls) == attach_before_ov_retry);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(atomic_load(&g_tg_wake_overflow_active) == 1U);
    /* Clear fault and recover pending overflow wake COID cleanly without double detach or double decrement */
    atomic_store(&g_sim_fail_detach, 0);
    int detach_before_ov_recover = atomic_load(&g_sim_connect_detach_calls);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_fusion_chid) == 0);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_before_ov_recover + 1);
    assert(atomic_load(&g_tg_wake_overflow_active) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_head) == (uintptr_t)0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == (unsigned int)TG_WAKE_COID_SLOTS);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_fusion_chid) == 0);
    assert(atomic_load(&g_sim_connect_detach_calls) == detach_before_ov_recover + 1);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);
    assert(g_fusion_chid == -1);
    assert(timeguard_detach_pending_wake_coids(NULL) == 0);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 0U);

    /* TEST M: calloc() OOM failure on full static table fails BEFORE ConnectAttach() without losing COID or inflating ref_cnt */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    assert(timeguard_lock_wake_table() == 0);
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        atomic_store(&g_tg_wake_coids[w].ref_cnt, &g_tg_refs_g_planner_chid);
        atomic_store(&g_tg_wake_coids[w].coid, 200 + (int)w);
    }
    (void)pthread_mutex_unlock(&g_tg_wake_lock);
    atomic_store(&g_tg_refs_g_planner_chid, (unsigned int)TG_WAKE_COID_SLOTS);
    atomic_store(&g_sim_fail_calloc, 1);
    atomic_store(&g_sim_fail_detach, 1);
    int attach_before_oom = atomic_load(&g_sim_connect_attach_calls);
    errno = 0;
    assert(timeguard_send_shutdown_pulse(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid) == -1);
    assert(errno == ENOMEM);
    assert(atomic_load(&g_sim_connect_attach_calls) == attach_before_oom);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_active) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_head) == (uintptr_t)0);
    assert(atomic_load(&g_tg_cleanup_failures) >= 1U);
    errno = 0;
    assert(timeguard_start_pipeline() == -1);
    assert(errno == EBUSY);
    atomic_store(&g_sim_fail_calloc, 0);
    atomic_store(&g_sim_fail_detach, 0);
    assert(timeguard_detach_pending_wake_coids(NULL) == 0);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 0U);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);

    /* TEST N: Multi-threaded concurrent wake-slot reservation & static table exhaustion (zero lost COIDs, blocked destroy/start, exact recovery) */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    g_planner_chid = ChannelCreate(0);
    g_logger_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID | TG_CH_READY_G_PLANNER_CHID | TG_CH_READY_G_LOGGER_CHID);
    atomic_uint n_static_hold_ref = ATOMIC_VAR_INIT((unsigned int)(TG_WAKE_COID_SLOTS - 1U));
    assert(timeguard_lock_wake_table() == 0);
    for (size_t w = 0U; w + 1U < TG_WAKE_COID_SLOTS; w++) {
        atomic_store(&g_tg_wake_coids[w].ref_cnt, &n_static_hold_ref);
        atomic_store(&g_tg_wake_coids[w].coid, 210 + (int)w);
    }
    (void)pthread_mutex_unlock(&g_tg_wake_lock);
    atomic_uint n_extra_refs[3] = {
        ATOMIC_VAR_INIT(0U),
        ATOMIC_VAR_INIT(0U),
        ATOMIC_VAR_INIT(0U)
    };
    atomic_uint *n_worker_refs[6] = {
        &g_tg_refs_g_fusion_chid,
        &g_tg_refs_g_planner_chid,
        &g_tg_refs_g_logger_chid,
        &n_extra_refs[0],
        &n_extra_refs[1],
        &n_extra_refs[2]
    };
    atomic_store(&g_sim_fail_detach, 1);
    atomic_store(&g_sim_slow_wake_ops, 1);
    atomic_store(&g_wake_race_go, 0);
    pthread_t pulse_threads[6];
    SimPulseWorkerArg pulse_args[6];
    for (int i = 0; i < 6; i++) {
        int m = i % 3;
        pulse_args[i].chid_ptr = (m == 0) ? &g_fusion_chid : ((m == 1) ? &g_planner_chid : &g_logger_chid);
        pulse_args[i].ready_bit = (m == 0) ? TG_CH_READY_G_FUSION_CHID : ((m == 1) ? TG_CH_READY_G_PLANNER_CHID : TG_CH_READY_G_LOGGER_CHID);
        pulse_args[i].ref_cnt = n_worker_refs[i];
        pulse_args[i].rc = 0;
        assert(pthread_create(&pulse_threads[i], NULL, sim_pulse_race_worker, &pulse_args[i]) == 0);
    }
    atomic_store(&g_wake_race_go, 1);
    for (int i = 0; i < 6; i++) {
        assert(pthread_join(pulse_threads[i], NULL) == 0);
        assert(pulse_args[i].rc == -1);
    }
    atomic_store(&g_sim_slow_wake_ops, 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 1U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 1U);
    assert(atomic_load(&g_tg_refs_g_logger_chid) == 1U);
    assert(atomic_load(&n_extra_refs[0]) == 1U);
    assert(atomic_load(&n_extra_refs[1]) == 1U);
    assert(atomic_load(&n_extra_refs[2]) == 1U);
    assert(atomic_load(&n_static_hold_ref) == (unsigned int)(TG_WAKE_COID_SLOTS - 1U));
    assert(timeguard_lock_wake_table() == 0);
    unsigned int static_pending = 0U;
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        if (atomic_load(&g_tg_wake_coids[w].coid) >= 0) static_pending++;
    }
    (void)pthread_mutex_unlock(&g_tg_wake_lock);
    assert(static_pending + atomic_load(&g_tg_wake_overflow_active) == (unsigned int)(TG_WAKE_COID_SLOTS - 1U + 6U));
    assert(atomic_load(&g_tg_wake_overflow_active) == 5U);
    /* ChannelDestroy & start_pipeline remain blocked while wake COIDs are pending */
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == -1);
    assert(timeguard_destroy_channel(&g_planner_chid, TG_CH_READY_G_PLANNER_CHID, &g_tg_refs_g_planner_chid, 5U) == -1);
    assert(timeguard_destroy_channel(&g_logger_chid, TG_CH_READY_G_LOGGER_CHID, &g_tg_refs_g_logger_chid, 5U) == -1);
    assert(timeguard_start_pipeline() == -1);
    /* Recover all pending COIDs cleanly */
    atomic_store(&g_sim_fail_detach, 0);
    int detach_ok_before_n = atomic_load(&g_sim_connect_detach_ok_calls);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_fusion_chid) == 0);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 1U);
    assert(timeguard_detach_pending_wake_coids(NULL) == 0);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 0U);
    assert(atomic_load(&g_tg_refs_g_logger_chid) == 0U);
    assert(atomic_load(&n_extra_refs[0]) == 0U);
    assert(atomic_load(&n_extra_refs[1]) == 0U);
    assert(atomic_load(&n_extra_refs[2]) == 0U);
    assert(atomic_load(&n_static_hold_ref) == 0U);
    assert(atomic_load(&g_sim_connect_detach_ok_calls) == detach_ok_before_n + (int)(TG_WAKE_COID_SLOTS - 1U + 6U));
    assert(atomic_load(&g_tg_wake_overflow_active) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_head) == (uintptr_t)0);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);
    assert(timeguard_destroy_channel(&g_planner_chid, TG_CH_READY_G_PLANNER_CHID, &g_tg_refs_g_planner_chid, 5U) == 0);
    assert(timeguard_destroy_channel(&g_logger_chid, TG_CH_READY_G_LOGGER_CHID, &g_tg_refs_g_logger_chid, 5U) == 0);

    /* TEST O: Multi-threaded concurrent cleanup & retry of the SAME pending wake COIDs (no double detach or double decrement) */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID);
    assert(timeguard_lock_wake_table() == 0);
    /* Fill static slots with logger placeholders except slot 0 which holds fusion, plus 1 overflow fusion node */
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        atomic_store(&g_tg_wake_coids[w].ref_cnt, (w == 0U) ? &g_tg_refs_g_fusion_chid : &g_tg_refs_g_logger_chid);
        atomic_store(&g_tg_wake_coids[w].coid, 220 + (int)w);
    }
    TgWakeOverflowNode *ov_o = (TgWakeOverflowNode *)calloc(1U, sizeof(TgWakeOverflowNode));
    assert(ov_o != NULL);
    ov_o->coid = 250;
    ov_o->ref_cnt = &g_tg_refs_g_fusion_chid;
    ov_o->last_fail_pass = 0ULL;
    ov_o->next = NULL;
    atomic_store(&g_tg_wake_overflow_head, (uintptr_t)ov_o);
    atomic_store(&g_tg_wake_overflow_active, 1U);
    (void)pthread_mutex_unlock(&g_tg_wake_lock);
    atomic_store(&g_tg_refs_g_fusion_chid, 2U);
    atomic_store(&g_tg_refs_g_logger_chid, (unsigned int)(TG_WAKE_COID_SLOTS - 1U));
    atomic_store(&g_sim_fail_detach, 1);
    atomic_store(&g_sim_slow_wake_ops, 1);
    atomic_store(&g_sim_connect_detach_ok_calls, 0);
    atomic_store(&g_wake_race_go, 0);
    pthread_t same_clean_threads[4];
    SimCleanupWorkerArg same_clean_args[4];
    for (int i = 0; i < 4; i++) {
        same_clean_args[i].filter_ref_cnt = &g_tg_refs_g_fusion_chid;
        same_clean_args[i].iterations = 12;
        same_clean_args[i].last_rc = 0;
        assert(pthread_create(&same_clean_threads[i], NULL, sim_cleanup_race_worker, &same_clean_args[i]) == 0);
    }
    atomic_store(&g_wake_race_go, 1);
    sim_sleep_ms(4U);
    atomic_store(&g_sim_fail_detach, 0);
    for (int i = 0; i < 4; i++) {
        assert(pthread_join(same_clean_threads[i], NULL) == 0);
    }
    atomic_store(&g_sim_slow_wake_ops, 0);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_fusion_chid) == 0);
    assert(atomic_load(&g_sim_connect_detach_ok_calls) == 2);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_active) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_head) == (uintptr_t)0);
    assert(atomic_load(&g_tg_refs_g_logger_chid) == (unsigned int)(TG_WAKE_COID_SLOTS - 1U));
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_logger_chid) == 0);

    /* TEST P: Multi-threaded concurrent cleanup with DIFFERENT ref_cnt filters preserves overflow visibility across filters */
    sim_reset_pipeline_globals_for_test();
    g_fusion_chid = ChannelCreate(0);
    g_planner_chid = ChannelCreate(0);
    g_logger_chid = ChannelCreate(0);
    atomic_store(&g_channels_ready_mask, TG_CH_READY_G_FUSION_CHID | TG_CH_READY_G_PLANNER_CHID | TG_CH_READY_G_LOGGER_CHID);
    assert(timeguard_lock_wake_table() == 0);
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        atomic_store(&g_tg_wake_coids[w].ref_cnt, (w % 2U == 0U) ? &g_tg_refs_g_fusion_chid : &g_tg_refs_g_planner_chid);
        atomic_store(&g_tg_wake_coids[w].coid, 230 + (int)w);
    }
    /* Interleave 4 overflow nodes across fusion, planner, and logger */
    atomic_uint *ov_refs[4] = {
        &g_tg_refs_g_fusion_chid,
        &g_tg_refs_g_planner_chid,
        &g_tg_refs_g_logger_chid,
        &g_tg_refs_g_fusion_chid
    };
    for (int k = 0; k < 4; k++) {
        TgWakeOverflowNode *n = (TgWakeOverflowNode *)calloc(1U, sizeof(TgWakeOverflowNode));
        assert(n != NULL);
        n->coid = 240 + k;
        n->ref_cnt = ov_refs[k];
        n->last_fail_pass = 0ULL;
        n->next = (TgWakeOverflowNode *)atomic_load(&g_tg_wake_overflow_head);
        atomic_store(&g_tg_wake_overflow_head, (uintptr_t)n);
        atomic_fetch_add(&g_tg_wake_overflow_active, 1U);
        atomic_fetch_add(ov_refs[k], 1U);
    }
    for (size_t w = 0U; w < TG_WAKE_COID_SLOTS; w++) {
        atomic_fetch_add((w % 2U == 0U) ? &g_tg_refs_g_fusion_chid : &g_tg_refs_g_planner_chid, 1U);
    }
    (void)pthread_mutex_unlock(&g_tg_wake_lock);
    unsigned int total_p_coids = (unsigned int)TG_WAKE_COID_SLOTS + 4U;
    atomic_store(&g_sim_fail_detach, 1);
    atomic_store(&g_sim_slow_wake_ops, 1);
    atomic_store(&g_sim_connect_detach_ok_calls, 0);
    atomic_store(&g_wake_race_go, 0);
    pthread_t filter_threads[3];
    SimCleanupWorkerArg filter_args[3] = {
        { &g_tg_refs_g_fusion_chid, 12, 0 },
        { &g_tg_refs_g_planner_chid, 12, 0 },
        { &g_tg_refs_g_logger_chid, 12, 0 }
    };
    for (int i = 0; i < 3; i++) {
        assert(pthread_create(&filter_threads[i], NULL, sim_cleanup_race_worker, &filter_args[i]) == 0);
    }
    atomic_store(&g_wake_race_go, 1);
    sim_sleep_ms(4U);
    atomic_store(&g_sim_fail_detach, 0);
    for (int i = 0; i < 3; i++) {
        assert(pthread_join(filter_threads[i], NULL) == 0);
    }
    atomic_store(&g_sim_slow_wake_ops, 0);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_fusion_chid) == 0);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_planner_chid) == 0);
    assert(timeguard_detach_pending_wake_coids(&g_tg_refs_g_logger_chid) == 0);
    assert(atomic_load(&g_sim_connect_detach_ok_calls) == (int)total_p_coids);
    assert(atomic_load(&g_tg_refs_g_fusion_chid) == 0U);
    assert(atomic_load(&g_tg_refs_g_planner_chid) == 0U);
    assert(atomic_load(&g_tg_refs_g_logger_chid) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_active) == 0U);
    assert(atomic_load(&g_tg_wake_overflow_head) == (uintptr_t)0);
    assert(timeguard_destroy_channel(&g_fusion_chid, TG_CH_READY_G_FUSION_CHID, &g_tg_refs_g_fusion_chid, 5U) == 0);
    assert(timeguard_destroy_channel(&g_planner_chid, TG_CH_READY_G_PLANNER_CHID, &g_tg_refs_g_planner_chid, 5U) == 0);
    assert(timeguard_destroy_channel(&g_logger_chid, TG_CH_READY_G_LOGGER_CHID, &g_tg_refs_g_logger_chid, 5U) == 0);

    printf("SIM_ALL_OK\\n");
    return 0;
}
`;

    const harnessPath = path.join(tmpDir, 'sim_harness.c');
    const binPath = path.join(tmpDir, 'sim_harness');
    fs.writeFileSync(harnessPath, harnessCode, 'utf8');

    const compile = spawnSync(
      'gcc',
      ['-std=c11', '-Wall', '-Wextra', '-Werror', '-pthread', '-I', tmpDir, harnessPath, '-o', binPath],
      { encoding: 'utf8' }
    );
    assert.equal(compile.status, 0, `Lifecycle sim compile failed:\n${compile.stderr}`);

    const run = spawnSync(binPath, [], { encoding: 'utf8', timeout: 15000 });
    assert.equal(run.status, 0, `Lifecycle sim run failed (status=${run.status}):\nstdout=${run.stdout}\nstderr=${run.stderr}`);
    assert.match(run.stdout, /SIM_ALL_OK/);

    // Verify ThreadSanitizer (-fsanitize=thread) if supported on host compiler
    const tsanBinPath = path.join(tmpDir, 'sim_harness_tsan');
    const tsanCompile = spawnSync(
      'gcc',
      ['-std=c11', '-O1', '-g', '-Wall', '-Wextra', '-Werror', '-fsanitize=thread', '-pthread', '-I', tmpDir, harnessPath, '-o', tsanBinPath],
      { encoding: 'utf8' }
    );
    if (tsanCompile.status === 0) {
      const tsanRun = spawnSync(tsanBinPath, [], { encoding: 'utf8', timeout: 30000 });
      assert.equal(tsanRun.status, 0, `ThreadSanitizer run failed (status=${tsanRun.status}):\nstdout=${tsanRun.stdout}\nstderr=${tsanRun.stderr}`);
      assert.doesNotMatch(tsanRun.stderr, /WARNING: ThreadSanitizer/i, `ThreadSanitizer reported data race:\n${tsanRun.stderr}`);
      assert.match(tsanRun.stdout, /SIM_ALL_OK/);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('53. Module 3 rejects incomplete lat=/state= records without synthetic 0us/RUNNING defaults, deduplicates skipped lines, and keeps Apply Normalized Log statistically invariant', () => {
  const input = [
    '0.001000s [CPU0] COMM worker/1 prio=120 state=RUNNING lat=100us target=none',
    '0.002000s [CPU0] COMM worker/1 prio=120 state=RUNNING',
    '0.003000s [CPU0] COMM worker/1 prio=120 lat=450us target=sensor_srv',
    '0.004000s [CPU0] COMM worker/1 prio=120 state=RUNNING lat=300us target=none',
    '0.005000s [CPU0] COMM worker/1 prio=120 state=RUNNING lat=500us target=none',
  ].join('\n');

  const first = analyzeTraceLogs(input, 2.0);
  assert.equal(first.metrics.sampleCount, 3, 'Records missing lat= or state= must be excluded from statistical samples');
  assert.equal(first.metrics.malformedCount, 2);
  assert.equal(first.metrics.minUs, 100);
  assert.equal(first.metrics.maxUs, 500);
  assert.equal(first.metrics.p50Us, 300);
  assert.equal(first.events.length, 3);
  assert.ok(first.events.every((e) => e.hasValidLatency && e.latencyUs > 0));

  // Skipped records must appear at most once each in normalizedLogs and never as synthesized lat=0us or state=RUNNING
  const skippedMarkerCount = (first.normalizedLogs.match(/^# \[TIMEGUARD-SKIPPED line \d+:/gm) || []).length;
  assert.equal(skippedMarkerCount, 2);
  assert.doesNotMatch(first.normalizedLogs, /lat=0us/);

  // Applying normalizedLogs preserves exact statistics and idempotency
  const reapplied = analyzeTraceLogs(first.normalizedLogs, 2.0);
  assert.equal(reapplied.metrics.sampleCount, first.metrics.sampleCount);
  assert.equal(reapplied.metrics.minUs, first.metrics.minUs);
  assert.equal(reapplied.metrics.maxUs, first.metrics.maxUs);
  assert.equal(reapplied.metrics.p50Us, first.metrics.p50Us);
  assert.equal(reapplied.metrics.p95Us, first.metrics.p95Us);
  assert.equal(reapplied.metrics.p99Us, first.metrics.p99Us);
  assert.equal(reapplied.metrics.meanUs, first.metrics.meanUs);
  assert.equal(reapplied.metrics.sequentialJitterUs, first.metrics.sequentialJitterUs);
  assert.equal(reapplied.normalizedLogs, first.normalizedLogs);
});

test('54. Module 3 isolates missing-timestamp records from IPC bursts, spike runs, and sequential jitter while preserving sample metrics', () => {
  const mixedTs = [
    '0.001000s [CPU0] COMM ctrl/1 prio=220 state=REPLY-BLOCKED lat=2500us target=srv_a',
    '[CPU0] COMM ctrl/1 prio=220 state=RUNNING lat=150us target=none',
    '0.004000s [CPU0] COMM ctrl/1 prio=220 state=REPLY-BLOCKED lat=2700us target=srv_a',
    '[CPU0] COMM bg/1 prio=100 state=REPLY-BLOCKED lat=3000us target=srv_b',
  ].join('\n');

  const res = analyzeTraceLogs(mixedTs, 2.0);
  assert.equal(res.metrics.sampleCount, 4);
  assert.equal(res.metrics.missingTimestampCount, 2);
  assert.ok(res.findings.some((f) => f.ruleId === 'TG-TRC-008'));

  // Missing-timestamp RUNNING record between 0.001s and 0.004s is unscheduled and must not distort sequentialJitterUs:
  // Only consecutive scheduled events (lat=2500us, lat=2700us) contribute |2700 - 2500| = 200us.
  assert.equal(res.metrics.sequentialJitterUs, 200);

  // Only the two explicit-timestamp REPLY-BLOCKED records on ctrl/1 form a scheduled burst;
  // the unscheduled missing-timestamp REPLY-BLOCKED record on bg/1 does not fabricate a burst at t=0.
  assert.equal(res.bursts.length, 1);
  assert.equal(res.bursts[0].process, 'ctrl');
  assert.equal(res.bursts[0].count, 2);
  assert.equal(res.events.filter((e) => !e.hasExplicitTimestamp).length, 2);
});

test('55. Module 3 bounds computeLineDiff memory on large inputs and safely guards oversized trace logs and uploads', () => {
  const count = 2400;
  const beforeLines = Array.from({ length: count }, (_, i) => `line-a-${i} val=${i}`);
  const afterLines = Array.from({ length: count }, (_, i) =>
    i % 3 === 0 ? `line-b-${i} val=${i * 2}` : `line-a-${i} val=${i}`
  );
  const before = beforeLines.join('\n');
  const after = afterLines.join('\n');

  const t0 = Date.now();
  const diff = computeLineDiff(before, after);
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 2000, `Large diff took too long (${elapsedMs}ms)`);

  // Lossless reconstruction check
  const reconstructedBefore = diff
    .filter((d) => d.type === 'context' || d.type === 'removed')
    .map((d) => d.content)
    .join('\n');
  const reconstructedAfter = diff
    .filter((d) => d.type === 'context' || d.type === 'added')
    .map((d) => d.content)
    .join('\n');
  assert.equal(reconstructedBefore, before);
  assert.equal(reconstructedAfter, after);

  // Line count limit guard (MAX_TRACE_LINES + 1)
  const overLines = Array.from(
    { length: MAX_TRACE_LINES + 1 },
    (_, i) => `${(i * 0.001).toFixed(6)}s [CPU0] COMM rt/1 prio=120 state=RUNNING lat=100us target=none`
  ).join('\n');
  const overLineRes = analyzeTraceLogs(overLines, 2.0);
  assert.ok(overLineRes.findings.some((f) => f.ruleId === 'TG-TRC-013' && f.severity === 'CRITICAL'));
  assert.equal(overLineRes.metrics.sampleCount, 0);
  assert.equal(overLineRes.normalizationDiff.length, 0);

  // Byte limit guard (> MAX_TRACE_BYTES)
  const hugeComment = '# ' + 'A'.repeat(MAX_TRACE_BYTES + 128);
  const overByteRes = analyzeTraceLogs(hugeComment, 2.0);
  assert.ok(overByteRes.findings.some((f) => f.ruleId === 'TG-TRC-013' && f.severity === 'CRITICAL'));

  // Browser upload size/line validators
  assert.equal(validateTraceUploadFile('ok.log', 1024), null);
  assert.match(validateTraceUploadFile('huge.log', MAX_UPLOAD_TRACE_BYTES + 1) ?? '', /Upload rejected/i);
  assert.match(
    validateTraceTextSize(Array(MAX_UPLOAD_TRACE_LINES + 1).fill('x').join('\n')) ?? '',
    /Upload rejected/i
  );
});

test('56. Module 3 classifies sub-deadline IPC bursts as WARNING (never CRITICAL) and splits consecutive bursts by target', () => {
  const subDeadlineAndTargets = [
    '0.001000s [CPU0] COMM worker/1 prio=120 state=REPLY-BLOCKED lat=400us target=srv_alpha',
    '0.002000s [CPU0] COMM worker/1 prio=120 state=REPLY-BLOCKED lat=600us target=srv_alpha',
    '0.003000s [CPU0] COMM worker/1 prio=120 state=REPLY-BLOCKED lat=500us target=srv_beta',
    '0.004000s [CPU0] COMM worker/1 prio=120 state=REPLY-BLOCKED lat=700us target=srv_beta',
  ].join('\n');

  const res = analyzeTraceLogs(subDeadlineAndTargets, 2.0);
  assert.equal(res.metrics.deadlineMissCount, 0);
  assert.equal(res.bursts.length, 2, 'Distinct target transitions must split consecutive bursts');
  assert.equal(res.bursts[0].target, 'srv_alpha');
  assert.equal(res.bursts[1].target, 'srv_beta');

  const burstFindings = res.findings.filter((f) => f.ruleId === 'TG-TRC-001');
  assert.equal(burstFindings.length, 2);
  assert.ok(burstFindings.every((f) => f.severity === 'WARNING'));
  assert.ok(burstFindings.every((f) => /within deadline/i.test(f.title)));
  assert.ok(burstFindings.every((f) => !/exceeds deadline/i.test(f.title)));
  const ids = res.findings.map((f) => f.id);
  assert.equal(new Set(ids).size, ids.length, 'Every finding ID must be strictly unique');
});

test('57. Module 3 partitions bursts per-(cpu, process, thread) so unrelated CPUs do not split or merge active bursts', () => {
  const multiCpu = [
    '0.001000s [CPU0] COMM motion/1 prio=210 state=REPLY-BLOCKED lat=2400us target=planner',
    '0.001500s [CPU3] SLOG2 telemetry/1 prio=40 state=CONDVAR lat=3200us target=ring_cond',
    '0.002000s [CPU1] COMM io_sock/2 prio=110 state=SEND-BLOCKED lat=2300us target=slogger2',
    '0.002500s [CPU0] COMM motion/1 prio=210 state=REPLY-BLOCKED lat=2600us target=planner',
    '0.003000s [CPU1] COMM io_sock/2 prio=110 state=SEND-BLOCKED lat=2500us target=slogger2',
  ].join('\n');

  const res = analyzeTraceLogs(multiCpu, 2.0);
  assert.equal(res.bursts.length, 2, 'CPU0 motion/1 and CPU1 io_sock/2 form 2 separate bursts despite CPU3 interruption');
  assert.equal(res.bursts[0].process, 'motion');
  assert.equal(res.bursts[0].state, 'REPLY-BLOCKED');
  assert.equal(res.bursts[0].count, 2);
  assert.equal(res.bursts[1].process, 'io_sock');
  assert.equal(res.bursts[1].state, 'SEND-BLOCKED');
  assert.equal(res.bursts[1].count, 2);
  assert.equal(res.events.filter((e) => e.isReplyBlockedBurst && e.cpu === 0).length, 2);

  const ids = res.findings.map((f) => f.id);
  assert.equal(new Set(ids).size, ids.length);
});

test('58. Module 3 separates MUTEX vs CONDVAR TG-TRC-002 findings, attributes exact peak events, and provides matching Fix Examples', () => {
  const mixedSync = [
    '0.001000s [CPU0] COMM ctrl/1 prio=200 state=MUTEX   lat=2400us target=lock_a',
    '0.002000s [CPU2] COMM telem/1 prio=80 state=CONDVAR lat=5200us target=cv_flush',
    '0.003000s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=150us  target=none',
  ].join('\n');

  const res = analyzeTraceLogs(mixedSync, 2.0);
  const trc002 = res.findings.filter((f) => f.ruleId === 'TG-TRC-002');
  assert.equal(trc002.length, 2);

  const mutexFinding = trc002.find((f) => f.id === 'trace-mutex-spike');
  const condvarFinding = trc002.find((f) => f.id === 'trace-condvar-spike');
  assert.ok(mutexFinding, 'Expected trace-mutex-spike');
  assert.ok(condvarFinding, 'Expected trace-condvar-spike');

  assert.equal(mutexFinding.line, 1);
  assert.match(mutexFinding.evidence, /2400us.*lock_a/);
  assert.match(mutexFinding.remediation, /PTHREAD_PRIO_INHERIT/);

  assert.equal(condvarFinding.line, 2);
  assert.match(condvarFinding.evidence, /5200us.*cv_flush/);
  assert.match(condvarFinding.remediation, /pthread_cond_timedwait/);
  assert.doesNotMatch(condvarFinding.remediation, /PTHREAD_PRIO_INHERIT/);

  assert.ok(res.remediationExamples.some((ex) => ex.id === 'ex-trc-mutex-pi'));
  assert.ok(res.remediationExamples.some((ex) => ex.id === 'ex-trc-condvar-timed'));
  const ids = res.findings.map((f) => f.id);
  assert.equal(new Set(ids).size, ids.length);
});

test('59. Module 3 honors exact deadline boundary (latency == threshold passes) and rejects sub-nanosecond/invalid deadlines', () => {
  const boundaryLog = '0.001000s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=2000us target=none';
  const exactPass = analyzeTraceLogs(boundaryLog, 2.0);
  assert.equal(exactPass.metrics.deadlineThresholdUs, 2000);
  assert.equal(exactPass.metrics.deadlineMissCount, 0);

  const justOver = analyzeTraceLogs(boundaryLog, 1.999);
  assert.equal(justOver.metrics.deadlineMissCount, 1);

  // Sub-microsecond valid deadline (400 ns = 0.0004 ms = 0.4 us) must NOT round to 0
  const subUs = analyzeTraceLogs('0.001000s [CPU0] COMM rt/1 prio=220 state=RUNNING lat=500ns target=none', 0.0004);
  assert.equal(subUs.metrics.deadlineThresholdUs, 0.4);
  assert.equal(subUs.metrics.deadlineMissCount, 1);
  assert.equal(subUs.findings.some((f) => f.ruleId === 'TG-TRC-012'), false);

  // Sub-nanosecond positive deadline rounds to 0 -> rejected with TG-TRC-012, defaults to 2000us
  const subNs = analyzeTraceLogs(boundaryLog, 1e-9);
  assert.ok(subNs.findings.some((f) => f.ruleId === 'TG-TRC-012' && f.severity === 'WARNING'));
  assert.equal(subNs.metrics.deadlineThresholdUs, 2000);
});

test('60. Module 3 SVG chart geometry clamps bands within plot bounds, avoids synthetic single-ts axis span, and builds honest export slugs/JSON', () => {
  const rightEdgeBurstLog = [
    '0.001000s [CPU0] COMM ctrl/1 prio=200 state=RUNNING lat=100us target=none',
    '0.010000s [CPU0] COMM ctrl/1 prio=200 state=REPLY-BLOCKED lat=3000us target=srv',
    '0.010000s [CPU0] COMM ctrl/1 prio=200 state=REPLY-BLOCKED lat=3200us target=srv',
  ].join('\n');
  const analysis = analyzeTraceLogs(rightEdgeBurstLog, 2.0);
  const geom = computeTraceChartGeometry(analysis);
  assert.equal(geom.hasTimestampSpan, true);
  assert.ok(geom.burstBands.length >= 1);
  for (const band of geom.burstBands) {
    assert.ok(band.x >= geom.padL, `Band x (${band.x}) must be >= padL (${geom.padL})`);
    assert.ok(band.x + band.width <= geom.plotRight + 1e-6, `Band right edge must not overflow plotRight (${geom.plotRight})`);
  }

  // Identical timestamps must not synthesize a +1ms / +10ms span
  const sameTs = analyzeTraceLogs(
    [
      '0.005000s [CPU0] COMM a/1 prio=100 state=RUNNING lat=100us target=none',
      '0.005000s [CPU0] COMM a/2 prio=100 state=RUNNING lat=200us target=none',
    ].join('\n'),
    2.0
  );
  const sameGeom = computeTraceChartGeometry(sameTs);
  assert.equal(sameGeom.hasTimestampSpan, false);
  assert.equal(sameGeom.minTs, 5);
  assert.equal(sameGeom.maxTs, 5);

  // Export slug & payload helpers
  assert.equal(resolveTraceExportSlug(TRACE_PRESETS[0].id, TRACE_PRESETS[0].logs, 'ignored.log'), TRACE_PRESETS[0].id);
  assert.equal(resolveTraceExportSlug(TRACE_PRESETS[0].id, 'custom text', 'My Capture 01.log'), 'My-Capture-01');
  assert.equal(resolveTraceExportSlug(TRACE_PRESETS[0].id, 'edited text', null), 'custom-trace');

  const payload = buildTraceReportJsonPayload(analysis, 'custom-trace');
  assert.equal(payload.sourceSlug, 'custom-trace');
  assert.ok(Array.isArray(payload.findings));
  assert.ok(Array.isArray(payload.remediationExamples));
  assert.ok(Array.isArray(payload.normalizationSummary));
});

test('61. Python CLI audit_trace aligns with TS validation on malformed/incomplete/mixed records, rejects sub-ns deadline, and documents rounding', () => {
  const pyCode = generatePythonCliBundle();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'qnx-py-trace-align-'));
  try {
    const cliPath = path.join(tmpDir, 'qnx_pulse_cli.py');
    const mixedPath = path.join(tmpDir, 'mixed.log');
    fs.writeFileSync(cliPath, pyCode, 'utf-8');

    const mixedLog = [
      '0.001000s [CPU0] COMM rt/1 prio=120 state=RUNNING lat=100us target=none',
      '0.002000s [CPU0] COMM rt/1 prio=120 state=REPLY-BLOCKED',
      '0.003000s [CPU0] COMM rt/1 prio=999 state=RUNNING lat=200us target=none',
      '0.004000s [CPU0] COMM rt/1 prio=120 state=BOGUS lat=200us target=none',
      '0.005000 [CPU0] COMM rt/1 prio=120 state=RUNNING lat=200us target=none',
      'EVENTS_DROPPED cpu=0 count=2',
      '0.006000s [CPU1] SLOG2 ui/1 prio=60 state=SEND-BLOCKED lat=900us target=slogger2',
      '0.007000s [CPU0] COMM rt/1 prio=120 state=RUNNING lat=300us target=none',
    ].join('\n');
    fs.writeFileSync(mixedPath, mixedLog, 'utf-8');

    const tsRes = analyzeTraceLogs(mixedLog, 2.0);
    const pyRun = spawnSync('python3', [cliPath, 'trace', mixedPath, '--deadline-ms', '2.0', '--json'], {
      encoding: 'utf-8',
    });
    assert.equal(pyRun.status, 1);
    const pyJson = JSON.parse(pyRun.stdout);

    assert.equal(pyJson.samples, tsRes.metrics.sampleCount);
    assert.equal(pyJson.reply_blocked, tsRes.metrics.replyBlockedCount, 'Malformed line with REPLY-BLOCKED and missing lat= must NOT increment reply_blocked');
    assert.equal(pyJson.send_blocked, tsRes.metrics.sendBlockedCount);
    assert.equal(pyJson.malformed, tsRes.metrics.malformedCount);
    assert.equal(pyJson.dropped_markers, 1);
    assert.equal(pyJson.p50_us, tsRes.metrics.p50Us);
    assert.equal(pyJson.p95_us, tsRes.metrics.p95Us);
    assert.equal(pyJson.p99_us, tsRes.metrics.p99Us);
    assert.match(pyJson.rounding_note, /Nearest-Rank/i);
    assert.equal(pyJson.passed, false);

    // Sub-nanosecond deadline must fail cleanly with exit 2
    const tinyDeadline = spawnSync('python3', [cliPath, 'trace', mixedPath, '--deadline-ms', '0.0000001'], {
      encoding: 'utf-8',
    });
    assert.equal(tinyDeadline.status, 2);
    assert.match(tinyDeadline.stderr, /--deadline-ms/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});




