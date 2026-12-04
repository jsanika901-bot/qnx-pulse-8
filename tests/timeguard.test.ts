import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { analyzeIfsBuildfile } from '../src/engines/ifsAnalyzer.ts';
import { analyzeIpcCode } from '../src/engines/ipcAnalyzer.ts';
import { analyzeTraceLogs } from '../src/engines/traceAnalyzer.ts';
import { IFS_PRESETS, IPC_PRESETS, TRACE_PRESETS } from '../src/data/presets.ts';
import { CODELAB_LESSONS } from '../src/data/codelabLessons.ts';
import { validateCodelabLesson, validateCodelabLessons } from '../src/engines/codelabValidator.ts';
import { aggregateCombinedFindings } from '../src/engines/diffUtils.ts';
import { buildOfflineDeterministicAdvice } from '../src/engines/offlineAdvisor.ts';

import {
  analyzeToolchainBundle,
  generateBuildTemplate,
  generateMakefile,
  generatePythonCliBundle,
  generateQemuCommand,
  generateSecpolSnippet,
} from '../src/engines/toolchainGenerator.ts';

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

  // waitfor /dev/socket must be commented out with if_up -p guidance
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
      sockRes.remediatedContent.includes('if_up -p <iface>'),
    'Expected waitfor /dev/socket to be commented out with if_up -p guidance'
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
  assert.ok(mixedMk.includes('-Wl,-Bstatic -L"$(BUILD_DIR)" -Wl,-Bdynamic'));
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

