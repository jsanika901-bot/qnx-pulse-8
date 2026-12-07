import {
  DiagnosticFinding,
  QnxArch,
  ToolchainBundleResult,
  ToolchainConfig,
} from '../types/qnx';
import { computeDiagnosticCounts } from './diffUtils';

export type { ToolchainConfig };

interface TargetSpec {
  arch: QnxArch;
  compiler: string;
  stripTool: string;
  archiver: string;
  archFlags: string;
  ldSo: string;
  startup: string;
  bootstrapHeader: string;
  qemuBinary: string;
  qemuFlags: string;
}

const TARGET_SPECS: Record<QnxArch, TargetSpec> = {
  aarch64le: {
    arch: 'aarch64le',
    compiler: 'qcc -Vgcc_ntoaarch64le',
    stripTool: 'ntoaarch64-strip',
    archiver: 'ntoaarch64-ar',
    archFlags: '-march=armv8-a',
    ldSo: '/usr/lib/ldqnx-64.so.2',
    startup: 'startup-gic-v3',
    bootstrapHeader: '[virtual=aarch64le,raw] .bootstrap = {',
    qemuBinary: 'qemu-system-aarch64',
    qemuFlags:
      '-M virt,gic-version=3 -cpu cortex-a57 -smp 4 -m 2048M -nographic -serial mon:stdio -device virtio-net-device,netdev=net0 -netdev user,id=net0',
  },
  x86_64: {
    arch: 'x86_64',
    compiler: 'qcc -Vgcc_ntox86_64',
    stripTool: 'ntox86_64-strip',
    archiver: 'ntox86_64-ar',
    archFlags: '-mtune=generic',
    ldSo: '/usr/lib/ldqnx-64.so.2',
    startup: 'startup-x86',
    bootstrapHeader: '[virtual=x86_64,bios] .bootstrap = {',
    qemuBinary: 'qemu-system-x86_64',
    qemuFlags:
      '-machine q35 -cpu IvyBridge,+invtsc -smp 4 -m 2048M -nographic -serial mon:stdio -device e1000,netdev=net0 -netdev user,id=net0',
  },
};

export function isSupportedQnxArch(arch: string): arch is QnxArch {
  return arch === 'aarch64le' || arch === 'x86_64';
}

function quoteShell(value: string): string {
  const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\$/g, '\\$').replace(/`/g, '\\`');
  return `"${escaped}"`;
}

function normalizeToolchainConfig(raw: ToolchainConfig): Required<ToolchainConfig> {
  const cleanProject = (raw.projectName ?? '').trim();
  const buildRoot = (raw.buildRoot ?? 'build').trim() || 'build';
  const sourceFiles =
    raw.sourceFiles !== undefined
      ? raw.sourceFiles.map((s) => s.trim()).filter(Boolean)
      : ['src/main.c'];
  const libraries =
    raw.libraries !== undefined
      ? raw.libraries.map((l) => l.trim().replace(/^-l/, '')).filter(Boolean)
      : ['secpol', 'slog2'];

  return {
    arch: raw.arch,
    projectName: cleanProject,
    kernelVariant: raw.kernelVariant || 'procnto-smp',
    secpolProfile: raw.secpolProfile || 'secpol-strict',
    enableHardening: raw.enableHardening,
    sourceFiles,
    libraries,
    linkMode: raw.linkMode ?? 'shared',
    protectExistingOutputs: raw.protectExistingOutputs ?? true,
    buildRoot,
  };
}

function getBundlePaths(cfg: Required<ToolchainConfig>) {
  const safeProj = cfg.projectName || 'qnx_app';
  const arch = String(cfg.arch || 'unknown');
  const buildRoot = cfg.buildRoot;
  const archBuildDir = `${buildRoot}/${arch}`;
  return {
    buildRoot,
    archBuildDir,
    targetBinary: `${archBuildDir}/${safeProj}`,
    strippedBinary: `${archBuildDir}/${safeProj}.stripped`,
    buildfile: `${safeProj}.build`,
    secpolSource: `secpol/${safeProj}.secpol`,
    secpolBinary: `${archBuildDir}/secpol.bin`,
    ifsImage: `${archBuildDir}/ifs-${arch}.bin`,
    qemuScript: `boot-qemu-${arch}.sh`,
  };
}

export function generateMakefile(rawCfg: ToolchainConfig): string {
  const cfg = normalizeToolchainConfig(rawCfg);
  if (!isSupportedQnxArch(cfg.arch)) {
    return `# ERROR: Unsupported QNX SDP 8.0 target architecture "${String(cfg.arch)}"
# Supported architectures: aarch64le, x86_64
# Refusing to generate invalid qcc / strip / mkifs rules.
.PHONY: error
error:
\t@echo "ERROR: Unsupported QNX target arch '${String(cfg.arch)}'. Select aarch64le or x86_64." >&2
\t@exit 1
`;
  }

  const spec = TARGET_SPECS[cfg.arch];
  const paths = getBundlePaths(cfg);
  const safeProj = cfg.projectName || 'qnx_app';
  const srcs = cfg.sourceFiles.length > 0 ? cfg.sourceFiles : ['src/main.c'];
  const srcListFormatted = srcs.map((s) => (/\s/.test(s) ? quoteShell(s) : s)).join(' ');
  const libs = cfg.libraries;
  const ldLibFlags = libs.map((l) => `-l${l}`).join(' ');

  const secFlags = cfg.enableHardening
    ? `-O2 -Wall -Wextra -Werror=return-type -fstack-protector-strong -D_FORTIFY_SOURCE=2`
    : `-O2 -Wall -Wextra`;
  const hardenLdFlags = cfg.enableHardening ? '-Wl,-z,relro,-z,now' : '';

  const usesSecpol = cfg.secpolProfile !== 'secpol-none';
  let linkNotes = '';
  let linkCmd = '';
  if (cfg.linkMode === 'static') {
    linkNotes = `# Static linking mode: binds -Wl,-Bstatic libraries (increases binary footprint; QNX recommends dynamic libc.so)`;
    linkCmd = `\t$(CC) $(OBJS) -Wl,-Bstatic $(LDFLAGS) -Wl,-Bdynamic -o "$@"`;
  } else if (cfg.linkMode === 'mixed') {
    linkNotes = `# Mixed linking mode: links project static archive (.a) statically while keeping QNX system shared objects (.so) dynamic`;
    linkCmd = `\t$(AR) rcs "$(BUILD_DIR)/lib$(TARGET)_core.a" $(OBJS)\n\t$(CC) $(OBJS) -Wl,-Bstatic -L"$(BUILD_DIR)" -l$(TARGET)_core -Wl,-Bdynamic $(LDFLAGS) -o "$@"`;
  } else {
    linkNotes = `# Shared (dynamic) linking mode (QNX SDP 8.0 recommended default against libc.so / libsecpol.so / libslog2.so)`;
    linkCmd = `\t$(CC) $(OBJS) $(LDFLAGS) -o "$@"`;
  }

  const overwriteGuard = (targetLabel: string) =>
    cfg.protectExistingOutputs
      ? `\t@if [ -e "$@" ] && [ "$(FORCE)" != "1" ]; then echo "Refusing to overwrite existing ${targetLabel} ($@). Re-run with FORCE=1 to replace."; exit 1; fi`
      : `\t@echo "[WARN] Existing-output overwrite protection is disabled (FORCE guard omitted)."`;

  return `# ============================================================================
# HOST-GENERATED QNX SDP 8.0 Makefile — ${safeProj} (${cfg.arch})
# STATUS: UNVERIFIED TEMPLATE (must be compiled in a sourced QNX SDP 8.0 env)
# Generated by QNX-PULSE 8.0 Host Developer Workbench
# ============================================================================

# Host build-helper compiler vs QNX target cross-compiler (DO NOT mix)
HOST_CC := cc
CC      := ${spec.compiler}
AR      := ${spec.archiver}
STRIP   := ${spec.stripTool}
MKIFS   := mkifs
SECPOLC := secpolcompile

TARGET      := ${safeProj}
ARCH        := ${cfg.arch}
BUILD_ROOT  := ${paths.buildRoot}
BUILD_DIR   := ${paths.archBuildDir}
TARGET_ELF  := ${paths.targetBinary}
TARGET_STRIPPED := ${paths.strippedBinary}
SECPOL_SRC  := ${paths.secpolSource}
SECPOL_BIN  := ${paths.secpolBinary}
BUILDFILE   := ${paths.buildfile}
IFS_BIN     := ${paths.ifsImage}

# Set FORCE=1 to permit overwriting existing build artifacts; CONFIRM_CLEAN=1 for rm -rf
FORCE         ?= 0
CONFIRM_CLEAN ?= 0

CFLAGS  := ${spec.archFlags} ${secFlags} -MMD -MP -D_QNX_SOURCE
${linkNotes}
LDFLAGS := ${[ldLibFlags, hardenLdFlags].filter(Boolean).join(' ')}

SRCS     := ${srcListFormatted}
OBJS     := $(patsubst %.c,$(BUILD_DIR)/obj/%.o,$(notdir $(SRCS)))
DEPS     := $(OBJS:.o=.d)
PIC_OBJS := $(patsubst %.c,$(BUILD_DIR)/obj-pic/%.o,$(notdir $(SRCS)))
PIC_DEPS := $(PIC_OBJS:.o=.d)

vpath %.c $(sort $(dir $(SRCS)))

# Search QNX target sysroot & current project root cleanly (avoids broken -r doubled paths)
export MKIFS_PATH := $(QNX_TARGET)/$(ARCH)/boot/sys:$(QNX_TARGET)/$(ARCH)/lib:$(QNX_TARGET)/$(ARCH)/lib/dll:$(QNX_TARGET)/$(ARCH)/bin:$(QNX_TARGET)/$(ARCH)/sbin:.

.PHONY: all check-env check-sources secpol ifs shared-lib static-lib preview clean-preview clean

all: check-env check-sources $(TARGET_ELF) ${usesSecpol ? 'secpol ' : ''}ifs

check-env:
\t@if [ -z "$(QNX_TARGET)" ] || [ -z "$(QNX_HOST)" ]; then \\
\t  echo "ERROR: QNX_TARGET / QNX_HOST not set. Source qnxsdp-env.sh before running make." >&2; \\
\t  exit 1; \\
\tfi

check-sources:
\t@for f in $(SRCS) "$(BUILDFILE)"${usesSecpol ? ' "$(SECPOL_SRC)"' : ''}; do \\
\t  if [ ! -f "$$f" ]; then echo "ERROR: Missing required input file: $$f" >&2; exit 1; fi; \\
\tdone

$(BUILD_DIR)/obj:
\t@mkdir -p "$(BUILD_DIR)/obj"

$(BUILD_DIR)/obj-pic:
\t@mkdir -p "$(BUILD_DIR)/obj-pic"

$(BUILD_DIR)/obj/%.o: %.c | $(BUILD_DIR)/obj
\t$(CC) $(CFLAGS) -c "$<" -o "$@"

$(BUILD_DIR)/obj-pic/%.o: %.c | $(BUILD_DIR)/obj-pic
\t$(CC) $(CFLAGS) -fPIC -c "$<" -o "$@"

# Preserves unstripped host ELF ($(TARGET_ELF)) for gdb/Momentics debugging;
# produces separate $(TARGET_STRIPPED) artifact rather than stripping in-place.
$(TARGET_ELF): $(OBJS) | $(BUILD_DIR)/obj
${overwriteGuard('target ELF')}
${linkCmd}
\t$(STRIP) --strip-unneeded -o "$(TARGET_STRIPPED)" "$@"

# Optional shared library (.so with -fPIC objects) vs static archive (.a) target examples
shared-lib: check-env $(PIC_OBJS)
\t$(CC) -shared -fPIC $(PIC_OBJS) -o "$(BUILD_DIR)/lib$(TARGET).so.1"

static-lib: check-env $(OBJS)
\t$(AR) rcs "$(BUILD_DIR)/lib$(TARGET).a" $(OBJS)

# Compiles secpol text policy source ($(SECPOL_SRC)) into binary $(SECPOL_BIN)
secpol: check-env | $(BUILD_DIR)/obj
\t@if [ ! -f "$(SECPOL_SRC)" ]; then echo "ERROR: Missing secpol source $(SECPOL_SRC)" >&2; exit 1; fi
\t@if [ -e "$(SECPOL_BIN)" ] && [ "$(FORCE)" != "1" ]; then echo "Refusing to overwrite $(SECPOL_BIN) (use FORCE=1)."; exit 1; fi
\t$(SECPOLC) -o "$(SECPOL_BIN)" "$(SECPOL_SRC)"

# mkifs reads relative host paths (build/$(ARCH)/...) from project root via MKIFS_PATH
ifs: check-env $(TARGET_ELF)${usesSecpol ? ' secpol' : ''}
\t@if [ ! -f "$(BUILDFILE)" ]; then echo "ERROR: Missing IFS buildfile $(BUILDFILE)" >&2; exit 1; fi
\t@if [ -e "$(IFS_BIN)" ] && [ "$(FORCE)" != "1" ]; then echo "Refusing to overwrite $(IFS_BIN) (use FORCE=1)."; exit 1; fi
\t$(MKIFS) -v "$(BUILDFILE)" "$(IFS_BIN)"

preview:
\t@echo "[PREVIEW] QNX Target Compiler : $(CC)"
\t@echo "[PREVIEW] Host Helper CC      : $(HOST_CC) (host utilities only)"
\t@echo "[PREVIEW] Link Mode           : ${cfg.linkMode} ($(LDFLAGS))"
\t@echo "[PREVIEW] Inputs              : $(SRCS) | $(SECPOL_SRC) | $(BUILDFILE)"
\t@echo "[PREVIEW] Outputs             : $(TARGET_ELF) | $(SECPOL_BIN) | $(IFS_BIN)"

clean-preview:
\t@echo "[DRY-RUN] Destructive clean would remove directory: $(BUILD_DIR)"

clean:
\t@if [ "$(CONFIRM_CLEAN)" != "1" ]; then \\
\t  echo "Refusing destructive clean of '$(BUILD_DIR)' without CONFIRM_CLEAN=1 (run 'make clean-preview' first)."; \\
\t  exit 1; \\
\tfi
\trm -rf "$(BUILD_DIR)"

-include $(DEPS) $(PIC_DEPS)
`;
}

export function generateBuildTemplate(rawCfg: ToolchainConfig): string {
  const cfg = normalizeToolchainConfig(rawCfg);
  if (!isSupportedQnxArch(cfg.arch)) {
    return `# ERROR: Unsupported QNX SDP 8.0 target architecture "${String(cfg.arch)}"
# Cannot emit .bootstrap startup-* or virtual= directives without a valid architecture (aarch64le or x86_64).
`;
  }

  const spec = TARGET_SPECS[cfg.arch];
  const paths = getBundlePaths(cfg);
  const safeProj = cfg.projectName || 'qnx_app';
  const kernelLine =
    cfg.kernelVariant === 'procnto-smp-instr'
      ? '    [+keeplinked] procnto-smp-instr -v'
      : '    procnto-smp -mr';

  const secpolType = `${safeProj.replace(/[^a-zA-Z0-9_]/g, '_')}_t`;
  const usesSlog2 = cfg.libraries.includes('slog2');
  const usesSecpol = cfg.secpolProfile !== 'secpol-none';
  const sharedLibs = Array.from(
    new Set(['libc.so', ...cfg.libraries.map((l) => `lib${l}.so`)])
  );

  const q = (p: string) => (/\s/.test(p) ? quoteShell(p) : p);

  return `# QNX SDP 8.0 IFS Buildfile Template — ${safeProj} (${cfg.arch})
# HOST-GENERATED UNVERIFIED TEMPLATE — compile with mkifs -v on QNX SDP 8.0
# Paths resolve from project root matching Makefile BUILD_DIR (${paths.archBuildDir})

[+compress]
${spec.bootstrapHeader}
    ${spec.startup}
    PATH=/proc/boot:/bin:/usr/bin
    LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib
${kernelLine}
}

[+script] .script = {
    display_msg "Booting ${safeProj} (${cfg.arch}) — QNX SDP 8.0"
    procmgr_symlink ../../proc/boot/libc.so.6 ${spec.ldSo}
${
  usesSecpol
    ? `
    secpolpush /proc/boot/secpol.bin`
    : ''
}${
    usesSlog2
      ? `

    slogger2 -s 4096k -U 101:101 &
    waitfor /dev/slog2 5`
      : ''
  }

    [uid=110 gid=110${usesSecpol ? ` type=${secpolType}` : ''}] /proc/boot/${safeProj} &
}

# Target runtime shared libraries (matches Makefile LDFLAGS)
${sharedLibs.join('\n')}

# Host staging paths matching Makefile outputs (mkifs strips executables by default)
${usesSecpol ? `[perms=0444] /proc/boot/secpol.bin = ${q(paths.secpolBinary)}\n` : ''}/proc/boot/${safeProj} = ${q(paths.targetBinary)}
${usesSlog2 ? '/proc/boot/slogger2 = slogger2\n' : ''}`;
}

export function generateSecpolSnippet(rawCfg: ToolchainConfig): string {
  const cfg = normalizeToolchainConfig(rawCfg);
  const paths = getBundlePaths(cfg);
  const safeProj = cfg.projectName || 'qnx_app';
  const typeName = `${safeProj.replace(/[^a-zA-Z0-9_]/g, '_')}_t`;
  const modeRule =
    cfg.secpolProfile === 'secpol-strict'
      ? `# Strict enforcement profile: unlisted procmgr abilities and channel connects are denied`
      : cfg.secpolProfile === 'secpol-none'
      ? `# secpol disabled in profile (secpol-none); file retained only as unverified reference`
      : `# Permissive learning profile: logs policy violations (DO NOT ship in production)`;

  return `# QNX SDP 8.0 secpol Policy SOURCE — ${safeProj}
# STATUS: UNVERIFIED TEMPLATE — illustrative policy rules; validate syntax/abilities with secpolcompile on QNX SDP 8.0
# File: ${paths.secpolSource}  (human-authored text policy source)
# Compiled binary output: ${paths.secpolBinary}
#
# Note: .secpol syntax uses lowercase ability names (e.g., priority, mem_lock), whereas C code uses PROCMGR_AID_* constants.
#
# Safe compile preview (requires QNX SDP 8.0 secpolcompile; refuses silent overwrite):
#   if [ -e ${quoteShell(paths.secpolBinary)} ] && [ "\${FORCE:-0}" != "1" ]; then
#     echo "Refusing to overwrite ${paths.secpolBinary} (set FORCE=1)"; exit 1
#   fi
#   secpolcompile -o ${quoteShell(paths.secpolBinary)} ${quoteShell(paths.secpolSource)}
#
${modeRule}

type ${typeName};

allow ${typeName} self:ability {
    priority:1-220
    mem_lock
};

allow ${typeName} slogger2_t:channel connect;
allow ${typeName} /dev/slog2:file { read write };

${
  cfg.secpolProfile === 'secpol-permissive-dev'
    ? `allow_attach ${typeName} any;`
    : `# Explicit channel attach boundaries enforced in strict mode`
}
`;
}

export function generateQemuCommand(rawCfg: ToolchainConfig): string {
  const cfg = normalizeToolchainConfig(rawCfg);
  if (!isSupportedQnxArch(cfg.arch)) {
    return `#!/usr/bin/env bash
# ERROR: Unsupported architecture "${String(cfg.arch)}" — cannot choose QEMU machine or CPU model.
exit 1
`;
  }

  const spec = TARGET_SPECS[cfg.arch];
  const paths = getBundlePaths(cfg);

  return `#!/usr/bin/env bash
# ============================================================================
# UNVERIFIED QEMU Launch Template — ${cfg.projectName || 'qnx_app'} (${cfg.arch})
# NOTE: Does NOT guarantee QNX boot compatibility without a verified target IFS
#       image (${paths.ifsImage}) built by mkifs and matching BSP/board drivers.
# ============================================================================
set -euo pipefail

IFS_IMAGE=\${1:-${quoteShell(paths.ifsImage)}}
QEMU_BIN=${quoteShell(spec.qemuBinary)}

if ! command -v "$QEMU_BIN" >/dev/null 2>&1; then
  echo "ERROR: $QEMU_BIN not found in PATH." >&2
  exit 1
fi

if [ ! -f "$IFS_IMAGE" ]; then
  echo "ERROR: Verified QNX IFS image not found at '$IFS_IMAGE'." >&2
  echo "Build with 'make ifs' inside a sourced QNX SDP 8.0 environment first." >&2
  exit 1
fi

echo "[DRY-CHECK] Launching $QEMU_BIN with IFS image: $IFS_IMAGE"
exec "$QEMU_BIN" \\
  ${spec.qemuFlags} \\
  -kernel "$IFS_IMAGE"
`;
}

export function generatePythonCliBundle(): string {
  return `#!/usr/bin/env python3
"""
qnx_pulse_cli.py — Standalone TIMEGUARD CI/CD Host Diagnostic CLI for QNX SDP 8.0
Zero external dependencies (Python 3.9+ stdlib only).
Host static & trace checks ONLY — does not invoke qcc, mkifs, or target hardware.

Usage:
  python3 qnx_pulse_cli.py ifs "path/with spaces/target.build" [--json] [--out report.json] [--force]
  python3 qnx_pulse_cli.py ipc src/control_loop.c [--json] [--out report.json] [--force]
  python3 qnx_pulse_cli.py trace capture.log --deadline-ms 2.0 [--json] [--out report.json] [--force]
"""

import argparse
import json
import math
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional


def strip_hash_comments(text: str) -> str:
    return "\\n".join(
        "" if line.strip().startswith("#") else line.split("#", 1)[0]
        for line in text.splitlines()
    )


def audit_ifs(text: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    lines = text.splitlines()
    active_text = strip_hash_comments(text)
    has_slogger2 = False
    has_waitfor_slog2 = False
    has_slog2_dep = "libslog2.so" in active_text or "--slog2" in active_text
    has_io_sock = False
    io_sock_line = 0
    has_if_up = False
    has_if_up_presence = False
    has_if_up_link = False
    has_if_up_avail = False

    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        cmd_part = line.split("#", 1)[0].strip()
        if not cmd_part:
            continue
        if re.search(r"\\bslogger2\\b", cmd_part):
            has_slogger2 = True
        if re.search(r"waitfor\\s+/dev/slog\\b(?!2)", cmd_part):
            findings.append({
                "rule": "TG-IFS-002B",
                "severity": "WARNING",
                "line": idx,
                "message": "Legacy waitfor /dev/slog target detected; slogger2 registers /dev/slog2."
            })
        if re.search(r"waitfor\\s+/dev/slog2\\b", cmd_part):
            if not has_slogger2:
                findings.append({
                    "rule": "TG-IFS-002D",
                    "severity": "CRITICAL",
                    "line": idx,
                    "message": "Premature waitfor /dev/slog2 placed before slogger2 is started."
                })
            else:
                has_waitfor_slog2 = True
        if re.search(r"\\bio-sock\\b", cmd_part):
            has_io_sock = True
            io_sock_line = idx
        if re.search(r"\\bif_up\\b", cmd_part):
            has_if_up = True
            flags = "".join(re.findall(r"\\s-([A-Za-z0-9]+)", cmd_part))
            if "p" in flags:
                has_if_up_presence = True
            if "l" in flags:
                has_if_up_link = True
            if "p" not in flags and "l" not in flags:
                has_if_up_avail = True
        if re.search(r"waitfor\\s+/dev/socket\\b", cmd_part):
            findings.append({
                "rule": "TG-IFS-006B",
                "severity": "WARNING",
                "line": idx,
                "message": "waitfor /dev/socket is not a universal network readiness check; use if_up -p <iface> (presence), if_up -l <iface> (physical link), and if_up <iface> (availability/IP config)."
            })
        if re.search(r"\\bprocnto-smp-instr\\b", cmd_part):
            findings.append({
                "rule": "TG-IFS-001",
                "severity": "WARNING",
                "line": idx,
                "message": "procnto-smp-instr detected; measure instrumentation overhead on target and use procnto-smp for production."
            })
        if has_slogger2 and has_slog2_dep and not has_waitfor_slog2 and re.search(r"(?:\\b(?:io-sock|lidar_\\w+|pump_ctrl\\w*)\\b|--slog2\\b)", cmd_part):
            findings.append({
                "rule": "TG-IFS-002",
                "severity": "CRITICAL",
                "line": idx,
                "message": "Boot race: slog2-dependent service launched before waitfor /dev/slog2."
            })
        if re.search(r"\\[[^\\]]*uid\\s*=\\s*0[^\\]]*\\]", cmd_part) and not re.search(r"\\b(ksh|procnto|secpol|secpolpush|startup-)\\b", cmd_part):
            findings.append({
                "rule": "TG-IFS-003",
                "severity": "CRITICAL",
                "line": idx,
                "message": "Overly broad [uid=0 gid=0] permission; migrate to secpol type."
            })
        if re.search(r"\\[[^\\]]*\\+raw\\b[^\\]]*\\]", cmd_part) and not re.search(r"\\bvirtual\\s*=", cmd_part):
            findings.append({
                "rule": "TG-IFS-004",
                "severity": "WARNING",
                "line": idx,
                "message": "[+raw] overrides default mkifs executable stripping; remove [+raw] for production targets and retain unstripped ELF binaries on the host."
            })
        if re.search(r"\\[[^\\]]*[+-]strip\\b[^\\]]*\\]", cmd_part):
            findings.append({
                "rule": "TG-IFS-004",
                "severity": "WARNING",
                "line": idx,
                "message": "Unsupported [+strip]/[-strip] attribute; QNX mkifs strips executables by default unless overridden by [+raw]."
            })
        if "[+keeplinked]" in cmd_part or "+keeplinked" in cmd_part:
            findings.append({
                "rule": "TG-IFS-005",
                "severity": "INFO",
                "line": idx,
                "message": "[+keeplinked] preserves host-side .sym linker artifacts for relocated bootstrap binaries (does not apply to non-relocated apps or inflate target IFS RAM)."
            })
    if has_io_sock and not has_if_up:
        findings.append({
            "rule": "TG-IFS-006",
            "severity": "WARNING",
            "line": io_sock_line,
            "message": "io-sock launched without interface readiness check (if_up -p presence / if_up -l link / if_up <iface> IP availability)."
        })
    elif has_io_sock and has_if_up_presence and not has_if_up_link and not has_if_up_avail:
        findings.append({
            "rule": "TG-IFS-006C",
            "severity": "WARNING",
            "line": io_sock_line,
            "message": "if_up -p checks interface presence only (does not verify physical link -l or IP configuration via if_up <iface>)."
        })
    return findings


def audit_ipc(text: str) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    clean = re.sub(r"/\\*[\\s\\S]*?\\*/", lambda m: "\\n" * m.group(0).count("\\n"), text)
    clean = re.sub(r"//[^\\n]*", "", clean)
    lines = clean.splitlines()
    pi_attrs = set(re.findall(r"pthread_mutexattr_setprotocol\\s*\\(\\s*&?\\s*([A-Za-z0-9_]+)\\s*,\\s*PTHREAD_PRIO_INHERIT\\s*\\)", clean))
    pi_mutexes = set()
    for m in re.finditer(r"pthread_mutex_init\\s*\\(\\s*&?\\s*([A-Za-z0-9_]+)\\s*,\\s*&?\\s*([A-Za-z0-9_]+)\\s*\\)", clean):
        if m.group(2) in pi_attrs:
            pi_mutexes.add(m.group(1))

    armed_timeout = False
    for idx, raw in enumerate(lines, start=1):
        line = raw.strip()
        if "_NTO_CHF_FIXED_PRIORITY" in line:
            findings.append({
                "rule": "TG-IPC-004",
                "severity": "CRITICAL",
                "line": idx,
                "message": "_NTO_CHF_FIXED_PRIORITY disables QNX native MsgSend priority inheritance."
            })
        if re.search(r"\\bTimerTimeout\\s*\\(", line):
            armed_timeout = True
        elif re.search(r"\\b(MsgReceive|pthread_mutex_lock|pthread_cond_wait)\\s*\\(", line):
            armed_timeout = False
        if re.search(r"\\bMsgSend\\s*\\(", line):
            if not armed_timeout:
                findings.append({
                    "rule": "TG-IPC-001",
                    "severity": "CRITICAL",
                    "line": idx,
                    "message": "Unbounded MsgSend() without one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY)."
                })
            armed_timeout = False
        lm = re.search(r"pthread_mutex_lock\\s*\\(\\s*&?\\s*([A-Za-z0-9_]+)\\s*\\)", line)
        if lm and lm.group(1) not in pi_mutexes:
            findings.append({
                "rule": "TG-IPC-002",
                "severity": "CRITICAL",
                "line": idx,
                "message": f"Mutex {lm.group(1)} locked without pthread_mutexattr_setprotocol(..., PTHREAD_PRIO_INHERIT) + pthread_mutex_init()."
            })
    return findings


def audit_trace(text: str, deadline_ms: float) -> Dict[str, Any]:
    latencies: List[float] = []
    reply_blocked = 0
    send_blocked = 0
    malformed = 0
    dropped_markers = 0
    missing_timestamps = 0
    candidate_deadline_us = (
        round(deadline_ms * 1_000_000.0) / 1000.0
        if (math.isfinite(deadline_ms) and deadline_ms > 0)
        else 0.0
    )
    valid_deadline = math.isfinite(deadline_ms) and deadline_ms > 0 and candidate_deadline_us > 0
    deadline_us = candidate_deadline_us if valid_deadline else 2000.0
    unit_scale = {"ns": 0.001, "us": 1.0, "ms": 1000.0, "s": 1_000_000.0}
    valid_states = {
        "RUNNING",
        "READY",
        "REPLY-BLOCKED",
        "SEND-BLOCKED",
        "MUTEX",
        "CONDVAR",
        "SLOG2",
        "INT",
    }
    rounding_note = (
        "Python CLI uses Nearest-Rank percentiles with round(..., 9) rank ceiling and "
        "IEEE-754 round(..., 2) (half-to-even) for p50_us/p95_us/p99_us/jitter_us display; "
        "TypeScript traceAnalyzer preserves exact sample values for Nearest-Rank percentiles "
        "at 0.001 us resolution."
    )

    if re.search(r"[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\ufffd]", text) or re.search(
        r"\\b(TRACE_HEADER|QNX_KER|__KEV__)\\b", text
    ):
        return {
            "format": "native_kev_binary",
            "samples": 0,
            "malformed": 1,
            "dropped_markers": 0,
            "missing_timestamps": 0,
            "percentile_method": "nearest_rank",
            "p50_us": 0,
            "p95_us": 0,
            "p99_us": 0,
            "jitter_us": 0,
            "reply_blocked": 0,
            "send_blocked": 0,
            "deadline_us": deadline_us,
            "rounding_note": rounding_note,
            "passed": False,
        }

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.search(
            r"\\b(EVENTS_DROPPED|BUFFER_OVERFLOW|LOST_EVENTS|TRACE_DROPPED|SLOG2_DROPPED)\\b",
            line,
            re.IGNORECASE,
        ):
            dropped_markers += 1
            continue
        if re.match(r"^-\\d+(?:\\.\\d+)?\\s*(?:ns|us|ms|s)?\\b", line, re.IGNORECASE):
            malformed += 1
            continue
        if re.match(r"^\\d+\\.\\d+\\.\\d+\\S*", line):
            malformed += 1
            continue

        ts_m = re.match(r"^(\\d+(?:\\.\\d+)?)\\s*(ns|us|ms|s)\\b", line, re.IGNORECASE)
        if not ts_m and re.match(
            r"^\\d+(?:\\.\\d+)?\\s+(?:\\[CPU\\d+\\]|COMM\\b|THREAD\\b|INT\\b|SLOG2\\b)",
            line,
            re.IGNORECASE,
        ):
            malformed += 1
            continue

        prio_m = re.search(r"\\bprio=([^\\s]+)", line, re.IGNORECASE)
        if prio_m:
            if not re.fullmatch(r"\\d+", prio_m.group(1)):
                malformed += 1
                continue
            prio_val = int(prio_m.group(1))
            if prio_val < 0 or prio_val > 255:
                malformed += 1
                continue

        lat_raw = re.search(r"\\blat=([^\\s]+)", line, re.IGNORECASE)
        if not lat_raw:
            malformed += 1
            continue
        lat_m = re.fullmatch(r"(\\d+(?:\\.\\d+)?)\\s*(ns|us|ms|s)", lat_raw.group(1), re.IGNORECASE)
        if not lat_m:
            malformed += 1
            continue
        lat_val = float(lat_m.group(1))
        if not math.isfinite(lat_val) or lat_val < 0:
            malformed += 1
            continue

        state_raw = re.search(r"\\bstate=([^\\s]+)", line, re.IGNORECASE)
        if not state_raw:
            malformed += 1
            continue
        state_upper = state_raw.group(1).upper()
        if state_upper not in valid_states:
            malformed += 1
            continue

        if not ts_m:
            missing_timestamps += 1
        if state_upper == "REPLY-BLOCKED":
            reply_blocked += 1
        elif state_upper == "SEND-BLOCKED":
            send_blocked += 1

        lat_us = round(lat_val * unit_scale[lat_m.group(2).lower()] * 1000.0) / 1000.0
        latencies.append(lat_us)

    latencies.sort()
    n = len(latencies)
    if n == 0:
        return {
            "format": "qnx_pulse_text",
            "samples": 0,
            "malformed": malformed,
            "dropped_markers": dropped_markers,
            "missing_timestamps": missing_timestamps,
            "percentile_method": "nearest_rank",
            "p50_us": 0,
            "p95_us": 0,
            "p99_us": 0,
            "jitter_us": 0,
            "reply_blocked": 0,
            "send_blocked": 0,
            "deadline_us": deadline_us,
            "rounding_note": rounding_note,
            "passed": malformed == 0 and dropped_markers == 0 and valid_deadline,
        }

    def pct(p: float) -> float:
        k = math.ceil(round((p * n) / 100.0, 9))
        idx = max(0, min(n - 1, k - 1))
        return latencies[idx]

    p50, p95, p99 = pct(50), pct(95), pct(99)
    jitter = max(0.0, p99 - p50)
    return {
        "format": "qnx_pulse_text",
        "samples": n,
        "malformed": malformed,
        "dropped_markers": dropped_markers,
        "missing_timestamps": missing_timestamps,
        "percentile_method": "nearest_rank",
        "p50_us": round(p50, 2),
        "p95_us": round(p95, 2),
        "p99_us": round(p99, 2),
        "jitter_us": round(jitter, 2),
        "reply_blocked": reply_blocked,
        "send_blocked": send_blocked,
        "deadline_us": deadline_us,
        "rounding_note": rounding_note,
        "passed": (
            p99 <= deadline_us
            and reply_blocked == 0
            and send_blocked == 0
            and malformed == 0
            and dropped_markers == 0
            and valid_deadline
        ),
    }


def write_output_safe(out_path: Path, payload: str, force: bool) -> Optional[str]:
    if out_path.exists() and not force:
        return (
            f"Refusing to overwrite existing output file {shlex.quote(str(out_path))}. "
            f"Re-run with --force to replace it."
        )
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")
        return None
    except OSError as exc:
        return f"Failed to write output file {shlex.quote(str(out_path))}: {exc}"


def main() -> int:
    parser = argparse.ArgumentParser(description="QNX-PULSE 8.0 TIMEGUARD Host CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    for name, help_text in [
        ("ifs", "Audit a QNX .build file"),
        ("ipc", "Audit QNX Neutrino C/C++ IPC source"),
        ("trace", "Analyze normalized QNX-PULSE text trace log"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("path", type=Path, help="Input file path (supports spaces when quoted)")
        if name == "trace":
            p.add_argument("--deadline-ms", type=float, default=2.0, help="Positive deadline in ms")
        p.add_argument("--json", action="store_true", help="Format output as JSON")
        p.add_argument("--out", type=Path, default=None, help="Optional output file path")
        p.add_argument("--force", action="store_true", help="Allow overwriting --out if it already exists")

    args = parser.parse_args()
    in_path: Path = args.path

    if not in_path.exists():
        print(f"ERROR: Input file does not exist: {shlex.quote(str(in_path))}", file=sys.stderr)
        return 2
    if not in_path.is_file():
        print(f"ERROR: Input path is not a regular file: {shlex.quote(str(in_path))}", file=sys.stderr)
        return 2

    if args.cmd == "trace":
        candidate_deadline_ns = (
            round(args.deadline_ms * 1_000_000.0)
            if (math.isfinite(args.deadline_ms) and args.deadline_ms > 0)
            else 0
        )
        if not math.isfinite(args.deadline_ms) or args.deadline_ms <= 0 or candidate_deadline_ns < 1:
            print(
                f"ERROR: --deadline-ms must be a positive finite number >= 0.000001 ms (1 ns) (got {args.deadline_ms}).",
                file=sys.stderr,
            )
            return 2

    try:
        content = in_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        print(f"ERROR: Cannot read UTF-8 text from {shlex.quote(str(in_path))}: {exc}", file=sys.stderr)
        return 2

    rendered = ""
    exit_code = 0

    if args.cmd == "ifs":
        findings = audit_ifs(content)
        critical = any(f["severity"] == "CRITICAL" for f in findings)
        exit_code = 1 if critical else 0
        if args.json:
            rendered = json.dumps({"module": "ifs", "input": str(in_path), "findings": findings}, indent=2)
        else:
            rendered = "\\n".join(
                f"[{f['severity']}] {f['rule']} (line {f['line']}): {f['message']}" for f in findings
            ) or "OK: 0 IFS findings."
    elif args.cmd == "ipc":
        findings = audit_ipc(content)
        critical = any(f["severity"] == "CRITICAL" for f in findings)
        exit_code = 1 if critical else 0
        if args.json:
            rendered = json.dumps({"module": "ipc", "input": str(in_path), "findings": findings}, indent=2)
        else:
            rendered = "\\n".join(
                f"[{f['severity']}] {f['rule']} (line {f['line']}): {f['message']}" for f in findings
            ) or "OK: 0 IPC findings."
    elif args.cmd == "trace":
        report = audit_trace(content, args.deadline_ms)
        exit_code = 0 if report["passed"] else 1
        if args.json:
            rendered = json.dumps({"module": "trace", "input": str(in_path), **report}, indent=2)
        else:
            rendered = (
                f"Samples={report['samples']} P50={report['p50_us']}us "
                f"P95={report['p95_us']}us P99={report['p99_us']}us "
                f"Jitter(P99-P50)={report['jitter_us']}us "
                f"REPLY-BLOCKED={report['reply_blocked']} SEND-BLOCKED={report['send_blocked']} Malformed={report['malformed']}"
            )

    if args.out is not None:
        err = write_output_safe(args.out, rendered + "\\n", args.force)
        if err:
            print(f"ERROR: {err}", file=sys.stderr)
            return 2
        print(f"Wrote report to {shlex.quote(str(args.out))}")
    else:
        print(rendered)

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
`;
}

export function analyzeToolchainBundle(rawCfg: ToolchainConfig): ToolchainBundleResult {
  const cfg = normalizeToolchainConfig(rawCfg);
  const paths = getBundlePaths(cfg);
  const supportedArch = isSupportedQnxArch(cfg.arch);

  const makefile = generateMakefile(cfg);
  const build = generateBuildTemplate(cfg);
  const secpol = generateSecpolSnippet(cfg);
  const qemu = generateQemuCommand(cfg);
  const cli = generatePythonCliBundle();

  const findings: DiagnosticFinding[] = [];
  const seenKeys = new Set<string>();
  const addFinding = (f: DiagnosticFinding) => {
    const key = `${f.ruleId}:${f.title}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    findings.push(f);
  };

  if (!supportedArch) {
    addFinding({
      id: 'tcn-invalid-arch',
      ruleId: 'TG-TCN-001',
      module: 'TOOLCHAIN',
      severity: 'CRITICAL',
      title: `Unsupported QNX target architecture "${String(cfg.arch)}"`,
      evidence: `arch="${String(cfg.arch)}" is not in supported QNX SDP 8.0 target set [aarch64le, x86_64].`,
      implication:
        'Generating qcc, strip, startup-*, or QEMU templates for an unverified architecture causes cross-compiler or boot failure.',
      remediation: 'Select aarch64le (qcc -Vgcc_ntoaarch64le) or x86_64 (qcc -Vgcc_ntox86_64).',
    });
  }

  if (!cfg.projectName || !/^[a-zA-Z0-9_-]+$/.test(cfg.projectName)) {
    addFinding({
      id: 'tcn-invalid-project',
      ruleId: 'TG-TCN-001B',
      module: 'TOOLCHAIN',
      severity: 'CRITICAL',
      title: 'Invalid or empty project / binary name',
      evidence: `projectName="${cfg.projectName}" must be non-empty alphanumeric/underscore/hyphen.`,
      implication:
        'Blank or space-containing binary names break Makefile target rules and /proc/boot ELF paths.',
      remediation: 'Provide a valid identifier such as lidar_fusion_node or pump_ctrl_daemon.',
    });
  }

  if (cfg.sourceFiles.length === 0) {
    addFinding({
      id: 'tcn-missing-sources',
      ruleId: 'TG-TCN-002',
      module: 'TOOLCHAIN',
      severity: 'CRITICAL',
      title: 'No C/C++ source files configured for compilation',
      evidence: 'SRCS list is empty (0 files configured).',
      implication:
        'Makefile link target $(TARGET_ELF) cannot produce an executable without at least one compiled object file.',
      remediation: 'Add at least one source file path (e.g., src/main.c).',
    });
  } else {
    const basenames = cfg.sourceFiles.map((s) => s.split('/').pop() || s);
    const dupBasenames = Array.from(
      new Set(basenames.filter((b, idx) => basenames.indexOf(b) !== idx))
    );
    if (dupBasenames.length > 0) {
      addFinding({
        id: 'tcn-duplicate-basename',
        ruleId: 'TG-TCN-002B',
        module: 'TOOLCHAIN',
        severity: 'WARNING',
        title: `Duplicate source basename(s) across directories (${dupBasenames.join(', ')})`,
        evidence: `sourceFiles=[${cfg.sourceFiles.join(', ')}] flatten via $(notdir $(SRCS)) into $(BUILD_DIR)/obj/%.o.`,
        implication:
          'Flattening object paths with $(notdir) causes identical filenames in different directories to collide during parallel or incremental builds.',
        remediation:
          'Rename colliding source files or preserve subdirectory structure in Makefile object paths.',
      });
    }
    const nonCFiles = cfg.sourceFiles.filter((s) => !/\.c$/i.test(s));
    if (nonCFiles.length > 0) {
      addFinding({
        id: 'tcn-non-c-sources',
        ruleId: 'TG-TCN-002C',
        module: 'TOOLCHAIN',
        severity: 'WARNING',
        title: `Non-.c source extension(s) require C++ compiler rules (${nonCFiles.join(', ')})`,
        evidence: `Configured sourceFiles=[${nonCFiles.join(', ')}], whereas generated Makefile pattern rules match %.c.`,
        implication:
          'GNU Make %.c -> %.o rules will not compile .cpp/.cc files unless C++ compiler flags and pattern rules are configured.',
        remediation: 'Use .c sources or add QCC C++ compilation rules (qcc -lang-c++).',
      });
    }
  }

  // Library dependency consistency check
  const hasSecpolLib = cfg.libraries.includes('secpol');
  const hasSlog2Lib = cfg.libraries.includes('slog2');
  if (cfg.secpolProfile === 'secpol-strict' && !hasSecpolLib) {
    addFinding({
      id: 'tcn-missing-secpol-lib',
      ruleId: 'TG-TCN-003',
      module: 'TOOLCHAIN',
      severity: 'WARNING',
      title: 'Strict secpol profile configured without -lsecpol in LDFLAGS',
      evidence: `secpolProfile="secpol-strict" while libraries=[${cfg.libraries.join(', ')}].`,
      implication:
        'Binaries dropping privileges or registering secpol types programmatically require libsecpol (-lsecpol / libsecpol.so).',
      remediation: 'Include "secpol" in target libraries so Makefile LDFLAGS (-lsecpol) and .build (libsecpol.so) match.',
    });
  }
  if (cfg.libraries.length === 0) {
    addFinding({
      id: 'tcn-empty-libs',
      ruleId: 'TG-TCN-003B',
      module: 'TOOLCHAIN',
      severity: 'WARNING',
      title: 'No QNX runtime libraries configured (LDFLAGS empty)',
      evidence: 'libraries=[] — neither -lsecpol nor -lslog2 linked.',
      implication:
        'Services typically link libslog2 (-lslog2) for system logging and libsecpol (-lsecpol) for ability scoping.',
      remediation: 'Confirm whether the binary is strictly libc-only or add required libraries (secpol, slog2).',
    });
  } else if (cfg.linkMode === 'static') {
    addFinding({
      id: 'tcn-static-linking-note',
      ruleId: 'TG-TCN-003C',
      module: 'TOOLCHAIN',
      severity: 'INFO',
      title: 'Static library linking (-Wl,-Bstatic) selected',
      evidence: `linkMode="static" with libraries=[${cfg.libraries.join(', ')}].`,
      implication:
        'Static linking embeds archive code into $(TARGET_ELF), increasing IFS RAM footprint and bypassing shared .so updates; verify static .a archives exist in QNX_TARGET.',
      remediation:
        'Use shared linking for system QNX libraries (libc.so, libslog2.so, libsecpol.so) unless an explicit static archive policy applies.',
    });
  }

  if (cfg.kernelVariant === 'procnto-smp-instr') {
    addFinding({
      id: 'tcn-instr-kernel',
      ruleId: 'TG-TCN-004',
      module: 'TOOLCHAIN',
      severity: 'WARNING',
      title: 'Instrumented kernel (procnto-smp-instr) selected in IFS template',
      evidence: 'kernelVariant="procnto-smp-instr" emitted into .bootstrap.',
      implication:
        'Instrumented kernels add event-tracing overhead that varies by event rate and must be measured on target; production deployment uses procnto-smp.',
      remediation: 'Switch Kernel Variant to procnto-smp before building production IFS images.',
    });
  }

  if (cfg.secpolProfile === 'secpol-permissive-dev') {
    addFinding({
      id: 'tcn-permissive-secpol',
      ruleId: 'TG-TCN-005',
      module: 'TOOLCHAIN',
      severity: 'WARNING',
      title: 'Permissive secpol learning mode active (allow_attach any)',
      evidence: 'secpolProfile="secpol-permissive-dev" emits allow_attach ... any; in .secpol.',
      implication:
        'Permissive learning policies log violations without denying unauthorized abilities or channel attaches.',
      remediation: 'Switch secpol Mode to Strict Enforcement once required abilities are verified.',
    });
  }

  if (!cfg.enableHardening) {
    addFinding({
      id: 'tcn-hardening-disabled',
      ruleId: 'TG-TCN-006',
      module: 'TOOLCHAIN',
      severity: 'WARNING',
      title: 'Compiler stack-protector & FORTIFY/RELRO hardening flags disabled',
      evidence: 'enableHardening=false omits -fstack-protector-strong, -D_FORTIFY_SOURCE=2, and -Wl,-z,relro,-z,now.',
      implication:
        'Disabling stack canaries and RELRO weakens binary exploit mitigation in safety/security-sensitive QNX services.',
      remediation: 'Enable Stack Protector & Fortify Flags for target builds.',
    });
  }

  if (!cfg.protectExistingOutputs) {
    addFinding({
      id: 'tcn-no-overwrite-guard',
      ruleId: 'TG-TCN-007',
      module: 'TOOLCHAIN',
      severity: 'WARNING',
      title: 'Existing output file overwrite protection disabled',
      evidence: 'protectExistingOutputs=false omits FORCE=1 guards in Makefile recipes.',
      implication:
        'Re-running make targets can silently overwrite existing ELF, secpol.bin, or IFS binaries.',
      remediation: 'Keep existing output protection enabled so overwrites require explicit FORCE=1.',
    });
  }

  // Cross-artifact relative path consistency check (when arch is valid)
  if (supportedArch && cfg.projectName) {
    const usesSecpol = cfg.secpolProfile !== 'secpol-none';
    const makefileHasBuildfile = makefile.includes(paths.buildfile);
    const makefileHasSecpolBin = !usesSecpol || makefile.includes(paths.secpolBinary);
    const makefileHasIfsBin = makefile.includes(paths.ifsImage);
    const buildHasTargetElf = build.includes(paths.targetBinary);
    const buildHasSecpolBin = !usesSecpol || build.includes(paths.secpolBinary);
    const qemuHasIfsBin = qemu.includes(paths.ifsImage);
    const buildHasLibMismatch =
      hasSlog2Lib && (!build.includes('libslog2.so') || !build.includes('slogger2'));

    if (
      !makefileHasBuildfile ||
      !makefileHasSecpolBin ||
      !makefileHasIfsBin ||
      !buildHasTargetElf ||
      !buildHasSecpolBin ||
      !qemuHasIfsBin ||
      buildHasLibMismatch
    ) {
      addFinding({
        id: 'tcn-bundle-mismatch',
        ruleId: 'TG-TCN-009',
        module: 'TOOLCHAIN',
        severity: 'CRITICAL',
        title: 'Bundle cross-artifact relative path inconsistency detected',
        evidence: 'One or more generated artifacts disagree on $(TARGET_ELF), $(SECPOL_BIN), $(IFS_BIN), or library dependencies.',
        implication: 'mkifs or QEMU will fail with missing files or stale binaries if artifact paths diverge.',
        remediation: 'Regenerate the complete toolchain bundle from a consistent ToolchainConfig.',
      });
    }
  }

  addFinding({
    id: 'tcn-host-unverified',
    ruleId: 'TG-TCN-008',
    module: 'TOOLCHAIN',
    severity: 'INFO',
    title: 'Host-generated templates unverified against local QNX SDP 8.0 / QEMU runtime',
    evidence: 'Templates generated statically on host; qcc, secpolcompile, mkifs, and QEMU were NOT executed here.',
    implication:
      'QEMU boot compatibility and binary linkage remain unverified until built inside a sourced QNX SDP 8.0 environment with a target IFS image.',
    remediation:
      'Run `source qnxsdp-env.sh && make preview && make all` on your QNX build host, then test boot with a verified IFS image.',
  });

  return {
    config: cfg,
    isSupportedArch: supportedArch,
    artifacts: {
      makefile: { filename: 'Makefile', content: makefile },
      build: { filename: paths.buildfile, content: build },
      secpol: { filename: paths.secpolSource, content: secpol },
      qemu: { filename: paths.qemuScript, content: qemu },
      cli: { filename: 'qnx_pulse_cli.py', content: cli },
    },
    bundlePaths: paths,
    findings,
    counts: computeDiagnosticCounts(findings),
  };
}
