# QNX-PULSE 8.0

**Analyze Deeper. Build Smarter. Trust Every Millisecond.**

QNX-PULSE 8.0 is a host-side QNX SDP 8.0 developer workbench powered by the **TIMEGUARD Deterministic Reliability Engine** and an optional server-side **Gemini Engineering Advisor** (with an automatic deterministic offline fallback).

> **Engineering Integrity Notice:** QNX-PULSE 8.0 is a **Host Static & Trace Diagnostic Tool**. It distinguishes heuristic host estimates and demonstration logs from measured QNX SDP 8.0 target outputs (`mkifs -v`, `tracelogger` / `.kev`). It **does not** execute QNX binaries, boot QEMU images, perform hardware-in-the-loop (HIL) timing verification, or claim ISO 26262 certification.

---

## Architecture Overview

- **Frontend SPA (`src/`):** React 19, TypeScript, Tailwind CSS v4, and `lucide-react` rendering a responsive five-module dark engineering console (`#060A0F` / `#0D141F` / `#00D4FF`).
- **TIMEGUARD Deterministic Engines (`src/engines/`):** Client-side static analyzers and code/CLI generators operating deterministically without external network calls. Global diagnostics aggregate directly from all five modules via `aggregateCombinedFindings()` to guarantee strict ID uniqueness and exact `Critical / Warning / Info / Total` counter parity.
- **Backend Server (`server.ts`) & Vercel Serverless API (`api/`):**
  - `server.ts` runs Express (`PORT=3000` by default) serving Vite middleware in development (`NODE_ENV !== 'production'`) or `dist/` in production (`NODE_ENV=production`), exporting `createServerApp()` and delegating to `api/_advisorCore.ts`.
  - `api/health.ts` and `api/advisor.ts` (configured via `vercel.json`) provide native Vercel Serverless Functions for `GET /api/health` and `POST /api/advisor` so `GEMINI_API_KEY` remains strictly server-side in `process.env` and never leaks into frontend code or `dist/` bundles.
  - Falls back cleanly to `buildOfflineDeterministicAdvice()` (`src/engines/offlineAdvisor.ts`) when `GEMINI_API_KEY` is unconfigured or offline mode is toggled.

### Source Layout

```text
├── server.ts                          # Express server, static SPA host, /api/health & /api/advisor proxy
├── vercel.json                        # Vercel Vite SPA + /api/* serverless routing configuration
├── api/
│   ├── _advisorCore.ts                # Shared Gemini API client, JSON parsing & key-redaction core
│   ├── advisor.ts                     # Vercel Serverless POST /api/advisor endpoint
│   └── health.ts                      # Vercel Serverless GET /api/health endpoint
├── index.html                         # HTML entry & metadata
├── src/
│   ├── App.tsx                        # Cross-module state, lifted Codelab progress, global TIMEGUARD counters
│   ├── types/qnx.ts                   # Shared TypeScript interfaces for all 5 modules
│   ├── data/
│   │   ├── presets.ts                 # Built-in IFS, IPC, and Trace presets
│   │   └── codelabLessons.ts          # 5 audited QNX SDP 8.0 interactive Codelab lessons
│   ├── engines/
│   │   ├── ifsAnalyzer.ts             # IFS .build / mkifs analyzer, MiB/MB heuristics & reversible diffs
│   │   ├── ipcAnalyzer.ts             # Neutrino IPC priority inheritance, mutex & rcvid analyzer
│   │   ├── traceAnalyzer.ts           # Nearest-Rank latency, jitter, burst & log anomaly analyzer
│   │   ├── toolchainGenerator.ts      # Unverified qcc Makefile, .build, .secpol, QEMU & Python CLI bundle
│   │   ├── codelabValidator.ts        # Deterministic QNX Codelab technical accuracy validator
│   │   ├── diffUtils.ts               # LCS before/after line diffs & cross-module finding aggregation
│   │   └── offlineAdvisor.ts          # Deterministic offline fallback when Gemini API is unavailable
│   └── components/
│       ├── IfsBuildfileModule.tsx     # Module 01 UI
│       ├── IpcPriorityModule.tsx      # Module 02 UI
│       ├── TraceAnalyzerModule.tsx    # Module 03 UI
│       ├── ToolchainModule.tsx        # Module 04 UI
│       ├── CodelabModule.tsx          # Module 05 UI
│       ├── AdvisorPanel.tsx           # Gemini / Offline Engineering Advisor UI
│       ├── AdvisorDrawer.tsx          # Slide-over Advisor drawer
│       └── FindingsList.tsx           # Shared diagnostic finding renderer
└── tests/
    └── timeguard.test.ts              # 48 automated unit, API & cross-module integration tests
```

---

## Integrated Modules

### 01. IFS Buildfile Intelligence (`*.build` / `mkifs`)
- Audits QNX SDP 8.0 bootfiles across `.bootstrap` and `[+script] .script`.
- Validates `slogger2` startup ordering (`waitfor /dev/slog2`) strictly against demonstrated `libslog2` dependencies.
- Enforces `io-sock` readiness semantics without recommending `waitfor /dev/socket`, distinguishing `if_up -p <iface>` (presence), `if_up -l <iface>` (physical link state), and `if_up <iface>` (interface availability/IP configuration, subject to timeout).
- Distinguishes default `mkifs` executable stripping vs `[+raw]`, rejects invalid `[+strip]`/`[-strip]` attributes, and accurately models `[+keeplinked]` as host `.sym` retention for relocated bootstrap binaries rather than target RAM inflation.
- Reports heuristic footprint estimates in both binary `KiB`/`MiB` and decimal `MB`, with reversible before/after auto-remediation and `.build` download.

### 02. Real-Time IPC & Thread Priority Visualizer
- Analyzes QNX Neutrino `MsgSend()`, `MsgReceive()`, `MsgReply()`, `MsgError()`, and `MsgSendPulse()` architectures.
- Models native transitive priority inheritance across `ChannelCreate(0)` vs broken PI under `_NTO_CHF_FIXED_PRIORITY`.
- Checks per-call one-shot `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, ...)`, per-mutex `pthread_mutexattr_setprotocol(..., PTHREAD_PRIO_INHERIT)` initialization, condition-variable risks, slow I/O inside server loops, and `rcvid == -1 / 0 / > 0` handling.
- Renders interactive thread priority/state diagrams and reversible C/C++ remediation diffs.

### 03. TIMEGUARD Trace & Log Anomaly Analyzer
- Computes documented **Nearest-Rank** `P50`, `P95`, and `P99` latencies (no synthetic interpolation) and three explicit jitter metrics: Tail Jitter (`P99 - P50`), Peak-to-Peak (`Max - Min`), and Sequential Jitter.
- Distinguishes isolated single-sample deadline spikes from sustained multi-sample `REPLY-BLOCKED` / deadline-miss bursts.
- Detects out-of-order timestamps, duplicate timestamps, missing timestamps, capture gaps (`EVENTS_DROPPED` / cadence gaps), mixed/missing units, and malformed records.
- Clearly separates normalized `QNX-PULSE` structured text demonstration logs from raw binary `.kev` captures (`tracelogger` / `traceprinter`).

### 04. QNX 8.0 Toolchain Generator & Host CLI Bundle
- Generates **unverified host templates** for `aarch64le` (`qcc -Vgcc_ntoaarch64le`) and `x86_64` (`qcc -Vgcc_ntox86_64`) across shared, static, and mixed linking modes.
- Separates host helper `cc` from target `qcc`, distinguishes `.secpol` text policy source from `secpolcompile` binary output, preserves unstripped host ELFs alongside stripped staging binaries, enforces `FORCE=1` / `CONFIRM_CLEAN=1` overwrite guards, and labels QEMU scripts as unverified launch templates.
- Exports a standalone Python 3 CLI (`qnx_pulse_cli.py`) supporting `ifs`, `ipc`, and `trace` static audits with path-with-spaces safety and `--out` overwrite protection (`--force`).

### 05. Interactive QNX 8.0 Codelab
- 5 audited interactive lessons covering IFS boot synchronization (`if_up -p/-l/IP`), `secpol` source vs compiled `secpol.bin`, Neutrino synchronous IPC (`rcvid == -1/0/>0`), `PTHREAD_PRIO_INHERIT` + one-shot `TimerTimeout`, and `SEND-BLOCKED` vs `REPLY-BLOCKED` trace interpretation.
- Displays target placeholders/assumptions, deterministic per-lesson TIMEGUARD verification checks (`TG-LAB-*`), persistent quiz progress across tab navigation, and one-click Workbench preset launchers.

---

## Installation & Usage

### Prerequisites
- **Node.js** `>= 22.14` (verified with `v22.23.5`, which executes `server.ts` directly for `npm start`)
- **npm** (included with Node.js)
- **Python 3** (optional, required only when running the exported `qnx_pulse_cli.py` host script)

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment (Optional Gemini Advisor)
Copy `.env.example` to `.env` if you want to enable the optional server-side Gemini Engineering Advisor (`gemini-2.5-flash`):
```bash
cp .env.example .env
```
Edit `.env` and replace `"MY_GEMINI_API_KEY"` with your Gemini API key. Never commit `.env` or any real secret keys. If no key is configured, the workbench runs fully using the **TIMEGUARD Deterministic Offline Engine**.

### 3. Run Locally (Development)
```bash
npm run dev
```
The server starts on `http://localhost:3000`.

### 4. Build & Run in Production Mode
```bash
npm run build
NODE_ENV=production npm start
```
Verify API health:
```bash
curl http://localhost:3000/api/health
```

### 5. Run Tests & Type Checking
```bash
npm test            # Runs 48 automated unit, API, GNU Make dry-run & integration tests
npm run lint        # Runs tsc --noEmit
npm run build       # Builds production Vite bundle to dist/
```

---

## Testing Summary

Latest local verification on **Node.js v22.23.5**:
- `npm test`: **48/48 passed (`0` failed)**, including live `python3` execution of `qnx_pulse_cli.py`, GNU Make `-n` dry-run validation, Express `/api/health` + `/api/advisor` tests, and cross-module diagnostic counter parity tests.
- `npx tsc --noEmit`: **Passed (`0` errors)**.
- `npm run build`: **Passed** (`dist/index.html`, CSS, and JS assets generated cleanly).

---

## Engineering Limitations & Non-Claims

1. **No QNX SDP 8.0 Compilation or Target Execution:** QNX-PULSE 8.0 does not bundle `qcc`, `mkifs`, `secpolcompile`, `procnto-smp`, `slogger2`, `io-sock`, `tracelogger`, or `traceprinter`. All generated Makefiles, `.build` files, `.secpol` policies, and QEMU commands are unverified host templates until built and tested in a licensed QNX SDP 8.0 environment.
2. **No QEMU Boot or HIL Timing Verification:** Heuristic footprint numbers (`KiB`/`MiB`/`MB`) and trace metrics from demonstration logs do not replace `mkifs -v`, target `tracelogger` captures, or hardware-in-the-loop timing verification.
3. **No Certification Claims:** Does not claim ISO 26262, IEC 62304, or production safety certification.
