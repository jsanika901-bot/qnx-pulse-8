# QNX-PULSE 8.0

**Analyze Deeper. Build Smarter. Trust Every Millisecond.**

QNX-PULSE 8.0 is a host-side QNX SDP 8.0 developer workbench powered by the **TIMEGUARD Deterministic Reliability Engine** and a six-module web workspace—including an optional server-side **Gemini Engineering Advisor** with an automatic deterministic offline fallback.

> **Engineering Integrity Notice:** QNX-PULSE 8.0 is a **Host Static & Trace Diagnostic Tool** running in desktop browsers (and locally via Node.js). It distinguishes heuristic host estimates and structured demonstration logs from measured QNX SDP 8.0 target outputs (`mkifs -v`, `tracelogger` / `.kev`). Target **`qcc` compilation, QNX Neutrino execution, QEMU boot, Worst-Case Execution Time (WCET), hardware timing verification, and hardware-in-the-loop (HIL)** remain **NOT VERIFIED**, and this tool **does not** claim **ISO 26262** certification.

---

## Architecture Overview

- **Frontend SPA (`src/`):** React 19, TypeScript, Tailwind CSS v4, and `lucide-react` rendering a responsive **six-module** dark engineering console (`#060A0F` / `#0D141F` / `#00D4FF`): five main workbench tabs (`IFS Buildfile`, `IPC & Priority`, `Trace Analyzer`, `Toolchain CLI`, `Codelab`) plus the integrated **Engineering Advisor** (`AdvisorDrawer` / `AdvisorPanel`). Runs directly in modern desktop browsers on **Windows, macOS, and Linux** with no native desktop installer required.
- **TIMEGUARD Deterministic Engines (`src/engines/`):** Client-side static analyzers and code/CLI generators operating deterministically without external network calls. Global diagnostics aggregate directly across modules via `aggregateCombinedFindings()` to guarantee strict ID uniqueness and exact `Critical / Warning / Info / Total` counter parity.
- **Backend Server (`server.ts`) & Vercel Serverless API (`api/`):**
  - `server.ts` runs Express (`PORT=3000` by default) serving Vite middleware in development (`NODE_ENV !== 'production'`) or `dist/` in production (`NODE_ENV=production`), exporting `createServerApp()` and delegating to `api/_advisorCore.ts`.
  - `api/health.ts` and `api/advisor.ts` (configured via `vercel.json`) provide native Vercel Serverless Functions for `GET /api/health` and `POST /api/advisor` so `GEMINI_API_KEY` remains strictly server-side in `process.env` and never leaks into frontend code or `dist/` bundles.
  - Falls back cleanly to `buildOfflineDeterministicAdvice()` (`src/engines/offlineAdvisor.ts`) when `GEMINI_API_KEY` is unconfigured or offline mode is toggled.

### Source Layout

```text
├── LICENSE                            # MIT open-source license
├── server.ts                          # Express server, static SPA host, /api/health & /api/advisor proxy
├── vercel.json                        # Vercel Vite SPA + /api/* serverless routing configuration
├── api/
│   ├── _advisorCore.ts                # Shared Gemini API client, JSON parsing & key-redaction core
│   ├── advisor.ts                     # Vercel Serverless POST /api/advisor endpoint
│   └── health.ts                      # Vercel Serverless GET /api/health endpoint
├── index.html                         # HTML entry & metadata
├── src/
│   ├── App.tsx                        # Six-module workbench orchestration, Codelab state & integrity footer
│   ├── types/qnx.ts                   # Shared TypeScript interfaces for all 6 modules
│   ├── data/
│   │   ├── presets.ts                 # Built-in IFS, IPC, and Trace presets
│   │   └── codelabLessons.ts          # 5 audited QNX SDP 8.0 interactive Codelab lessons
│   ├── engines/
│   │   ├── ifsAnalyzer.ts             # IFS .build / mkifs analyzer, MiB/MB heuristics & reversible diffs
│   │   ├── ipcAnalyzer.ts             # Neutrino IPC PI, mutex, shutdown lifecycle & rcvid analyzer
│   │   ├── traceAnalyzer.ts           # Nearest-Rank latency, jitter, burst, .kev guard & log normalizer
│   │   ├── toolchainGenerator.ts      # Unverified qcc Makefile, .build, .secpol, QEMU & Python CLI bundle
│   │   ├── codelabValidator.ts        # Deterministic QNX Codelab technical accuracy validator
│   │   ├── diffUtils.ts               # Bounded-memory LCS/lookahead diffs & cross-module aggregation
│   │   └── offlineAdvisor.ts          # Deterministic offline fallback when Gemini API is unavailable
│   └── components/
│       ├── IfsBuildfileModule.tsx     # Module 01 UI (IFS Buildfile Intelligence)
│       ├── IpcPriorityModule.tsx      # Module 02 UI (Real-Time IPC & Thread Priority Visualizer)
│       ├── TraceAnalyzerModule.tsx    # Module 03 UI (TIMEGUARD Trace & Log Anomaly Analyzer)
│       ├── ToolchainModule.tsx        # Module 04 UI (QNX 8.0 Toolchain Generator & Host CLI)
│       ├── CodelabModule.tsx          # Module 05 UI (Interactive QNX 8.0 Codelab)
│       ├── AdvisorPanel.tsx           # Module 06 UI (Gemini / Offline Engineering Advisor Panel)
│       ├── AdvisorDrawer.tsx          # Module 06 UI (Slide-over Engineering Advisor Drawer)
│       └── FindingsList.tsx           # Shared diagnostic finding renderer
└── tests/
    └── timeguard.test.ts              # 63 automated unit, C11/TSan lifecycle, CLI, API & integration tests
```

---

## Integrated Modules (6 Total)

### 01. IFS Buildfile Intelligence (`*.build` / `mkifs`)
- Audits QNX SDP 8.0 bootfiles across `.bootstrap` and `[+script] .script`.
- Validates `slogger2` startup ordering (`waitfor /dev/slog2`) strictly against demonstrated `libslog2` dependencies.
- Enforces `io-sock` readiness semantics without recommending `waitfor /dev/socket`, distinguishing `if_up -p <iface>` (presence), `if_up -l <iface>` (physical link state), and `if_up <iface>` (interface availability/IP configuration, subject to timeout).
- Distinguishes default `mkifs` executable stripping vs `[+raw]`, rejects invalid `[+strip]`/`[-strip]` attributes, and accurately models `[+keeplinked]` as host `.sym` retention for relocated bootstrap binaries rather than target RAM inflation.
- Reports heuristic footprint estimates in both binary `KiB`/`MiB` and decimal `MB`, with reversible before/after auto-remediation and `.build` download.

### 02. Real-Time IPC & Thread Priority Visualizer
- Analyzes QNX Neutrino `MsgSend()`, `MsgReceive()`, `MsgReply()`, `MsgError()`, and `MsgSendPulse()` architectures.
- Models native transitive priority inheritance across `ChannelCreate(0)` vs broken PI under `_NTO_CHF_FIXED_PRIORITY`.
- Checks per-call one-shot `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, ...)`, per-mutex `pthread_mutexattr_setprotocol(..., PTHREAD_PRIO_INHERIT)` initialization, condition-variable risks, slow I/O inside server loops, `rcvid == -1 / 0 / > 0` handling, and ordered 6-step channel/thread shutdown lifecycles.
- Renders interactive thread priority/state diagrams and reversible C/C++ remediation diffs (target `qcc` compilation, Neutrino runtime behavior, WCET, and HIL timing remain **NOT VERIFIED**).

### 03. TIMEGUARD Trace & Log Anomaly Analyzer
- Computes documented **Nearest-Rank** `P50`, `P95`, and `P99` latencies (no synthetic interpolation) and three explicit jitter metrics: Tail Jitter (`P99 - P50`), Peak-to-Peak (`Max - Min`), and Sequential Jitter.
- Enforces host browser upload/memory safety caps (`2 MiB` / `20,000` line uploads, `4 MiB` / `25,000` line engine caps, bounded-memory `computeLineDiff`, and `1,000`-row preview caps) and strictly rejects incomplete `lat=`/`state=` records without synthesizing `0us` or `RUNNING`.
- Separates `REPLY-BLOCKED` vs `SEND-BLOCKED` IPC bursts per `(CPU, process, thread)` and target, separates `MUTEX` vs `CONDVAR` `TG-TRC-002` spikes, isolates missing-timestamp events from chronological burst/sequential-jitter math, detects out-of-order/duplicate timestamps and capture gaps (`EVENTS_DROPPED`), and distinguishes isolated single-sample spikes from sustained bursts.
- Clearly separates normalized `QNX-PULSE` structured text demonstration logs from raw binary `.kev` captures (`tracelogger` / `traceprinter`); measured target **WCET** and hardware timing remain **NOT VERIFIED**.

### 04. QNX 8.0 Toolchain Generator & Host CLI Bundle
- Generates **unverified host templates** for QNX SDP 8.0 `aarch64le` (`qcc -Vgcc_ntoaarch64le`) and `x86_64` (`qcc -Vgcc_ntox86_64`) across shared, static, and mixed linking modes.
- Separates host helper `cc` from target `qcc`, distinguishes `.secpol` text policy source from `secpolcompile` binary output, preserves unstripped host ELFs alongside stripped staging binaries, enforces `FORCE=1` / `CONFIRM_CLEAN=1` overwrite guards, and labels QEMU scripts as unverified launch templates.
- Exports a standalone Python 3 CLI (`qnx_pulse_cli.py`) supporting `ifs`, `ipc`, and `trace` static audits (aligned with the TypeScript `traceAnalyzer` validation rules) with path-with-spaces safety and `--out` overwrite protection (`--force`).

### 05. Interactive QNX 8.0 Codelab
- 5 audited interactive lessons covering IFS boot synchronization (`if_up -p/-l/IP`), `secpol` source vs compiled `secpol.bin`, Neutrino synchronous IPC (`rcvid == -1/0/>0`), `PTHREAD_PRIO_INHERIT` + one-shot `TimerTimeout` (explicitly distinguishing configured timeouts from measured target WCET), and `SEND-BLOCKED` vs `REPLY-BLOCKED` trace interpretation.
- Displays target placeholders/assumptions, deterministic per-lesson TIMEGUARD verification checks (`TG-LAB-*`), persistent quiz progress across tab navigation, and one-click Workbench preset launchers.

### 06. Engineering Advisor (Gemini + Deterministic Offline Fallback)
- Accessible globally via the **Engineering Advisor** slide-over drawer (`AdvisorDrawer.tsx`) and inline inside Toolchain (`AdvisorPanel.tsx`), consuming a compact snapshot of active TIMEGUARD diagnostics (`App.tsx`).
- Calls the server-side `POST /api/advisor` proxy (`api/_advisorCore.ts` -> `@google/genai`, defaulting to `gemini-2.5-flash`) with strict structured JSON output (`Deterministic Evidence -> Engineering Implication -> Suggested Fix`) and automatic secret redaction.
- Automatically switches to the local deterministic **TIMEGUARD Offline Engine** (`src/engines/offlineAdvisor.ts`) whenever `GEMINI_API_KEY` is absent, `/api/advisor` is unavailable, or **Offline Deterministic Mode** is toggled on.

---

## Installation, Platform Support & Usage

### Target & Host Platform Compatibility
- **Target RTOS:** Built for **QNX Software Development Platform (SDP) 8.0** / QNX Neutrino 8.0 workflows (`aarch64le`, `x86_64`).
- **Host Web App (No Native Desktop Installer):** QNX-PULSE 8.0 is a browser-based web application (hosted on Vercel or served locally via Node.js). It can be demonstrated in modern desktop browsers (Chrome, Edge, Firefox, Safari) on **Windows, macOS, and Linux** without installing a native desktop binary.
- **Local Host Runtime Prerequisites (if running locally instead of using the hosted web app):**
  - **Node.js** `>= 22.14` (verified on `v22.23.5`, which executes `server.ts` directly for `npm start`)
  - **npm** (included with Node.js)
  - **Python 3** (optional, required on Windows/macOS/Linux only when executing the exported `qnx_pulse_cli.py` host CLI script)
  - **GCC + GNU Make** (optional, exercised by local C11/TSan simulation and Makefile `-n` dry-run tests on POSIX hosts)

### 1. Install Dependencies
```bash
npm install
```

### 2. Configure Environment (Optional Gemini Advisor)
Copy `.env.example` to `.env` if you want to enable the optional server-side Gemini Engineering Advisor (`gemini-2.5-flash`):
- **macOS / Linux:**
  ```bash
  cp .env.example .env
  ```
- **Windows (PowerShell):**
  ```powershell
  Copy-Item .env.example .env
  ```
Edit `.env` and replace `"MY_GEMINI_API_KEY"` with your Gemini API key. Never commit `.env` or any real secret keys. If no key is configured, the workbench runs fully using the **TIMEGUARD Deterministic Offline Engine**.

### 3. Run Locally (Development)
```bash
npm run dev
```
Open `http://localhost:3000` in Chrome, Edge, Firefox, or Safari on Windows, macOS, or Linux.

### 4. Build & Run in Production Mode
- **macOS / Linux:**
  ```bash
  npm run build
  NODE_ENV=production npm start
  curl http://localhost:3000/api/health
  ```
- **Windows (PowerShell):**
  ```powershell
  npm run build
  $env:NODE_ENV="production"; npm start
  Invoke-RestMethod http://localhost:3000/api/health
  ```

### 5. Deploy to Vercel (Hosted Web App)
The repository includes `vercel.json` and serverless functions under `api/`:
1. Import the public repository into **Vercel** (framework preset: **Vite**).
2. Keep the default settings read from `vercel.json`:
   - Build Command: `npm run build`
   - Output Directory: `dist`
   - Serverless Functions: `api/health.ts` (`GET /api/health`) and `api/advisor.ts` (`POST /api/advisor`)
3. *(Optional)* In Vercel **Project Settings -> Environment Variables**, add `GEMINI_API_KEY` (and optionally `GEMINI_MODEL`). If omitted, the app runs deterministically using the built-in Offline Fallback.
4. Open the deployed `https://<your-app>.vercel.app` URL in any desktop browser on Windows, macOS, or Linux.

### 6. Run Tests & Type Checking
```bash
npm test            # Runs 63 automated subtests (unit, C11/TSan lifecycle, CLI, API & integration tests)
npm run lint        # Runs tsc --noEmit
npm run build       # Builds production Vite bundle to dist/
```

---

## Testing Summary

Latest local verification on **Node.js v22.23.5**:
- `npm test`: **63/63 subtests passed (`0` failed)** across `tests/timeguard.test.ts` (Tests `1–61`), including live `python3` execution of `qnx_pulse_cli.py`, GNU Make `-n` dry-run validation, C11 + ThreadSanitizer (`-fsanitize=thread`) IPC lifecycle simulations, Express `/api/health` + `/api/advisor` tests, bounded-memory `computeLineDiff` checks, and cross-module diagnostic counter parity tests.
- `npm run lint` (`tsc --noEmit`): **Passed (`0` errors)**.
- `npm run build` (`vite build`): **Passed** (`dist/index.html`, CSS, and JS assets generated cleanly).

---

## Engineering Limitations & Non-Claims

1. **No QNX SDP 8.0 Compilation or Target Execution (`NOT VERIFIED`):** QNX-PULSE 8.0 does not bundle `qcc`, `mkifs`, `secpolcompile`, `procnto-smp`, `slogger2`, `io-sock`, `tracelogger`, or `traceprinter`. All generated Makefiles, `.build` files, `.secpol` policies, C/C++ remediation diffs, and QEMU commands are unverified host templates until compiled with `qcc` and executed in a licensed QNX SDP 8.0 / Neutrino environment.
2. **No Measured WCET, Hardware Testing, QEMU Boot, or HIL Verification (`NOT VERIFIED`):** **Worst-Case Execution Time (WCET)** has **NOT been measured or verified** by any static analyzer or trace calculation in this tool. Observed latencies (`P50`/`P95`/`P99`, jitter, and timeout bounds) from demonstration logs and heuristic IFS footprint numbers (`KiB`/`MiB`/`MB`) do not substitute `mkifs -v`, real target hardware testing, `tracelogger` `.kev` profiling, QEMU target boot, or hardware-in-the-loop (HIL) timing verification.
3. **No Safety Certification Claims:** Does not claim **ISO 26262**, IEC 62304, or production safety certification.
