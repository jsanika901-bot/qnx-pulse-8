import { IFS_PRESETS, IPC_PRESETS, TRACE_PRESETS } from './presets';
import { CodelabLesson } from '../types/qnx';

export const CODELAB_LESSONS: CodelabLesson[] = [
  {
    id: 'lesson-ifs-boot',
    number: '01',
    topic: 'ifs',
    title: 'QNX 8.0 IFS Boot Scripts, waitfor & io-sock Readiness',
    objective:
      'Understand .bootstrap vs .script execution, waitfor timeout semantics, selective slogger2 ordering, and io-sock readiness using if_up -p, if_up -l, and if_up.',
    explanation: [
      'A QNX SDP 8.0 Image Filesystem (.build compiled by mkifs) executes .bootstrap first to run board startup (e.g., startup-gic-v3) and launch the microkernel (procnto-smp). Afterward, [+script] .script executes commands sequentially.',
      'Commands ending in & run asynchronously in the background. Services that link libslog2.so and call slog2_register() during startup need "waitfor /dev/slog2 5" after "slogger2 &" so /dev/slog2 is registered first. Note that waitfor <path> [timeout_s] continues booting (printing an error) if the timeout expires—it does not halt the boot script automatically.',
      'For io-sock networking, waitfor /dev/socket is not a universal network readiness check. Distinguish the three QNX if_up behaviors carefully: "if_up -p <interface>" waits only for interface presence (do not confuse -p with physical link readiness), "if_up -l <interface>" waits for physical link state (carrier up, driver-dependent), and "if_up <interface>" (without -p/-l) waits for interface availability/configuration including IP configuration, subject to timeout.',
    ],
    codeSnippet: `# Target placeholders: startup-gic-v3 (ARM64 GICv3 BSP), dwc_eqos / dwc0 NIC
[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    PATH=/proc/boot:/bin:/usr/bin
    LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib:/lib/dll
    procnto-smp -mr
}

[+script] .script = {
    slogger2 -s 4096k -U 101:101 &
    waitfor /dev/slog2 5   # Needed before libslog2-dependent clients; continues on timeout

    io-sock -d dwc_eqos &
    if_up -p dwc0                       # Wait for interface presence (placeholder: dwc0)
    ifconfig dwc0 192.168.10.20/24 up   # Interface IP & UP configuration
    if_up -l dwc0                       # Wait for physical link state (driver-dependent)
    if_up dwc0                          # Wait for interface availability/IP config (timeout-bounded)
}
libc.so
libslog2.so
libsocket.so`,
    placeholdersAndAssumptions: [
      'Board-specific placeholders: startup-gic-v3, dwc_eqos, dwc0, and 192.168.10.20/24 depend on your BSP hardware; if_up -l link-state reporting depends on NIC driver support and if_up waits are subject to retry/timeout flags (-r/-s/-m).',
      'Unverified host template: syntax and boot timing must be validated with mkifs -v and target hardware boot.',
    ],
    checkQuestion:
      'What happens if a libslog2-linked service starts immediately after "slogger2 &" without "waitfor /dev/slog2 5"?',
    checkOptions: [
      'mkifs refuses to build the IFS image.',
      'The service can call slog2_register() before /dev/slog2 is registered, dropping early startup logs (and if waitfor times out, boot still proceeds with an error).',
      'procnto-smp automatically blocks all child processes until slogger2 finishes initializing.',
    ],
    correctOptionIdx: 1,
    checkFeedback:
      'Correct. Backgrounded (&) resource managers race against subsequent script lines unless ordered with waitfor, and waitfor logs an error and continues if its timeout expires.',
    workbenchTarget: {
      module: 'ifs',
      presetId: IFS_PRESETS[0].id,
      label: 'Load Broken Robotics .build into Workbench',
    },
  },
  {
    id: 'lesson-secpol',
    number: '02',
    topic: 'secpol',
    title: 'Security Policy: .secpol Source vs Compiled secpol.bin',
    objective:
      'Distinguish human-authored .secpol policy sources from compiled binary policies (secpolcompile) and replace [uid=0 gid=0] with scoped secpol types.',
    explanation: [
      'Running daemons as [uid=0 gid=0] grants unrestricted root procmgr abilities across the OS. In hardened QNX SDP 8.0 systems, services launch with dedicated non-root UID/GIDs and a secpol type attribute such as [uid=110 gid=110 type=lidar_svc_t].',
      'Always distinguish the human-authored policy source file (e.g., secpol/lidar_svc.secpol, using lowercase ability keywords like priority and mem_lock rather than C PROCMGR_AID_* macros) from the compiled binary policy (/proc/boot/secpol.bin) produced on the build host by secpolcompile -o secpol.bin lidar_svc.secpol and loaded in QNX 8.0 via secpolpush /proc/boot/secpol.bin.',
      'Policy rules, ability ranges, and channel types below are illustrative placeholders only—exact syntax and allowed operations depend on your full system policy and remain unverified until compiled by secpolcompile and tested on target.',
    ],
    codeSnippet: `# 1) POLICY SOURCE (secpol/lidar_svc.secpol — illustrative unverified template):
# Uses .secpol lowercase ability names (C code uses PROCMGR_AID_PRIORITY / PROCMGR_AID_MEM_LOCK).
type lidar_svc_t;
allow lidar_svc_t self:ability {
    priority:1-220
    mem_lock
};
allow lidar_svc_t slogger2_t:channel connect;

# 2) HOST BUILD STEP (QNX SDP 8.0 secpolcompile):
# secpolcompile -o build/aarch64le/secpol.bin secpol/lidar_svc.secpol

# 3) TARGET IFS .script & STAGING (pushes COMPILED binary output via secpolpush):
[+script] .script = {
    secpolpush /proc/boot/secpol.bin
    [uid=110 gid=110 type=lidar_svc_t] /proc/boot/lidar_fusion_node &
}
[perms=0444] /proc/boot/secpol.bin = build/aarch64le/secpol.bin`,
    placeholdersAndAssumptions: [
      'Placeholders: lidar_svc_t, uid=110/gid=110, and ability list vary per application architecture.',
      'Unverified policy syntax: compile with QNX SDP 8.0 secpolcompile and audit permissive violations before deploying.',
    ],
    checkQuestion:
      'Why must secpol/lidar_svc.secpol be compiled with secpolcompile before running secpolpush in .script?',
    checkOptions: [
      'procnto-smp directly parses plain-text .secpol files at boot without compilation.',
      'The target secpolpush utility pushes the compiled binary secpol.bin produced by secpolcompile, whereas .secpol is only the host-side text policy source.',
      'secpolcompile converts C source files into IFS bootstrap binaries.',
    ],
    correctOptionIdx: 1,
    checkFeedback:
      'Correct. secpol.bin is the compiled binary output pushed by secpolpush at target boot; .secpol is the host-authored text policy source.',
    workbenchTarget: {
      module: 'ifs',
      presetId: IFS_PRESETS[2].id,
      label: 'Load Hardened QNX 8.0 Baseline into Workbench',
    },
  },
  {
    id: 'lesson-ipc-basics',
    number: '03',
    topic: 'ipc',
    title: 'Synchronous IPC: MsgSend, MsgReceive, MsgReply & MsgError',
    objective:
      'Master QNX Neutrino client-server blocking transitions (SEND-blocked vs REPLY-blocked), rcvid validation (-1, 0, >0), and error replies.',
    explanation: [
      'A server calls ChannelCreate(0) and waits in MsgReceive(chid, &msg, sizeof(msg), NULL). A client attaches via ConnectAttach() and sends a synchronous message via MsgSend(). While waiting for MsgReceive(), the client is SEND-blocked; once received by the server, the client transitions to REPLY-blocked until the server calls MsgReply() or MsgError().',
      'During synchronous MsgSend(), QNX Neutrino natively propagates the client thread’s scheduling priority to the receiving server thread (unless _NTO_CHF_FIXED_PRIORITY is set on the channel).',
      'Every MsgReceive() loop must handle three distinct return ranges: rcvid == -1 (error—inspect errno, retry on EINTR or exit on EBADF), rcvid == 0 (kernel _pulse notification in msg.pulse—never pass rcvid 0 to MsgReply), and rcvid > 0 (client message—every code path must call MsgReply() or MsgError(), checking their return values for -1 if a client timed out or detached).',
    ],
    codeSnippet: `typedef union {
    struct _pulse pulse;
    app_req_t     req;   // Placeholder: application request struct
} server_msg_t;

// Server thread (placeholder types/structs):
int chid = ChannelCreate(0); // Native QNX priority inheritance active by default
while (1) {
    server_msg_t msg;
    int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
    if (rcvid == -1) {
        if (errno == EINTR) continue;
        break; // Fatal channel error (e.g., EBADF)
    }
    if (rcvid == 0) {
        handle_pulse(&msg.pulse); // Kernel pulse; do NOT call MsgReply(0, ...)
        continue;
    }
    // rcvid > 0: client is REPLY-blocked until MsgReply() or MsgError()
    if (!validate_request(&msg.req)) {
        if (MsgError(rcvid, EINVAL) == -1) { /* handle ESRCH/timeout */ }
        continue;
    }
    app_resp_t resp = process_request(&msg.req);
    if (MsgReply(rcvid, EOK, &resp, sizeof(resp)) == -1) { /* handle ESRCH/timeout */ }
}

// Client thread:
int coid = ConnectAttach(0, 0, chid, _NTO_SIDE_CHANNEL, 0);
int rc = MsgSend(coid, &req, sizeof(req), &resp, sizeof(resp)); // SEND -> REPLY-blocked`,
    placeholdersAndAssumptions: [
      'Placeholders: app_req_t, app_resp_t, validate_request(), process_request(), and handle_pulse().',
      'Production client loops should additionally arm one-shot TimerTimeout() prior to MsgSend() (covered in Lesson 04).',
    ],
    checkQuestion:
      'What happens if a server handles rcvid > 0 and executes an early "continue;" without calling MsgReply() or MsgError()?',
    checkOptions: [
      'The client thread remains REPLY-blocked indefinitely unless TimerTimeout was armed for that call.',
      'The kernel automatically replies EOK on the next MsgReceive() iteration.',
      'MsgReceive() converts the un-replied message into a _pulse.',
    ],
    correctOptionIdx: 0,
    checkFeedback:
      'Correct. Every rcvid > 0 message leaves the client REPLY-blocked until MsgReply() or MsgError() is invoked (or a TimerTimeout expires).',
    workbenchTarget: {
      module: 'ipc',
      presetId: IPC_PRESETS[0].id,
      label: 'Load Robotics IPC Pipeline into Workbench',
    },
  },
  {
    id: 'lesson-priority-inheritance',
    number: '04',
    topic: 'priority',
    title: 'Priority Inheritance, PTHREAD_PRIO_INHERIT & TimerTimeout',
    objective:
      'Understand native PI limits (_NTO_CHF_FIXED_PRIORITY), mutex protocol initialization, and one-shot TimerTimeout flags without confusing timeouts with measured WCET.',
    explanation: [
      'QNX Neutrino natively propagates priority through synchronous MsgSend() chains unless the channel disables it with _NTO_CHF_FIXED_PRIORITY. However, priority inheritance breaks if the server locks a non-inheriting mutex (missing pthread_mutexattr_setprotocol(..., PTHREAD_PRIO_INHERIT)) or blocks on slow flash/network I/O.',
      'TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, ...) is strictly one-shot: it arms a kernel timeout for the single next blocking call on that thread, covering both SEND-blocked and REPLY-blocked phases. Always re-arm it before each critical MsgSend() and check rc == -1 (ETIMEDOUT).',
      'Note: A configured timeout ceiling (e.g., 1.5 ms) is a fault-containment bound, NOT a measured target execution time—real latency and jitter must be verified on QNX target hardware. For high-rate telemetry, enqueue variable payloads into a bounded lock-free SPSC ring buffer and coalesce MsgSendPulse() watermarks (8-bit code + 32-bit value) to prevent pulse queue overflow.',
    ],
    codeSnippet: `// 1) Mutex initialization with explicit PTHREAD_PRIO_INHERIT (check return codes):
pthread_mutexattr_t attr;
if (pthread_mutexattr_init(&attr) == EOK &&
    pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT) == EOK) {
    pthread_mutex_init(&g_state_lock, &attr);
}
pthread_mutexattr_destroy(&attr);

// Avoid _NTO_CHF_FIXED_PRIORITY on RT server channels (it disables native PI):
// int chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY); // <-- BREAKS PI!
int chid = ChannelCreate(_NTO_CHF_UNBLOCK);

// 2) One-shot TimerTimeout before EACH critical MsgSend (timeout != measured WCET):
uint64_t timeout_ns = 1500000ULL; // 1.5 ms configured kernel ceiling (verify WCET on target)
if (TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL) == -1) {
    enter_safe_fallback(errno);
}
int rc = MsgSend(sensor_coid, &req, sizeof(req), &pose, sizeof(pose));
if (rc == -1) {
    enter_safe_fallback(errno); // Handles ETIMEDOUT or IPC failure
}

// 3) Telemetry decoupling: bounded SPSC ring buffer + coalesced 32-bit pulse watermark
if (spsc_ring_push(&g_telem_ring, &pose) != 0) {
    atomic_fetch_add(&g_telem_drops, 1); // Explicit overflow drop accounting
} else if (!atomic_flag_test_and_set(&g_pulse_armed)) {
    MsgSendPulse(logger_coid, 15, PULSE_CODE_TELEMETRY, pose.seq_id);
}`,
    placeholdersAndAssumptions: [
      'Placeholders: g_state_lock, sensor_coid, logger_coid, spsc_ring_push(), enter_safe_fallback(), and PULSE_CODE_TELEMETRY.',
      'Timing disclaimer: timeout_ns is a configured fault bound only; measure actual runtime latency with tracelogger on target hardware.',
    ],
    checkQuestion:
      'Which combination preserves priority inheritance while bounding a critical synchronous MsgSend() call?',
    checkOptions: [
      'Passing _NTO_CHF_FIXED_PRIORITY to ChannelCreate() and calling TimerTimeout() once at thread startup.',
      'Using ChannelCreate(0) (without _NTO_CHF_FIXED_PRIORITY), PTHREAD_PRIO_INHERIT on shared mutexes, and re-arming one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) before each MsgSend().',
      'Replacing every variable-size RPC payload directly with raw MsgSendPulse() calls.',
    ],
    correctOptionIdx: 1,
    checkFeedback:
      'Correct. TimerTimeout is one-shot (must be armed per blocking call), PTHREAD_PRIO_INHERIT protects mutex chains, and _NTO_CHF_FIXED_PRIORITY must be avoided on PI servers.',
    workbenchTarget: {
      module: 'ipc',
      presetId: IPC_PRESETS[2].id,
      label: 'Load Hardened Bounded-Timeout IPC into Workbench',
    },
  },
  {
    id: 'lesson-trace-anomaly',
    number: '05',
    topic: 'trace',
    title: 'Trace Diagnostics: SEND/REPLY-BLOCKED & Demo vs .kev Logs',
    objective:
      'Distinguish REPLY-BLOCKED vs SEND-BLOCKED stalls, separate normalized QNX-PULSE demo logs from binary .kev captures, and interpret Nearest-Rank percentiles vs deadlines.',
    explanation: [
      'In QNX IPC traces, SEND-BLOCKED means the client is waiting for the server to enter MsgReceive() (often queue contention or low server priority without PI), whereas REPLY-BLOCKED means the server already received the message and the client is waiting for MsgReply() or MsgError().',
      'TIMEGUARD’s built-in presets and Trace Analyzer operate on normalized QNX-PULSE structured text logs (host demonstration/normalized format)—NOT raw binary .kev files emitted by tracelogger on QNX targets. Native binary .kev captures must first be decoded on a QNX SDP 8.0 host via traceprinter -f capture.kev or QNX Momentics System Profiler.',
      'Latency interpretation: Nearest-Rank P50 can remain fast (e.g., 240 us) while P99 (e.g., 6410 us) and Tail Jitter (P99 - P50) breach your configured deadline. Always distinguish isolated single-cycle spikes from sustained multi-sample deadline-miss bursts.',
    ],
    codeSnippet: `# Normalized QNX-PULSE Structured Text Trace (NOT raw binary .kev; Deadline = 2.0 ms):
0.006150s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=195us  target=sensor_fusion
0.007400s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=REPLY-BLOCKED lat=2480us target=telemetry_gw
0.009910s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=REPLY-BLOCKED lat=4820us target=telemetry_gw
# Compare vs SEND-BLOCKED (client waiting before server calls MsgReceive):
0.011200s [CPU1] SLOG2  clinical_ui/3      prio=60  state=SEND-BLOCKED  lat=910us  target=slogger2

# To inspect native QNX SDP 8.0 kernel traces on a real QNX host:
# tracelogger -s 5 -f /dev/shmem/capture.kev
# traceprinter -f capture.kev -v > capture_decoded.txt`,
    placeholdersAndAssumptions: [
      'Demonstration text stream format: <ts> [CPUx] <TYPE> <proc/tid> prio=<n> state=<STATE> lat=<n><unit> target=<dst>.',
      'Host analysis only: does not claim native .kev binary decoding or real target execution results.',
    ],
    checkQuestion:
      'What is the difference between SEND-BLOCKED and REPLY-BLOCKED in QNX IPC trace diagnostics, and can TIMEGUARD execute raw .kev binaries directly?',
    checkOptions: [
      'Both mean the same state, and TIMEGUARD executes QNX .kev binaries natively in the browser.',
      'SEND-BLOCKED waits for server MsgReceive(), REPLY-BLOCKED waits for server MsgReply()/MsgError(); TIMEGUARD analyzes normalized text streams, whereas binary .kev requires traceprinter/Momentics.',
      'REPLY-BLOCKED only occurs with MsgSendPulse().',
    ],
    correctOptionIdx: 1,
    checkFeedback:
      'Correct. SEND-BLOCKED precedes MsgReceive(), REPLY-BLOCKED awaits MsgReply()/MsgError(), and raw binary .kev files must be decoded via traceprinter on QNX SDP 8.0.',
    workbenchTarget: {
      module: 'trace',
      presetId: TRACE_PRESETS[0].id,
      label: 'Load REPLY-BLOCKED Trace into Workbench',
    },
  },
];
