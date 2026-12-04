import { QnxArch } from '../types/qnx';

export interface IfsPreset {
  id: string;
  name: string;
  arch: QnxArch;
  description: string;
  content: string;
}

export const IFS_PRESETS: IfsPreset[] = [
  {
    id: 'robotics-lidar',
    name: 'Autonomous Robotics & LiDAR Fusion (aarch64le)',
    arch: 'aarch64le',
    description:
      'Deliberately contains slogger2 boot-race, broad root privilege, instrumented kernel, io-sock interface readiness, and [+raw] stripping bypass hazards.',
    content: `# QNX SDP 8.0 IFS Buildfile — Autonomous Robotics & LiDAR Fusion
# Target: ARM64 (aarch64le) SoC Compute Node

[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3 -v
    PATH=/proc/boot:/bin:/usr/bin:/sbin:/usr/sbin
    LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib:/lib/dll
    [+keeplinked] procnto-smp-instr -v
}

[+script] .script = {
    display_msg "Booting Autonomous LiDAR Compute Node (QNX 8.0)..."
    procmgr_symlink ../../proc/boot/libc.so.6 /usr/lib/ldqnx-64.so.2

    # Start system logger (HAZARD: no waitfor /dev/slog2 before slog2-dependent services)
    slogger2 -s 2048k &

    # Network stack & serial driver started without interface readiness checks
    devc-ser8250 -u1 0x09000000^2,33 &
    io-sock -d dwc_eqos &

    # Broad root UID/GID instead of secpol type scoping
    [uid=0 gid=0] lidar_fusion_node --rate=100hz --dev=/dev/ttyAMA0 --slog2 &
    [uid=0 gid=0] path_planner_svc --grid=0.05m &
    [uid=0 gid=0] motion_ctrl_rt --prio=220 &
    [uid=0 gid=0] telemetry_gw --bind=0.0.0.0:9100 &

    waitfor /dev/ttyAMA0 3
    reopen /dev/console
    [+session] ksh &
}

# Shared libraries & runtime
libc.so
libm.so
libcpp.so
libsecpol.so
libslog2.so
libsocket.so

# [+raw] overrides mkifs default executable stripping; [+keeplinked] only applies to relocated bootstrap binaries
[+raw] /proc/boot/lidar_fusion_node = ./build/aarch64le/lidar_fusion_node
[+keeplinked] /proc/boot/path_planner_svc = ./build/aarch64le/path_planner_svc
/proc/boot/motion_ctrl_rt = ./build/aarch64le/motion_ctrl_rt
/proc/boot/telemetry_gw = ./build/aarch64le/telemetry_gw
/proc/boot/slogger2 = slogger2
/proc/boot/devc-ser8250 = devc-ser8250
/proc/boot/io-sock = io-sock
/proc/boot/ksh = ksh
`,
  },
  {
    id: 'medical-infusion',
    name: 'Medical Infusion Controller (x86_64)',
    arch: 'x86_64',
    description:
      'Safety-critical x86_64 controller with watchdog synchronization gap, uid=0 root process, and bootstrap [+keeplinked] host .sym retention.',
    content: `# QNX SDP 8.0 IFS Buildfile — Medical Infusion Controller
# Target: x86_64 Embedded Module

[+compress]
[virtual=x86_64,bios] .bootstrap = {
    startup-x86 -v
    PATH=/proc/boot:/bin:/usr/bin
    LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib
    [+keeplinked] procnto-smp -v
}

[+script] .script = {
    display_msg "Initializing Infusion Controller (QNX SDP 8.0)"
    slogger2 -s 4096k &
    waitfor /dev/slog2 5

    # Watchdog & serial pump driver started concurrently without waitfor /dev/ham
    ham -v &
    devc-ser8250 -e -b115200 0x3f8,4 &
    waitfor /dev/ser1 5

    # Pump control runs as root uid=0 instead of scoped secpol type
    [uid=0 gid=0] pump_ctrl_daemon --channel-check=strict &
    [uid=200 gid=200 type=ui_panel_t] clinical_ui_bridge &
}

libc.so
libslog2.so
libham.so
libsecpol.so

# mkifs strips executables by default; keep unstripped host build artifacts separately for GDB
/proc/boot/pump_ctrl_daemon = ./build/x86_64/pump_ctrl_daemon
/proc/boot/clinical_ui_bridge = ./build/x86_64/clinical_ui_bridge
/proc/boot/slogger2 = slogger2
/proc/boot/ham = ham
/proc/boot/devc-ser8250 = devc-ser8250
`,
  },
  {
    id: 'hardened-baseline',
    name: 'Hardened Production QNX 8.0 Baseline',
    arch: 'aarch64le',
    description:
      'Compliant QNX 8.0 IFS using production procnto-smp, secpol types, deterministic waitfor ordering, if_up (-p/-l/IP) readiness, and default mkifs executable stripping.',
    content: `# QNX SDP 8.0 Hardened Production IFS Baseline
# Target: aarch64le Production Image

[+compress]
[virtual=aarch64le,raw] .bootstrap = {
    startup-gic-v3
    PATH=/proc/boot:/bin:/usr/bin
    LD_LIBRARY_PATH=/proc/boot:/lib:/usr/lib:/lib/dll
    procnto-smp -mr
}

[+script] .script = {
    display_msg "QNX SDP 8.0 Hardened Production Boot"
    procmgr_symlink ../../proc/boot/libc.so.6 /usr/lib/ldqnx-64.so.2

    # Security policy loaded prior to non-root services
    secpol -p /etc/system/secpol/secpol.bin
    waitfor /proc/secpol 5

    # Deterministic logging availability before slog2-dependent services
    slogger2 -s 4096k -U 101:101 &
    waitfor /dev/slog2 5

    [uid=102 gid=102 type=drv_ser_t] devc-ser8250 -u1 0x09000000^2,33 &
    waitfor /dev/ttyAMA0 5

    # Network stack + presence (-p), IP configuration, physical link (-l), and availability (if_up)
    [uid=103 gid=103 type=net_stack_t] io-sock -d dwc_eqos &
    if_up -p dwc0
    ifconfig dwc0 192.168.10.20/24 up
    if_up -l dwc0
    if_up dwc0

    [uid=110 gid=110 type=lidar_svc_t] lidar_fusion_node --rate=100hz &
    [uid=111 gid=111 type=motion_rt_t] motion_ctrl_rt --prio=220 &
    [uid=112 gid=112 type=telemetry_t] telemetry_gw --local-only &
}

libc.so
libm.so
libcpp.so
libsecpol.so
libslog2.so
libsocket.so

[perms=0444] /etc/system/secpol/secpol.bin = ./config/secpol.bin
/proc/boot/lidar_fusion_node = ./build/aarch64le/lidar_fusion_node
/proc/boot/motion_ctrl_rt = ./build/aarch64le/motion_ctrl_rt
/proc/boot/telemetry_gw = ./build/aarch64le/telemetry_gw
/proc/boot/slogger2 = slogger2
/proc/boot/devc-ser8250 = devc-ser8250
/proc/boot/io-sock = io-sock
`,
  },
];

export interface IpcPreset {
  id: string;
  name: string;
  description: string;
  code: string;
}

export const IPC_PRESETS: IpcPreset[] = [
  {
    id: 'robotics-ipc-pipeline',
    name: 'Autonomous Robotics IPC Pipeline (Hazards Present)',
    description:
      '4-thread QNX Neutrino architecture showing native MsgSend priority inheritance plus unbounded MsgSend, non-inheriting mutex, and synchronous logger coupling.',
    code: `// QNX Neutrino 8.0 Real-Time IPC Pipeline — Autonomous Robotics
#include <sys/neutrino.h>
#include <pthread.h>
#include <time.h>

static pthread_mutex_t g_fusion_lock; // Missing PTHREAD_PRIO_INHERIT!
static int g_fusion_chid = -1;
static int g_planner_chid = -1;
static int g_logger_chid = -1;

// Thread: Motion_Control | prio=220 | SCHED_FIFO
void* motion_control_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 220 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    int fusion_coid = ConnectAttach(0, 0, g_fusion_chid, _NTO_SIDE_CHANNEL, 0);
    int logger_coid = ConnectAttach(0, 0, g_logger_chid, _NTO_SIDE_CHANNEL, 0);

    while (1) {
        // HAZARD: Unbounded MsgSend without TimerTimeout()!
        // Note: QNX natively propagates Prio 220 to Sensor_Fusion during MsgSend,
        // but if Sensor_Fusion stalls on a non-inheriting mutex, Motion_Control hangs.
        MsgSend(fusion_coid, &req, sizeof(req), &pose_resp, sizeof(pose_resp));

        // HAZARD: Synchronous MsgSend from Prio 220 RT loop to Prio 15 Telemetry_Logger
        // Even with priority inheritance, Motion_Control blocks on logger I/O!
        MsgSend(logger_coid, &pose_resp, sizeof(pose_resp), NULL, 0);
    }
}

// Thread: Sensor_Fusion | prio=180 | SCHED_FIFO
void* sensor_fusion_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 180 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    g_fusion_chid = ChannelCreate(0); // Priority inheritance enabled by default
    int planner_coid = ConnectAttach(0, 0, g_planner_chid, _NTO_SIDE_CHANNEL, 0);

    while (1) {
        int rcvid = MsgReceive(g_fusion_chid, &msg, sizeof(msg), NULL);
        // HAZARD: Missing rcvid == -1 and rcvid == 0 (_pulse) checks

        // HAZARD: Non-inheriting mutex inside IPC server loop breaks QNX PI chain
        pthread_mutex_lock(&g_fusion_lock);
        MsgSend(planner_coid, &scan, sizeof(scan), &path_out, sizeof(path_out));
        pthread_mutex_unlock(&g_fusion_lock);

        MsgReply(rcvid, EOK, &pose_out, sizeof(pose_out));
    }
}

// Thread: Path_Planner | prio=100 | SCHED_RR
void* path_planner_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 100 };
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);

    g_planner_chid = ChannelCreate(0);
    while (1) {
        int rcvid = MsgReceive(g_planner_chid, &scan, sizeof(scan), NULL);
        if (rcvid == -1) continue;
        // Missing MsgReply on early branch if scan invalid!
        if (scan.points == 0) continue;
        MsgReply(rcvid, EOK, &plan, sizeof(plan));
    }
}

// Thread: Telemetry_Logger | prio=15 | SCHED_FIFO
void* telemetry_logger_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 15 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    g_logger_chid = ChannelCreate(0);
    while (1) {
        int rcvid = MsgReceive(g_logger_chid, &log_pkt, sizeof(log_pkt), NULL);
        if (rcvid == -1) continue;
        write_flash_slogger(&log_pkt); // Slow blocking I/O inside server loop
        MsgReply(rcvid, EOK, NULL, 0);
    }
}
`,
  },
  {
    id: 'fixed-prio-trap',
    name: 'Fixed-Priority Channel Inversion Trap',
    description:
      'Demonstrates disabling QNX native priority inheritance via _NTO_CHF_FIXED_PRIORITY on a shared server channel.',
    code: `// QNX Neutrino 8.0 — _NTO_CHF_FIXED_PRIORITY Inversion Example
#include <sys/neutrino.h>
#include <pthread.h>

static int g_bus_chid = -1;

// Thread: Actuator_Loop | prio=240 | SCHED_FIFO
void* actuator_loop(void* arg) {
    struct sched_param sp = { .sched_priority = 240 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    int bus_coid = ConnectAttach(0, 0, g_bus_chid, _NTO_SIDE_CHANNEL, 0);

    while (1) {
        // Server channel has _NTO_CHF_FIXED_PRIORITY: Prio 240 is NOT inherited!
        // A medium-priority CPU thread (Prio 120) can preempt Bus_Server (Prio 40) indefinitely.
        MsgSend(bus_coid, &cmd, sizeof(cmd), &ack, sizeof(ack));
    }
}

// Thread: Diagnostics_Worker | prio=120 | SCHED_RR
void* diagnostics_worker(void* arg) {
    struct sched_param sp = { .sched_priority = 120 };
    pthread_setschedparam(pthread_self(), SCHED_RR, &sp);
    while (1) {
        run_heavy_crc_verification();
    }
}

// Thread: Bus_Server | prio=40 | SCHED_FIFO
void* bus_server(void* arg) {
    struct sched_param sp = { .sched_priority = 40 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    // HAZARD: _NTO_CHF_FIXED_PRIORITY disables QNX IPC priority inheritance!
    g_bus_chid = ChannelCreate(_NTO_CHF_FIXED_PRIORITY);
    while (1) {
        int rcvid = MsgReceive(g_bus_chid, &buf, sizeof(buf), NULL);
        if (rcvid <= 0) continue;
        MsgReply(rcvid, EOK, &ack, sizeof(ack));
    }
}
`,
  },
  {
    id: 'bounded-clean-ipc',
    name: 'Hardened Bounded-Timeout QNX IPC',
    description:
      'Clean QNX 8.0 IPC architecture using TimerTimeout, PTHREAD_PRIO_INHERIT, MsgSendPulse for logging, and full rcvid validation.',
    code: `// QNX Neutrino 8.0 — Hardened Deterministic IPC Architecture
#include <sys/neutrino.h>
#include <pthread.h>
#include <time.h>

static pthread_mutex_t g_state_lock;
static int g_sensor_chid = -1;
static int g_logger_chid = -1;

void init_locks(void) {
    pthread_mutexattr_t attr;
    pthread_mutexattr_init(&attr);
    pthread_mutexattr_setprotocol(&attr, PTHREAD_PRIO_INHERIT);
    pthread_mutex_init(&g_state_lock, &attr);
}

// Thread: Motion_Control | prio=220 | SCHED_FIFO
void* motion_control_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 220 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    int sensor_coid = ConnectAttach(0, 0, g_sensor_chid, _NTO_SIDE_CHANNEL, 0);
    int logger_coid = ConnectAttach(0, 0, g_logger_chid, _NTO_SIDE_CHANNEL, 0);

    while (1) {
        uint64_t timeout_ns = 1500000ULL; // 1.5 ms hard bound
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL, &timeout_ns, NULL);
        int rc = MsgSend(sensor_coid, &req, sizeof(req), &pose, sizeof(pose));
        if (rc == -1) {
            enter_safe_fallback_mode();
        }
        // Non-blocking pulse notifying logger of bounded ring-buffer slot index (32-bit pulse value)
        MsgSendPulse(logger_coid, 15, PULSE_CODE_TELEMETRY, pose.seq_id);
    }
}

// Thread: Sensor_Fusion | prio=180 | SCHED_FIFO
void* sensor_fusion_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 180 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    g_sensor_chid = ChannelCreate(_NTO_CHF_DISCONNECT);
    while (1) {
        int rcvid = MsgReceive(g_sensor_chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) continue;
        if (rcvid == 0) {
            handle_pulse(&msg.pulse);
            continue;
        }
        pthread_mutex_lock(&g_state_lock); // Uses PTHREAD_PRIO_INHERIT
        compute_kalman_step(&msg, &pose_out);
        pthread_mutex_unlock(&g_state_lock);
        MsgReply(rcvid, EOK, &pose_out, sizeof(pose_out));
    }
}

// Thread: Telemetry_Logger | prio=15 | SCHED_FIFO
void* telemetry_logger_thread(void* arg) {
    struct sched_param sp = { .sched_priority = 15 };
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    g_logger_chid = ChannelCreate(0);
    while (1) {
        struct _pulse pulse;
        int rcvid = MsgReceivePulse(g_logger_chid, &pulse, sizeof(pulse), NULL);
        if (rcvid == -1) continue;
        flush_ringbuffer_to_slog2(pulse.value.sival_int);
    }
}
`,
  },
];

export interface TracePreset {
  id: string;
  name: string;
  deadlineMs: number;
  description: string;
  logs: string;
}

export const TRACE_PRESETS: TracePreset[] = [
  {
    id: 'reply-blocked-burst',
    name: 'Autonomous Lidar/Motion Trace (REPLY-BLOCKED Burst)',
    deadlineMs: 2.0,
    description:
      'Structured QNX-PULSE demonstration log (not raw .kev) modeling a 6.41 ms sustained REPLY-BLOCKED/CONDVAR burst when Motion_Control synchronously calls Telemetry_Logger.',
    logs: `# QNX-PULSE Structured Demonstration Trace (Normalized Text Stream — NOT raw .kev; Deadline = 2.0 ms)
0.001240s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=180us  target=sensor_fusion
0.002410s [CPU1] COMM   sensor_fusion/2    prio=180 state=RUNNING       lat=310us  target=path_planner
0.003680s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=210us  target=sensor_fusion
0.004920s [CPU2] THREAD path_planner/1     prio=100 state=READY         lat=490us  target=none
0.006150s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=195us  target=sensor_fusion
0.007400s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=REPLY-BLOCKED lat=2480us target=telemetry_gw
0.009910s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=REPLY-BLOCKED lat=4820us target=telemetry_gw
0.014760s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=REPLY-BLOCKED lat=6410us target=telemetry_gw
0.021200s [CPU3] SLOG2  telemetry_gw/1     prio=220 state=CONDVAR       lat=5940us target=fs-qnx6-sync
0.027190s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=REPLY-BLOCKED lat=3190us target=telemetry_gw
0.030410s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=240us  target=sensor_fusion
0.031650s [CPU1] COMM   sensor_fusion/2    prio=180 state=RUNNING       lat=330us  target=path_planner
0.032910s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=205us  target=sensor_fusion
0.034180s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=225us  target=sensor_fusion
0.035420s [CPU2] THREAD path_planner/1     prio=100 state=RUNNING       lat=540us  target=none
0.036700s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=190us  target=sensor_fusion
0.037950s [CPU1] INT    irq_eth_dwc/0      prio=255 state=INT           lat=65us   target=io-sock
0.039210s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=215us  target=sensor_fusion
0.040490s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=MUTEX         lat=1640us target=g_fusion_lock
0.042150s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=230us  target=sensor_fusion
`,
  },
  {
    id: 'medical-jitter-spike',
    name: 'Medical Pump Control Loop (Isolated Jitter Spikes)',
    deadlineMs: 1.5,
    description:
      'Structured QNX-PULSE demonstration log (not raw .kev) modeling isolated 2.94 ms mutex contention and 1.89 ms watchdog reply spikes.',
    logs: `# QNX-PULSE Structured Demonstration Trace (Normalized Text Stream — NOT raw .kev; Deadline = 1.5 ms)
0.005000s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=140us  target=adc_sampler
0.010010s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=155us  target=adc_sampler
0.015020s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=148us  target=adc_sampler
0.020030s [CPU1] SLOG2  clinical_ui/3      prio=60  state=SEND-BLOCKED  lat=910us  target=slogger2
0.025040s [CPU0] COMM   pump_ctrl/1        prio=210 state=MUTEX         lat=2940us target=calib_table_mtx
0.028010s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=162us  target=adc_sampler
0.033020s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=151us  target=adc_sampler
0.038030s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=149us  target=adc_sampler
0.043040s [CPU0] COMM   pump_ctrl/1        prio=210 state=REPLY-BLOCKED lat=1890us target=ham_watchdog
0.048050s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=158us  target=adc_sampler
0.053060s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=145us  target=adc_sampler
0.058070s [CPU0] COMM   pump_ctrl/1        prio=210 state=MUTEX         lat=2310us target=calib_table_mtx
0.063080s [CPU0] COMM   pump_ctrl/1        prio=210 state=RUNNING       lat=152us  target=adc_sampler
`,
  },
  {
    id: 'nominal-deterministic',
    name: 'Nominal Deterministic Control Cycle (< 500 us)',
    deadlineMs: 2.0,
    description:
      'Structured QNX-PULSE baseline trace with Nearest-Rank P99 at 380 us and zero deadline misses or REPLY-BLOCKED bursts.',
    logs: `# QNX-PULSE Structured Demonstration Trace (Normalized Text Stream — NOT raw .kev; Deadline = 2.0 ms)
0.001000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=165us  target=sensor_fusion
0.002000s [CPU1] COMM   sensor_fusion/2    prio=180 state=RUNNING       lat=240us  target=none
0.003000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=172us  target=sensor_fusion
0.004000s [CPU2] THREAD telemetry_gw/1     prio=15  state=READY         lat=380us  target=none
0.005000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=168us  target=sensor_fusion
0.006000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=175us  target=sensor_fusion
0.007000s [CPU1] COMM   sensor_fusion/2    prio=180 state=RUNNING       lat=255us  target=none
0.008000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=170us  target=sensor_fusion
0.009000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=182us  target=sensor_fusion
0.010000s [CPU3] INT    irq_timer_tick/0   prio=255 state=INT           lat=38us   target=procnto-smp
0.011000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=169us  target=sensor_fusion
0.012000s [CPU0] COMM   motion_ctrl_rt/1   prio=220 state=RUNNING       lat=176us  target=sensor_fusion
`,
  },
];
