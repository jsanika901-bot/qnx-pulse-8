import { GoogleGenAI, Type } from '@google/genai';

export interface AdvisorApiResponsePayload {
  mode: 'gemini';
  model: string;
  deterministicEvidence: string;
  engineeringImplication: string;
  suggestedFix: string;
  generatedAt: string;
}

export interface AdvisorErrorPayload {
  error: string;
  code?: string;
}

export interface HealthPayload {
  ok: boolean;
  geminiConfigured: boolean;
  model: string;
}

export function getConfiguredGeminiModel(): string {
  const envModel = process.env.GEMINI_MODEL?.trim();
  return envModel && envModel.length > 0 ? envModel : 'gemini-2.5-flash';
}

export function isGeminiConfigured(): boolean {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  return Boolean(apiKey && apiKey !== 'MY_GEMINI_API_KEY');
}

export function getHealthPayload(): HealthPayload {
  return {
    ok: true,
    geminiConfigured: isGeminiConfigured(),
    model: getConfiguredGeminiModel(),
  };
}

export function parseGeminiAdvisorJson(rawText: string): {
  deterministicEvidence: string;
  engineeringImplication: string;
  suggestedFix: string;
} {
  let cleaned = (rawText ?? '').trim();
  if (!cleaned) {
    throw new Error('Empty response received from Gemini API.');
  }

  // Strip optional markdown code fences if present
  const fenceMatch = cleaned.match(/^```(?:json)?\s*([\s\S]*?)\s*```$/i);
  if (fenceMatch) {
    cleaned = fenceMatch[1].trim();
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(cleaned);
  } catch {
    throw new Error('Gemini response was not valid JSON.');
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new Error('Gemini JSON response was not an object.');
  }

  const record = parsed as Record<string, unknown>;
  const deterministicEvidence =
    typeof record.deterministicEvidence === 'string' ? record.deterministicEvidence.trim() : '';
  const engineeringImplication =
    typeof record.engineeringImplication === 'string' ? record.engineeringImplication.trim() : '';
  const suggestedFix = typeof record.suggestedFix === 'string' ? record.suggestedFix.trim() : '';

  if (!deterministicEvidence || !engineeringImplication || !suggestedFix) {
    throw new Error(
      'Gemini JSON response missed required fields (deterministicEvidence, engineeringImplication, suggestedFix).'
    );
  }

  return {
    deterministicEvidence,
    engineeringImplication,
    suggestedFix,
  };
}

export const QNX_ADVISOR_SYSTEM_INSTRUCTION = `You are the QNX-PULSE 8.0 Engineering Advisor for QNX SDP 8.0 and Neutrino RTOS.
You MUST be technically accurate about QNX SDP 8.0 and strictly ground every statement in the provided TIMEGUARD summary:
- Always explicitly distinguish: (1) confirmed static/trace findings present in the snapshot, (2) host heuristic estimates (e.g., KiB/MiB/MB IFS size guesses), and (3) unverified template recommendations that require compilation or measurement on QNX SDP 8.0 target hardware. Never claim target execution, QEMU boot success, HIL timing certification, or native .kev decoding.
- QNX MsgSend() natively propagates client priority transitively through server chains unless _NTO_CHF_FIXED_PRIORITY is set on ChannelCreate().
- Real IPC hazards are unbounded MsgSend() without one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) (leaving SEND-blocked or REPLY-blocked waits unbounded), unchecked MsgSend() return values on timeout, non-inheriting mutexes (missing pthread_mutexattr_setprotocol + PTHREAD_PRIO_INHERIT), condition-variable waits inside IPC loops, missing rcvid == -1 / rcvid == 0 (_pulse) / MsgReply/MsgError checks, and high-priority/PI-boosted servers executing slow blocking I/O. Never recommend blindly replacing arbitrary MsgSend() payloads with raw MsgSendPulse() (8-bit code + 32-bit value; queue-overflow risk)—recommend bounded lock-free SPSC ring buffers with coalesced pulse watermarks or slogger2.
- QNX 8.0 uses io-sock (not io-pkt), slogger2 (/dev/slog2), procnto-smp vs procnto-smp-instr, and secpol type enforcement.
- Distinguish .secpol policy source from compiled secpol.bin output produced by secpolcompile -o secpol.bin policy.secpol; note that QNX SDP 8.0 recommends secpolpush /proc/boot/secpol.bin (replacing legacy secpol -p).
- QNX mkifs strips debugging info from executable files by default (subject to documented section-retention rules) unless overridden by [+raw], which must not be recommended as a production optimization. Never recommend [+strip] or [-strip] (they are invalid mkifs attributes). [+keeplinked] preserves host-side .sym linker artifacts for relocated bootstrap binaries only (does not apply to ordinary non-relocated application binaries and does not inflate target IFS RAM).
- Do not invent fixed overhead percentages for procnto-smp-instr; state that instrumentation impact must be measured on target.
- Do not treat waitfor /dev/socket as universal network readiness; distinguish if_up -p <interface> (interface presence), if_up -l <interface> (physical link state, driver-dependent), and if_up <interface> (interface availability/IP configuration, subject to timeout).
- Distinguish heuristic host estimates (KiB / MiB vs decimal MB) from measured mkifs -v or hardware-in-the-loop measurements.
- For trace diagnostics, clarify that QNX-PULSE structured text logs are normalized host captures (not raw binary .kev), distinguish SEND-BLOCKED (waiting for server MsgReceive) from REPLY-BLOCKED (waiting for server MsgReply/MsgError), clarify that percentiles use the Nearest-Rank method (no interpolation), Tail Jitter = P99 - P50, and never fabricate tracelogger/.kev target timing results.
- For toolchain generation, distinguish host compiler (cc) from QNX cross-compiler (qcc -Vgcc_ntoaarch64le / qcc -Vgcc_ntox86_64), compile shared libraries with -fPIC PIC objects, preserve unstripped host ELFs alongside stripped staging outputs, protect existing files against silent overwrite (FORCE=1), and clearly label templates and QEMU launch commands as unverified until built and booted on QNX SDP 8.0.
- Strictly structure your JSON response into three concise, dense engineering fields:
  1. deterministicEvidence: Cite the active source/preset provenance plus exact rule IDs, lines, priorities, or latency numbers from the provided TIMEGUARD summary.
  2. engineeringImplication: Explain the concrete RTOS scheduling, boot-ordering, or security consequence.
  3. suggestedFix: Provide an actionable, explicitly host-unverified QNX 8.0 directive, C/C++ snippet, or secpol rule.`;

export async function evaluateAdvisorRequest(body: unknown): Promise<{
  status: number;
  body: AdvisorApiResponsePayload | AdvisorErrorPayload;
}> {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return {
      status: 503,
      body: {
        code: 'GEMINI_NOT_CONFIGURED',
        error:
          'GEMINI_API_KEY is not configured on the server (Settings > Secrets or deployment env). Using the TIMEGUARD Deterministic Offline Fallback.',
      },
    };
  }

  const payload = body && typeof body === 'object' ? (body as Record<string, unknown>) : null;
  const summary = payload?.summary;
  if (!summary || typeof summary !== 'object') {
    return {
      status: 400,
      body: {
        code: 'INVALID_REQUEST',
        error: 'Missing diagnostic summary payload.',
      },
    };
  }

  const activeFocus = typeof payload?.activeFocus === 'string' ? payload.activeFocus : 'ifs';
  const question = typeof payload?.question === 'string' ? payload.question : '';
  const model = getConfiguredGeminiModel();

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: {
        headers: {
          'User-Agent': 'aistudio-build',
        },
      },
    });

    const promptText = `Active Workbench Module: ${activeFocus.toUpperCase()}
Engineer Question: ${
      question.trim() ||
      'Provide a root-cause reliability and determinism audit for the active diagnostic snapshot.'
    }

TIMEGUARD Diagnostic Snapshot:
${JSON.stringify(summary, null, 2)}`;

    const response = await ai.models.generateContent({
      model,
      contents: promptText,
      config: {
        systemInstruction: QNX_ADVISOR_SYSTEM_INSTRUCTION,
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            deterministicEvidence: {
              type: Type.STRING,
              description:
                'Source provenance plus exact line numbers, rule IDs, thread priorities, or trace latency figures observed in the snapshot.',
            },
            engineeringImplication: {
              type: Type.STRING,
              description:
                'Concrete impact on QNX Neutrino determinism, priority inheritance, boot ordering, or privilege surface.',
            },
            suggestedFix: {
              type: Type.STRING,
              description:
                'Specific QNX SDP 8.0 fix (buildfile directive, TimerTimeout/PTHREAD_PRIO_INHERIT code, or secpol rule), labeled unverified until compiled/measured on target.',
            },
          },
          required: ['deterministicEvidence', 'engineeringImplication', 'suggestedFix'],
        },
      },
    });

    const parsed = parseGeminiAdvisorJson(response.text ?? '');
    return {
      status: 200,
      body: {
        mode: 'gemini',
        model,
        deterministicEvidence: parsed.deterministicEvidence,
        engineeringImplication: parsed.engineeringImplication,
        suggestedFix: parsed.suggestedFix,
        generatedAt: new Date().toISOString(),
      },
    };
  } catch (err: unknown) {
    const rawMsg = err instanceof Error ? err.message : 'Upstream Gemini API error';
    // Never reflect environment key values in returned error strings
    const sanitizedMsg = apiKey ? rawMsg.split(apiKey).join('[REDACTED]') : rawMsg;
    return {
      status: 502,
      body: {
        code: 'GEMINI_UPSTREAM_ERROR',
        error: `Gemini API request failed (${sanitizedMsg}). Check server GEMINI_API_KEY configuration or use the TIMEGUARD Deterministic Offline Fallback.`,
      },
    };
  }
}
