import express from 'express';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { GoogleGenAI, Type } from '@google/genai';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      geminiConfigured: Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'),
    });
  });

  app.post('/api/advisor', async (req, res) => {
    const apiKey = process.env.GEMINI_API_KEY;
    if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
      return res.status(503).json({
        error:
          'GEMINI_API_KEY is not configured in Settings > Secrets. Switch to or use the TIMEGUARD Deterministic Offline Fallback.',
      });
    }

    const { activeFocus, question, summary } = req.body ?? {};
    if (!summary || typeof summary !== 'object') {
      return res.status(400).json({ error: 'Missing diagnostic summary payload.' });
    }

    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: {
          headers: {
            'User-Agent': 'aistudio-build',
          },
        },
      });

      const systemInstruction = `You are the QNX-PULSE 8.0 Engineering Advisor for QNX SDP 8.0 and Neutrino RTOS.
You MUST be technically accurate about QNX SDP 8.0:
- QNX MsgSend() natively propagates client priority transitively through server chains unless _NTO_CHF_FIXED_PRIORITY is set on ChannelCreate().
- Real IPC hazards are unbounded MsgSend() without one-shot TimerTimeout(_NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY) (leaving SEND-blocked or REPLY-blocked waits unbounded), non-inheriting mutexes (missing pthread_mutexattr_setprotocol + PTHREAD_PRIO_INHERIT), condition-variable waits inside IPC loops, missing rcvid == -1 / rcvid == 0 (_pulse) / MsgReply/MsgError checks, and high-priority/PI-boosted servers executing slow blocking I/O. Never recommend blindly replacing arbitrary MsgSend() payloads with raw MsgSendPulse() (8-bit code + 32-bit value; queue-overflow risk)—recommend bounded lock-free SPSC ring buffers with coalesced pulse watermarks or slogger2.
- QNX 8.0 uses io-sock (not io-pkt), slogger2 (/dev/slog2), procnto-smp vs procnto-smp-instr, and secpol type enforcement.
- QNX mkifs strips debugging info from executable files by default (subject to documented section-retention rules) unless overridden by [+raw], which must not be recommended as a production optimization. Never recommend [+strip] or [-strip] (they are invalid mkifs attributes). [+keeplinked] preserves host-side .sym linker artifacts for relocated bootstrap binaries only (does not apply to ordinary non-relocated application binaries and does not inflate target IFS RAM).
- Do not invent fixed overhead percentages for procnto-smp-instr; state that instrumentation impact must be measured on target.
- Do not treat waitfor /dev/socket as universal network readiness; distinguish if_up -p <interface> (interface presence), if_up -l <interface> (physical link state), and if_up <interface> (interface availability/IP configuration, subject to timeout).
- Distinguish heuristic host estimates (KiB / MiB vs decimal MB) from measured mkifs -v or hardware-in-the-loop measurements.
- For trace diagnostics, clarify that QNX-PULSE structured text logs are normalized host captures (not raw binary .kev), percentiles use the Nearest-Rank method (no interpolation), Tail Jitter = P99 - P50, and never fabricate tracelogger/.kev target timing results.
- For toolchain generation, distinguish host compiler (cc) from QNX cross-compiler (qcc -Vgcc_ntoaarch64le / qcc -Vgcc_ntox86_64), distinguish .secpol policy source from secpolcompile binary output, preserve unstripped host ELFs alongside stripped staging outputs, protect existing files against silent overwrite (FORCE=1), and clearly label templates and QEMU launch commands as unverified until built and booted on QNX SDP 8.0.
- Strictly structure your JSON response into three concise, dense engineering fields:
  1. deterministicEvidence: Cite exact rule IDs, lines, priorities, or latency numbers from the provided TIMEGUARD summary.
  2. engineeringImplication: Explain the concrete RTOS scheduling, boot-ordering, or security consequence.
  3. suggestedFix: Provide an actionable QNX 8.0 directive, C/C++ snippet, or secpol rule.`;

      const promptText = `Active Workbench Module: ${String(activeFocus || 'ifs').toUpperCase()}
Engineer Question: ${question ? String(question) : 'Provide a root-cause reliability and determinism audit for the active diagnostic snapshot.'}

TIMEGUARD Diagnostic Snapshot:
${JSON.stringify(summary, null, 2)}`;

      const response = await ai.models.generateContent({
        model: 'gemini-2.5-flash',
        contents: promptText,
        config: {
          systemInstruction,
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.OBJECT,
            properties: {
              deterministicEvidence: {
                type: Type.STRING,
                description:
                  'Exact line numbers, rule IDs, thread priorities, or trace latency figures observed in the snapshot.',
              },
              engineeringImplication: {
                type: Type.STRING,
                description:
                  'Concrete impact on QNX Neutrino determinism, priority inheritance, boot ordering, or privilege surface.',
              },
              suggestedFix: {
                type: Type.STRING,
                description:
                  'Specific QNX SDP 8.0 fix (buildfile directive, TimerTimeout/PTHREAD_PRIO_INHERIT code, or secpol rule).',
              },
            },
            required: ['deterministicEvidence', 'engineeringImplication', 'suggestedFix'],
          },
        },
      });

      const rawText = (response.text ?? '').trim();
      const parsed = JSON.parse(rawText);

      return res.json({
        mode: 'gemini',
        model: 'gemini-2.5-flash',
        deterministicEvidence: parsed.deterministicEvidence,
        engineeringImplication: parsed.engineeringImplication,
        suggestedFix: parsed.suggestedFix,
        generatedAt: new Date().toISOString(),
      });
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Upstream Gemini API error';
      return res.status(502).json({
        error: `Gemini API request failed (${message}). Check Settings > Secrets or use the TIMEGUARD Deterministic Offline Fallback.`,
      });
    }
  });

  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    const indexHtmlPath = path.join(distPath, 'index.html');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      if (!fs.existsSync(indexHtmlPath)) {
        return res.status(503).json({
          error: 'Production build not found (dist/index.html missing). Run npm run build first.',
        });
      }
      return res.sendFile(indexHtmlPath);
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`QNX-PULSE 8.0 workbench server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
