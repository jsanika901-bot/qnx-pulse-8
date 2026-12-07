import express from 'express';
import dotenv from 'dotenv';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { evaluateAdvisorRequest, getHealthPayload } from './api/_advisorCore.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

export async function createServerApp(options: { withVite?: boolean } = {}) {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.use((err: unknown, _req: express.Request, res: express.Response, next: express.NextFunction) => {
    if (err instanceof SyntaxError) {
      return res.status(400).json({ error: 'Invalid JSON request body sent to /api.' });
    }
    return next(err);
  });

  app.get('/api/health', (_req, res) => {
    res.json(getHealthPayload());
  });

  app.post('/api/advisor', async (req, res) => {
    const result = await evaluateAdvisorRequest(req.body);
    return res.status(result.status).json(result.body);
  });

  app.all('/api/*', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  const shouldMountVite = options.withVite ?? process.env.NODE_ENV !== 'production';
  if (shouldMountVite) {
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

  return app;
}

const isEntryPoint =
  typeof process.argv[1] === 'string' && path.resolve(process.argv[1]) === __filename;

if (isEntryPoint) {
  createServerApp().then((app) => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`QNX-PULSE 8.0 workbench server listening on http://0.0.0.0:${PORT}`);
    });
  });
}
