import { getHealthPayload } from './_advisorCore.js';

interface ServerlessReq {
  method?: string;
}

interface ServerlessRes {
  setHeader: (name: string, value: string) => void;
  status: (code: number) => ServerlessRes;
  json: (payload: unknown) => void;
}

export default function handler(req: ServerlessReq, res: ServerlessRes) {
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  if (req.method && req.method !== 'GET') {
    return res.status(405).json({ error: `Method ${req.method} not allowed.` });
  }
  return res.status(200).json(getHealthPayload());
}
