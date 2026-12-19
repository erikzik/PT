// Cloudflare Worker — hardened xAI proxy for Portfolio Tracker
// Deploy, then set these secrets in the Worker dashboard:
//   wrangler secret put XAI_API_KEY
//   wrangler secret put APP_TOKEN
//
// Optional but recommended: add a Cloudflare Rate Limiting rule
// on this Worker route (e.g. 10 requests / 10 minutes / IP).

const ALLOWED_ORIGINS = [
  'https://stonktracking.com',
  'https://www.stonktracking.com',
];

const ALLOWED_MODEL = 'grok-4.3';
const MAX_BODY_BYTES = 16 * 1024;          // 16 KB raw request
const MAX_PROMPT_CHARS = 12_000;           // hard cap on total message content
const FORCED_MAX_TOKENS = 900;             // output ceiling
const FORCED_TEMPERATURE = 0.2;

function json(status, obj, origin) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': origin || '*',
      'Access-Control-Allow-Headers': 'Content-Type, X-App-Token',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Vary': 'Origin',
    },
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') || '';

    if (request.method === 'OPTIONS') {
      if (origin && !ALLOWED_ORIGINS.includes(origin)) {
        return new Response(null, { status: 403 });
      }
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': origin || ALLOWED_ORIGINS[0],
          'Access-Control-Allow-Methods': 'POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, X-App-Token',
          'Access-Control-Max-Age': '86400',
          'Vary': 'Origin',
        },
      });
    }

    if (request.method !== 'POST') {
      return json(405, { error: 'Method not allowed' }, origin);
    }

    if (!ALLOWED_ORIGINS.includes(origin)) {
      return json(403, { error: 'Origin not allowed' }, '');
    }

    const apiKey = env.XAI_API_KEY;
    const appToken = env.APP_TOKEN;
    if (!apiKey || !appToken) {
      return json(500, { error: 'Worker secrets not configured' }, origin);
    }

    const provided = request.headers.get('X-App-Token') || '';
    if (provided !== appToken) {
      return json(401, { error: 'Unauthorized' }, origin);
    }

    const contentLength = Number(request.headers.get('Content-Length') || 0);
    if (contentLength > MAX_BODY_BYTES) {
      return json(413, { error: 'Request too large' }, origin);
    }

    let raw;
    try {
      raw = await request.text();
    } catch {
      return json(400, { error: 'Could not read body' }, origin);
    }
    if (raw.length > MAX_BODY_BYTES) {
      return json(413, { error: 'Request too large' }, origin);
    }

    let body;
    try {
      body = JSON.parse(raw);
    } catch {
      return json(400, { error: 'Invalid JSON' }, origin);
    }

    if (!body || !Array.isArray(body.messages) || body.messages.length === 0 || body.messages.length > 4) {
      return json(400, { error: 'Invalid messages' }, origin);
    }

    let totalChars = 0;
    for (const m of body.messages) {
      if (!m || typeof m.content !== 'string' || !m.role) {
        return json(400, { error: 'Invalid message shape' }, origin);
      }
      totalChars += m.content.length;
    }
    if (totalChars > MAX_PROMPT_CHARS) {
      return json(413, { error: 'Prompt too large' }, origin);
    }

    // Rebuild a minimal, safe payload. Ignore any client-supplied model/tokens/temp.
    const safePayload = {
      model: ALLOWED_MODEL,
      messages: body.messages.map(m => ({
        role: String(m.role).slice(0, 20),
        content: m.content,
      })),
      temperature: FORCED_TEMPERATURE,
      max_tokens: FORCED_MAX_TOKENS,
    };

    try {
      const xaiRes = await fetch('https://api.x.ai/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${apiKey}`,
        },
        body: JSON.stringify(safePayload),
      });

      const data = await xaiRes.text();
      return new Response(data, {
        status: xaiRes.status,
        headers: {
          'Content-Type': 'application/json',
          'Access-Control-Allow-Origin': origin,
          'Vary': 'Origin',
        },
      });
    } catch (err) {
      return json(500, { error: 'Upstream error' }, origin);
    }
  },
};
