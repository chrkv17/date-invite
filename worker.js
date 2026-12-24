/**
 * Cloudflare Worker: secure Telegram proxy for https://chrkv17.github.io/date-invite/
 *
 * Required Secrets in Cloudflare Dashboard -> Settings -> Variables and Secrets:
 *   TELEGRAM_BOT_TOKEN  (Type: Secret) — your regenerated bot token from @BotFather
 *   TELEGRAM_CHAT_ID    (Type: Secret) — your Telegram chat ID (e.g. 1607010745)
 */

const ALLOWED_ORIGINS = new Set([
  'https://chrkv17.github.io',
]);

const ALLOWED_MINUTES = new Set(['00', '15', '30', '45']);
const DATE_RE = /^[А-Яа-яЁё]{2},\s\d{1,2}\s[а-яё]{3,4}$/;

// Lightweight per-isolate rate limiter (best-effort; pair with Cloudflare WAF Rate Limit rule if needed)
const RATE_LIMIT_MAX = 5;
const RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const rateBuckets = new Map();

function isRateLimited(ip) {
  const now = Date.now();
  const list = (rateBuckets.get(ip) || []).filter((ts) => now - ts < RATE_LIMIT_WINDOW_MS);
  if (list.length >= RATE_LIMIT_MAX) {
    rateBuckets.set(ip, list);
    return true;
  }
  list.push(now);
  rateBuckets.set(ip, list);
  return false;
}

function buildCorsHeaders(origin) {
  const allowOrigin = ALLOWED_ORIGINS.has(origin) ? origin : 'https://chrkv17.github.io';
  return {
    'Access-Control-Allow-Origin': allowOrigin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin',
  };
}

function jsonResponse(payload, status, corsHeaders) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...corsHeaders,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get('Origin') || '';
    const corsHeaders = buildCorsHeaders(origin);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'method_not_allowed' }, 405, corsHeaders);
    }

    // Block requests from foreign origins
    if (!ALLOWED_ORIGINS.has(origin)) {
      return jsonResponse({ ok: false, error: 'forbidden_origin' }, 403, corsHeaders);
    }

    const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';
    if (isRateLimited(clientIp)) {
      return jsonResponse({ ok: false, error: 'too_many_requests' }, 429, corsHeaders);
    }

    if (!env.TELEGRAM_BOT_TOKEN || !env.TELEGRAM_CHAT_ID) {
      return jsonResponse({ ok: false, error: 'server_not_configured' }, 500, corsHeaders);
    }

    const rawText = await request.text();
    if (!rawText || rawText.length > 1024) {
      return jsonResponse({ ok: false, error: 'invalid_payload_size' }, 413, corsHeaders);
    }

    let body;
    try {
      body = JSON.parse(rawText);
    } catch {
      return jsonResponse({ ok: false, error: 'invalid_json' }, 400, corsHeaders);
    }

    const date = String(body?.date || '').trim();
    const hour = String(body?.hour || '').trim();
    const minute = String(body?.minute || '').trim();
    const cuisine = String(body?.cuisine || '').replace(/\s+/g, ' ').trim().slice(0, 140);
    const allergies = String(body?.allergies || '').replace(/\s+/g, ' ').trim().slice(0, 140);

    if (
      !DATE_RE.test(date) ||
      !/^\d{2}$/.test(hour) ||
      Number(hour) > 23 ||
      !ALLOWED_MINUTES.has(minute)
    ) {
      return jsonResponse({ ok: false, error: 'invalid_datetime' }, 400, corsHeaders);
    }

    const lines = [
      '💌 Она сказала «Да»!',
      '',
      `📅 Дата: ${date}`,
      `⏰ Время: ${hour}:${minute}`,
    ];
    if (cuisine) lines.push(`🍽 Кухня: ${cuisine}`);
    if (allergies) lines.push(`🌿 Аллергия: ${allergies}`);
    const text = lines.join('\n');

    try {
      const tgResp = await fetch(
        `https://api.telegram.org/bot${env.TELEGRAM_BOT_TOKEN}/sendMessage`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            chat_id: env.TELEGRAM_CHAT_ID,
            text,
          }),
        }
      );

      const tgData = await tgResp.json().catch(() => ({}));
      if (tgResp.ok && tgData.ok) {
        return jsonResponse({ ok: true }, 200, corsHeaders);
      }

      return jsonResponse({ ok: false, error: 'telegram_error' }, 502, corsHeaders);
    } catch {
      return jsonResponse({ ok: false, error: 'telegram_unreachable' }, 502, corsHeaders);
    }
  },
};
