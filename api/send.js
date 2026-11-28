'use strict';

const crypto = require('crypto');

const UPSTREAM_TIMEOUT_MS = 15000;
const RATE_LIMIT_WINDOW_MS = 60000;
const RATE_LIMIT_MAX_REQUESTS = 10;
const FINGERPRINT_DUPLICATE_TTL_MS = 60000;
const IDEMPOTENCY_TTL_MS = 300000;
const MAX_AMOUNT = 1000000;
const MAX_COMMENT_LENGTH = 200;

const rateLimitStore = new Map();
const recentFingerprints = new Map();
const recentIdempotencyKeys = new Map();
const inFlightRequests = new Set();

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim()) {
    return forwarded.split(',')[0].trim();
  }
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim()) {
    return realIp.trim();
  }
  if (req.socket && req.socket.remoteAddress) {
    return req.socket.remoteAddress;
  }
  return 'unknown';
}

function pruneStore(store, now) {
  for (const [key, expiresAt] of store.entries()) {
    if (expiresAt <= now) {
      store.delete(key);
    }
  }
}

function checkRateLimit(clientIp, now) {
  const windowStart = now - RATE_LIMIT_WINDOW_MS;

  for (const [ip, timestamps] of rateLimitStore.entries()) {
    const active = timestamps.filter((ts) => ts > windowStart);
    if (active.length === 0) {
      rateLimitStore.delete(ip);
    } else {
      rateLimitStore.set(ip, active);
    }
  }

  const timestamps = rateLimitStore.get(clientIp) || [];
  if (timestamps.length >= RATE_LIMIT_MAX_REQUESTS) {
    const oldest = timestamps[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + RATE_LIMIT_WINDOW_MS - now) / 1000));
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec
    };
  }

  timestamps.push(now);
  rateLimitStore.set(clientIp, timestamps);

  return {
    allowed: true,
    remaining: Math.max(0, RATE_LIMIT_MAX_REQUESTS - timestamps.length),
    retryAfterSec: 0
  };
}

function sendProxyError(res, statusCode, message) {
  res.setHeader('X-Response-Source', 'proxy');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(statusCode).send(JSON.stringify({ error: message }));
}

function parseRequestBody(req) {
  if (req.body === undefined || req.body === null) {
    return { valid: false, error: 'Request body is required.' };
  }
  if (typeof req.body === 'object' && !Array.isArray(req.body)) {
    return { valid: true, data: req.body };
  }
  if (typeof req.body === 'string') {
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    const trimmed = req.body.trim();

    if (contentType.includes('application/x-www-form-urlencoded') && !trimmed.startsWith('{')) {
      const params = new URLSearchParams(req.body);
      return { valid: true, data: Object.fromEntries(params.entries()) };
    }

    try {
      const parsed = JSON.parse(req.body);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        return { valid: true, data: parsed };
      }
      return { valid: false, error: 'Request body must be a JSON object.' };
    } catch (_err) {
      const params = new URLSearchParams(req.body);
      const entries = Object.fromEntries(params.entries());
      if (Object.keys(entries).length > 0) {
        return { valid: true, data: entries };
      }
      return { valid: false, error: 'Invalid request body format.' };
    }
  }
  return { valid: false, error: 'Unsupported request body format.' };
}

function validatePayload(body) {
  const rawPaytm = body.paytm;
  const rawAmount = body.amount;
  const rawComment = body.comment;

  if (typeof rawPaytm !== 'string' && typeof rawPaytm !== 'number') {
    return { valid: false, error: 'Parameter "paytm" is required.' };
  }
  const paytm = String(rawPaytm).trim();
  if (!/^\d{6,15}$/.test(paytm)) {
    return { valid: false, error: 'Parameter "paytm" must contain 6 to 15 digits.' };
  }

  if (typeof rawAmount !== 'string' && typeof rawAmount !== 'number') {
    return { valid: false, error: 'Parameter "amount" is required.' };
  }
  const amount = String(rawAmount).trim();
  if (!/^(?:0|[1-9]\d*)(?:\.\d{1,2})?$/.test(amount)) {
    return { valid: false, error: 'Parameter "amount" must be a valid positive number with up to 2 decimal places.' };
  }
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount) || numericAmount <= 0 || numericAmount > MAX_AMOUNT) {
    return { valid: false, error: 'Parameter "amount" is out of allowed range.' };
  }

  let comment = '';
  if (rawComment !== undefined && rawComment !== null) {
    if (typeof rawComment !== 'string') {
      return { valid: false, error: 'Parameter "comment" must be a string.' };
    }
    comment = rawComment.trim();
    if (comment.length > MAX_COMMENT_LENGTH) {
      return { valid: false, error: 'Parameter "comment" exceeds maximum allowed length.' };
    }
    if (/[\x00-\x1F\x7F]/.test(comment)) {
      return { valid: false, error: 'Parameter "comment" contains invalid control characters.' };
    }
  }

  return {
    valid: true,
    data: { paytm, amount, comment }
  };
}

function validateOrigin(req) {
  const origin = req.headers.origin;
  const host = req.headers.host;
  if (!origin || !host) {
    return true;
  }
  try {
    const originUrl = new URL(origin);
    return originUrl.host === host;
  } catch (_err) {
    return false;
  }
}

function createFingerprint(clientIp, paytm, amount, comment) {
  return crypto
    .createHash('sha256')
    .update(clientIp + '|' + paytm + '|' + amount + '|' + comment)
    .digest('hex');
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return sendProxyError(res, 405, 'Method not allowed. Use POST.');
  }

  if (!validateOrigin(req)) {
    return sendProxyError(res, 403, 'Cross-origin requests are not permitted.');
  }

  const now = Date.now();
  const clientIp = getClientIp(req);
  const rateLimit = checkRateLimit(clientIp, now);

  res.setHeader('X-RateLimit-Limit', String(RATE_LIMIT_MAX_REQUESTS));
  res.setHeader('X-RateLimit-Remaining', String(rateLimit.remaining));

  if (!rateLimit.allowed) {
    res.setHeader('Retry-After', String(rateLimit.retryAfterSec));
    return sendProxyError(res, 429, 'Too many requests. Please wait before trying again.');
  }

  const parsedBody = parseRequestBody(req);
  if (!parsedBody.valid) {
    return sendProxyError(res, 400, parsedBody.error);
  }

  const validation = validatePayload(parsedBody.data);
  if (!validation.valid) {
    return sendProxyError(res, 400, validation.error);
  }

  const rawIdempotencyKey = req.headers['x-idempotency-key'];
  let idempotencyKey = '';
  if (typeof rawIdempotencyKey === 'string' && rawIdempotencyKey.trim()) {
    const trimmedKey = rawIdempotencyKey.trim();
    if (!/^[a-zA-Z0-9_-]{8,128}$/.test(trimmedKey)) {
      return sendProxyError(res, 400, 'Invalid X-Idempotency-Key header format.');
    }
    idempotencyKey = clientIp + ':' + trimmedKey;
  }

  const apiUrl = (process.env.VSV_API_URL || '').trim();
  const apiToken = (process.env.VSV_API_TOKEN || '').trim();

  if (!apiUrl || !apiToken) {
    return sendProxyError(res, 500, 'Gateway configuration is incomplete on the server.');
  }

  let gatewayUrl;
  try {
    gatewayUrl = new URL(apiUrl);
    if (gatewayUrl.protocol !== 'https:' && gatewayUrl.protocol !== 'http:') {
      return sendProxyError(res, 500, 'Gateway URL protocol is invalid.');
    }
  } catch (_err) {
    return sendProxyError(res, 500, 'Gateway URL configuration is invalid.');
  }

  pruneStore(recentFingerprints, now);
  pruneStore(recentIdempotencyKeys, now);

  const { paytm, amount, comment } = validation.data;
  const fingerprint = createFingerprint(clientIp, paytm, amount, comment);

  if (
    inFlightRequests.has(fingerprint) ||
    recentFingerprints.has(fingerprint) ||
    (idempotencyKey && (inFlightRequests.has(idempotencyKey) || recentIdempotencyKeys.has(idempotencyKey)))
  ) {
    return sendProxyError(res, 409, 'Duplicate payment request detected. Please wait before submitting the same request again.');
  }

  inFlightRequests.add(fingerprint);
  if (idempotencyKey) {
    inFlightRequests.add(idempotencyKey);
  }

  const formParams = new URLSearchParams();
  formParams.set('token', apiToken);
  formParams.set('paytm', paytm);
  formParams.set('amount', amount);
  formParams.set('comment', comment);

  const userAgent =
    (process.env.VSV_USER_AGENT || '').trim() ||
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);

  try {
    recentFingerprints.set(fingerprint, Date.now() + FINGERPRINT_DUPLICATE_TTL_MS);
    if (idempotencyKey) {
      recentIdempotencyKeys.set(idempotencyKey, Date.now() + IDEMPOTENCY_TTL_MS);
    }

    const upstreamResponse = await fetch(gatewayUrl.toString(), {
      method: 'POST',
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
        'User-Agent': userAgent,
        Accept: 'application/json, text/plain, */*',
        'Accept-Language': 'en-US,en;q=0.9',
        'Cache-Control': 'no-cache'
      },
      body: formParams.toString()
    });

    const rawBodyBuffer = Buffer.from(await upstreamResponse.arrayBuffer());
    const upstreamContentType = upstreamResponse.headers.get('content-type');
    const cfMitigated = (upstreamResponse.headers.get('cf-mitigated') || '').toLowerCase();
    const bodyPreview = rawBodyBuffer.subarray(0, 1024).toString('utf8');
    const isCloudflareChallenge =
      cfMitigated === 'challenge' ||
      ((upstreamResponse.status === 403 || upstreamResponse.status === 503) &&
        bodyPreview.includes('<title>Just a moment...</title>'));

    res.setHeader('X-Response-Source', 'gateway');
    if (isCloudflareChallenge) {
      res.setHeader('X-Upstream-Blocked', 'cloudflare');
    }
    if (upstreamContentType) {
      res.setHeader('Content-Type', upstreamContentType);
    } else {
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    }

    return res.status(upstreamResponse.status).send(rawBodyBuffer);
  } catch (error) {
    if (error && error.name === 'AbortError') {
      return sendProxyError(res, 504, 'Upstream payment gateway timed out.');
    }
    return sendProxyError(res, 502, 'Failed to communicate with upstream payment gateway.');
  } finally {
    clearTimeout(timeoutId);
    inFlightRequests.delete(fingerprint);
    if (idempotencyKey) {
      inFlightRequests.delete(idempotencyKey);
    }
  }
};
