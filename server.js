require('dotenv').config();
const express        = require('express');
const cors           = require('cors');
const compression    = require('compression');
const helmet         = require('helmet');
const hpp            = require('hpp');
const rateLimit      = require('express-rate-limit');
const { createClient } = require('@supabase/supabase-js');
const path           = require('path');

// ── ENV VALIDATION ────────────────────────────────────────────────────
['SUPABASE_URL', 'SUPABASE_ANON_KEY'].forEach(k => {
  if (!process.env[k]) { console.error(`❌  Missing env var: ${k}`); process.exit(1); }
});

// ── SETUP ─────────────────────────────────────────────────────────────
const app  = express();
const PORT = parseInt(process.env.PORT, 10) || 3000;

// Required for accurate IP-based rate limiting behind Railway/Render/nginx
app.set('trust proxy', 1);

const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY);

// ── CORS ──────────────────────────────────────────────────────────────
const ALLOWED = (process.env.ALLOWED_ORIGINS || '*')
  .split(',').map(o => o.trim()).filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED.includes('*') || ALLOWED.includes(origin)) return cb(null, true);
    // Don't leak the blocked origin in the response
    cb(Object.assign(new Error('Forbidden'), { status: 403 }));
  },
  methods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type'],
}));

// ── COMPRESSION ──────────────────────────────────────────────────────
// Gzips JSON API responses and the static HTML bundle; skipped automatically
// for tiny payloads and already-compressed content types.
app.use(compression());

app.use(express.json({ limit: '8kb' }));

// ── RATE LIMITERS ─────────────────────────────────────────────────────
const mkLimit = (windowMs, max, message) =>
  rateLimit({ windowMs, max, message: { error: message }, standardHeaders: true, legacyHeaders: false });

const globalLimiter = mkLimit(15 * 60 * 1000, 200, 'Too many requests. Please slow down.');
const saveLimiter   = mkLimit(10 * 60 * 1000,  30, 'Too many saves. Please slow down.');
const readLimiter   = mkLimit(     60 * 1000,  60, 'Rate limit reached. Try again shortly.');

// ── SECURITY HEADERS (Helmet) ─────────────────────────────────────────
// Helmet sets: HSTS, X-Content-Type-Options, X-Frame-Options,
// X-XSS-Protection (disabled — rely on CSP), Referrer-Policy,
// X-DNS-Prefetch-Control, Origin-Agent-Cluster, Cross-Origin-* headers.
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:     ["'self'"],
      scriptSrc:      ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com'],
      styleSrc:       ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'],
      fontSrc:        ['https://fonts.gstatic.com'],
      connectSrc:     ["'self'", 'https://api.pwnedpasswords.com'],
      imgSrc:         ["'self'", 'data:'],
      frameAncestors: ["'none'"],
      objectSrc:      ["'none'"],
      baseUri:        ["'self'"],
      formAction:     ["'self'"],
    },
  },
  hsts: { maxAge: 15552000, includeSubDomains: true, preload: true },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  frameguard: { action: 'deny' },
  xXssProtection: false,
}));

// Permissions-Policy: opt out of every sensor/hardware API
app.use((_req, res, next) => {
  res.setHeader(
    'Permissions-Policy',
    'camera=(), microphone=(), geolocation=(), payment=(), usb=(), magnetometer=(), gyroscope=(), accelerometer=()'
  );
  next();
});

// ── HTTP PARAMETER POLLUTION PROTECTION ───────────────────────────────
// Collapses duplicate query-string keys (e.g. ?limit=1&limit=9999) to the
// last value, preventing sanitizer bypass via array coercion.
app.use(hpp());

// Global rate-limit backstop (tighter per-route limits still apply below)
app.use(globalLimiter);


app.use((req, res, next) => {
  const ip    = req.ip || req.socket.remoteAddress;
  const start = Date.now();
  res.on('finish', () => {
    console.log(`[${new Date().toISOString()}] ${req.method} ${req.path} ${res.statusCode} ${Date.now()-start}ms — ${ip}`);
  });
  next();
});

// ── INPUT SANITIZERS ──────────────────────────────────────────────────
const sanitizeInt   = (v, min, max) => { const n = parseInt(v, 10);  return isFinite(n) && n >= min && n <= max ? n : null; };
const sanitizeFloat = (v, min)      => { const n = parseFloat(v);     return isFinite(n) && n >= min ? n : null; };

// ── HEALTH ────────────────────────────────────────────────────────────
app.get('/health', (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ status: 'ok', service: 'PassFort API', version: '2.0', ts: new Date().toISOString() });
});

// Keep root as alias for health (used by frontend status check)
app.get('/', (_req, res) => {
  res.set('Cache-Control', 'no-store');
  res.json({ status: 'ok', service: 'PassFort API', version: '2.0' });
});

// ── POST /save ────────────────────────────────────────────────────────
app.post('/save', saveLimiter, async (req, res) => {
  // Coerce to primitives first — guards against object/array injection
  // that could confuse parseInt/parseFloat (e.g. {score:{toString:...}})
  const rawScore   = typeof req.body?.score   === 'object' ? NaN : req.body?.score;
  const rawEntropy = typeof req.body?.entropy === 'object' ? NaN : req.body?.entropy;
  const rawLength  = typeof req.body?.length  === 'object' ? NaN : req.body?.length;

  const score   = sanitizeInt(rawScore,   0,   100);
  const entropy = sanitizeFloat(rawEntropy, 0);
  const length  = sanitizeInt(rawLength,  1,  512);

  if (score === null || entropy === null || length === null) {
    return res.status(400).json({ error: 'Invalid input. Expected: score (0–100), entropy (≥0), length (1–512).' });
  }

  try {
    const { data, error } = await supabase
      .from('password_logs')
      .insert([{ score, entropy, length }])
      .select('id, created_at')
      .single();
    if (error) throw error;
    res.set('Cache-Control', 'no-store');
    return res.status(201).json({ message: 'Log saved.', id: data.id, created_at: data.created_at });
  } catch (err) {
    console.error('Supabase insert:', err.message);
    return res.status(500).json({ error: 'Failed to save log.' });
  }
});

// ── GET /logs ─────────────────────────────────────────────────────────
app.get('/logs', readLimiter, async (req, res) => {
  const limit = sanitizeInt(req.query.limit, 1, 500) ?? 100;
  try {
    const { data, error } = await supabase
      .from('password_logs')
      .select('id, score, entropy, length, created_at')
      .order('created_at', { ascending: false })
      .limit(limit);
    if (error) throw error;
    res.set('Cache-Control', 'private, max-age=10, stale-while-revalidate=30');
    return res.json({ count: data.length, logs: data });
  } catch (err) {
    console.error('Supabase fetch logs:', err.message);
    return res.status(500).json({ error: 'Failed to fetch logs.' });
  }
});

// ── GET /stats ────────────────────────────────────────────────────────
app.get('/stats', readLimiter, async (_req, res) => {
  try {
    const { data, error } = await supabase
      .from('password_logs')
      .select('score, entropy, length, created_at')
      .order('created_at', { ascending: false })
      .limit(200);
    if (error) throw error;

    const count      = data.length;
    const avgScore   = count ? Math.round(data.reduce((s, r) => s + r.score,   0) / count) : 0;
    const avgEntropy = count ? Math.round(data.reduce((s, r) => s + r.entropy, 0) / count) : 0;
    const avgLength  = count ? Math.round(data.reduce((s, r) => s + r.length,  0) / count) : 0;

    const distribution = { terrible: 0, weak: 0, fair: 0, good: 0, strong: 0 };
    data.forEach(r => {
      if      (r.score < 20) distribution.terrible++;
      else if (r.score < 40) distribution.weak++;
      else if (r.score < 60) distribution.fair++;
      else if (r.score < 80) distribution.good++;
      else                   distribution.strong++;
    });

    res.set('Cache-Control', 'private, max-age=15, stale-while-revalidate=60');
    return res.json({ count, avgScore, avgEntropy, avgLength, distribution, recent: data.slice(0, 20) });
  } catch (err) {
    console.error('Supabase stats:', err.message);
    return res.status(500).json({ error: 'Failed to fetch stats.' });
  }
});

// ── STATIC (after API routes so GET / returns JSON, not index.html) ──
app.use(express.static(path.join(__dirname), {
  etag: true,
  maxAge: '1h',
  setHeaders: (res) => res.set('Cache-Control', 'public, max-age=3600, must-revalidate'),
}));

// ── 404 ───────────────────────────────────────────────────────────────
app.use((_req, res) => res.status(404).json({ error: 'Endpoint not found.' }));

// ── ERROR HANDLER ─────────────────────────────────────────────────────
app.use((err, _req, res, _next) => {
  if (err.status === 403 || err.message?.startsWith('Forbidden')) {
    return res.status(403).json({ error: 'Forbidden.' });
  }
  if (err.type === 'entity.too.large' || err.status === 413 || err.statusCode === 413) {
    return res.status(413).json({ error: 'Payload too large.' });
  }
  console.error('Unhandled:', err.message);
  res.status(500).json({ error: 'Internal server error.' });
});

// ── START + GRACEFUL SHUTDOWN ─────────────────────────────────────────
if (require.main === module) {
  const server = app.listen(PORT, () => {
    console.log(`✅  PassFort API v2  →  http://localhost:${PORT}`);
    console.log(`    Allowed origins: ${ALLOWED.join(', ')}`);
  });

  const shutdown = (sig) => {
    console.log(`\n${sig} received — shutting down gracefully`);
    server.close(() => {
      console.log('Server closed.');
      process.exit(0);
    });
    // Force-kill if connections hang beyond 10s
    setTimeout(() => process.exit(1), 10_000).unref();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT',  () => shutdown('SIGINT'));
}

module.exports = app;

