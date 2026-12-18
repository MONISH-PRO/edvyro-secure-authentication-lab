
'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const { createStore } = require('./store');

const SESSION_IDLE_MS = 30 * 60 * 1000;
const SESSION_ABSOLUTE_MS = 8 * 60 * 60 * 1000;
const LOCK_MS = 15 * 60 * 1000;

const COMMON_PASSWORDS = new Set([
  'password1234',
  'vidyanta2026',
]);

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt:${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (typeof storedHash !== 'string') return false;

  const parts = storedHash.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt') return false;

  const [, salt, originalHash] = parts;

  try {
    const hash = crypto.scryptSync(password, salt, 64);
    const original = Buffer.from(originalHash, 'hex');

    return original.length === hash.length &&
      crypto.timingSafeEqual(hash, original);
  } catch {
    return false;
  }
}

function parseCookies(header) {
  const cookies = {};

  for (const part of String(header || '').split(';')) {
    const i = part.indexOf('=');

    if (i > 0) {
      try {
        cookies[part.slice(0, i).trim()] =
          decodeURIComponent(part.slice(i + 1).trim());
      } catch {
        // Ignore malformed cookies.
      }
    }
  }

  return cookies;
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

function validEmail(email) {
  return typeof email === 'string' &&
    email.length <= 254 &&
    /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

function validPassword(password) {
  return typeof password === 'string' &&
    password.length >= 12 &&
    password.length <= 128 &&
    !COMMON_PASSWORDS.has(password.toLowerCase());
}

function createApp(options = {}) {
  const store = options.store || createStore();
  const now = options.now || (() => Date.now());
  const log = options.log || ((entry) => console.log(JSON.stringify(entry)));

  const accountFailures = new Map();
  const ipFailures = new Map();

  const app = express();
  app.locals.store = store;

  function securityLog(event, email, ip) {
    log({
      event,
      email,
      ip,
      ts: new Date(now()).toISOString(),
    });
  }

  function noStore(req, res, next) {
    res.set('Cache-Control', 'no-store');
    next();
  }

  // Authentication endpoints accept JSON only.
  app.use(['/api/register', '/api/login'], (req, res, next) => {
    if (!req.is('application/json')) {
      return res.status(415).json({
        error: 'Content-Type must be application/json.',
      });
    }
    next();
  });

  // Limit request bodies to 10 KB.
  app.use(express.json({ limit: '10kb' }));

  app.use(express.static(path.join(__dirname, '..', 'public')));

  function sessionUser(req) {
    const sid = parseCookies(req.headers.cookie).sid;
    if (!sid) return null;

    const session = store.sessions.get(sid);
    if (!session) return null;

    const currentTime = now();

    if (
      currentTime - session.lastActivityAt >= SESSION_IDLE_MS ||
      currentTime - session.createdAt >= SESSION_ABSOLUTE_MS
    ) {
      store.sessions.delete(sid);
      return null;
    }

    session.lastActivityAt = currentTime;
    return store.users.get(session.email) || null;
  }

  function retrySeconds(lockUntil) {
    return Math.max(1, Math.ceil((lockUntil - now()) / 1000));
  }

  // Registration
  app.post('/api/register', noStore, (req, res) => {
    const body = req.body || {};
    const { email, name, password } = body;

    if (!validEmail(email)) {
      return res.status(400).json({ error: 'Invalid email address.' });
    }

    if (!validPassword(password)) {
      return res.status(400).json({
        error: 'Password must be 12 to 128 characters and not commonly used.',
      });
    }

    if (
      name !== undefined &&
      (typeof name !== 'string' || name.length > 100)
    ) {
      return res.status(400).json({ error: 'Invalid name.' });
    }

    const normalizedEmail = normalizeEmail(email);

    if (store.users.has(normalizedEmail)) {
      return res.status(409).json({
        error: 'An account with this email already exists.',
      });
    }

    const user = {
      id: crypto.randomUUID(),
      email: normalizedEmail,
      name: name || '',
      passwordHash: hashPassword(password),
      createdAt: new Date(now()).toISOString(),
    };

    store.users.set(normalizedEmail, user);

    log({
      event: 'register',
      email: normalizedEmail,
      ts: new Date(now()).toISOString(),
    });

    return res.status(201).json({
      id: user.id,
      email: user.email,
      name: user.name,
    });
  });

  // Login
  app.post('/api/login', noStore, (req, res) => {
    const body = req.body || {};
    const { email, password } = body;

    if (typeof email !== 'string' || typeof password !== 'string') {
      return res.status(400).json({
        error: 'Email and password must be text.',
      });
    }

    const normalizedEmail = normalizeEmail(email);
    const ip = req.ip || req.socket.remoteAddress || 'unknown';
    const currentTime = now();

    let account = accountFailures.get(normalizedEmail);
    let ipRecord = ipFailures.get(ip);

    // Reset account failures only when an actual lock has expired.
    if (
      account &&
      account.lockUntil > 0 &&
      account.lockUntil <= currentTime
    ) {
      accountFailures.delete(normalizedEmail);
      account = null;
    }

    // Reset IP failures only when an actual lock has expired.
    if (
      ipRecord &&
      ipRecord.lockUntil > 0 &&
      ipRecord.lockUntil <= currentTime
    ) {
      ipFailures.delete(ip);
      ipRecord = null;
    }

    // Check IP lock.
    if (ipRecord && ipRecord.lockUntil > currentTime) {
      securityLog('login_blocked', normalizedEmail, ip);
      res.set('Retry-After', String(retrySeconds(ipRecord.lockUntil)));

      return res.status(429).json({
        error: 'Too many attempts. Please try again later.',
      });
    }

    // Check account lock.
    if (account && account.lockUntil > currentTime) {
      securityLog('login_blocked', normalizedEmail, ip);
      res.set('Retry-After', String(retrySeconds(account.lockUntil)));

      return res.status(429).json({
        error: 'Too many attempts. Please try again later.',
      });
    }

    const user = store.users.get(normalizedEmail);
    const passwordMatches = user
      ? verifyPassword(password, user.passwordHash)
      : false;

    if (!user || !passwordMatches) {
      account = account || { count: 0, lockUntil: 0 };
      account.count += 1;

      if (account.count >= 5) {
        account.lockUntil = currentTime + LOCK_MS;
      }

      accountFailures.set(normalizedEmail, account);

      ipRecord = ipRecord || { count: 0, lockUntil: 0 };
      ipRecord.count += 1;

      if (ipRecord.count >= 20) {
        ipRecord.lockUntil = currentTime + LOCK_MS;
      }

      ipFailures.set(ip, ipRecord);

      securityLog('login_failure', normalizedEmail, ip);

      return res.status(401).json({
        error: 'Invalid email or password.',
      });
    }

    accountFailures.delete(normalizedEmail);

    // Generate a new cryptographically secure session ID.
    const sid = crypto.randomBytes(32).toString('base64url');

    store.sessions.set(sid, {
      email: normalizedEmail,
      createdAt: currentTime,
      lastActivityAt: currentTime,
    });

    res.cookie('sid', sid, {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      path: '/',
      maxAge: SESSION_ABSOLUTE_MS,
    });

    securityLog('login_success', normalizedEmail, ip);

    return res.json({
      id: user.id,
      email: user.email,
      name: user.name,
    });
  });

  // Current authenticated user.
  app.get('/api/me', noStore, (req, res) => {
    const user = sessionUser(req);

    if (!user) {
      return res.status(401).json({ error: 'Please log in.' });
    }

    return res.json({
      id: user.id,
      email: user.email,
      name: user.name,
      createdAt: user.createdAt,
    });
  });

  // POST-only logout; invalidate the server-side session.
  app.post('/api/logout', (req, res) => {
    const sid = parseCookies(req.headers.cookie).sid;

    if (sid) {
      store.sessions.delete(sid);
    }

    res.clearCookie('sid', {
      httpOnly: true,
      secure: true,
      sameSite: 'lax',
      path: '/',
    });

    return res.status(204).end();
  });

  // Safe error handling.
  app.use((err, req, res, next) => {
    if (res.headersSent) return next(err);

    if (err.type === 'entity.too.large' || err.status === 413) {
      return res.status(413).json({
        error: 'Request body is too large.',
      });
    }

    if (err.type === 'entity.parse.failed' || err instanceof SyntaxError) {
      return res.status(400).json({
        error: 'Invalid JSON request body.',
      });
    }

    return res.status(500).json({
      error: 'An internal server error occurred.',
    });
  });

  return app;
}

module.exports = { createApp, parseCookies };
