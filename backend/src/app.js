import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { apiLimiter } from './middleware/rateLimiters.js';
import { verifyOriginAndCsrf } from './middleware/csrf.js';
import { errorHandler } from './middleware/errorHandler.js';
import whatsappWebhookRouter from './routes/whatsappWebhook.js';
import authRouter from './routes/auth.js';
import geminiRouter from './routes/gemini.js';

const app = express();

// Trust Render / reverse proxy for HTTPS & real client IPs in rate limiting
app.set('trust proxy', 1);

// Enforce HTTPS in production
app.use((req, res, next) => {
  if (process.env.NODE_ENV === 'production' && req.headers['x-forwarded-proto'] !== 'https') {
    return res.redirect(301, `https://${req.headers.host}${req.url}`);
  }
  next();
});

// Secure HTTP headers (CSP, HSTS, X-Frame-Options, nosniff)
app.use(
  helmet({
    hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'none'"],
        frameAncestors: ["'none'"],
      },
    },
  })
);

// Strict CORS allowlist
const allowedOrigins = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      // Allow server-to-server requests without Origin (like Meta webhooks)
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error('CORS_NOT_ALLOWED'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'X-Requested-With', 'X-CSRF-Token'],
  })
);

// Mount WhatsApp webhook BEFORE express.json() so raw Buffer is preserved for HMAC verification
app.use('/api/webhooks/whatsapp', whatsappWebhookRouter);

// Parse JSON with strict body limit for normal routes (6mb allows 4MB base64 scan images)
app.use(express.json({ limit: '6mb' }));
app.use(cookieParser());

// Global API rate limiter + CSRF protection for browser routes
app.use('/api', apiLimiter, verifyOriginAndCsrf);

app.use('/api/auth', authRouter);
app.use('/api/gemini', geminiRouter);
// Mount exhibitions, stalls, customers, calendarNotes routers here...

app.get('/health', (_req, res) => res.json({ status: 'ok' }));
app.use(errorHandler);

export default app;