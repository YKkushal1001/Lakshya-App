import crypto from 'crypto';
import express from 'express';
import { z } from 'zod';
import { logger } from '../config/logger.js';
import { supabaseAdmin } from '../config/supabase.js';

const router = express.Router();

const verifyQuerySchema = z.object({
  'hub.mode': z.literal('subscribe'),
  'hub.verify_token': z.string().min(1),
  'hub.challenge': z.string().min(1).max(256),
});

function safeCompareStrings(a, b) {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyMetaSignature(rawBodyBuffer, signatureHeader) {
  if (!signatureHeader || !signatureHeader.startsWith('sha256=')) return false;
  if (!Buffer.isBuffer(rawBodyBuffer)) return false;

  const expectedSig =
    'sha256=' +
    crypto
      .createHmac('sha256', process.env.META_APP_SECRET)
      .update(rawBodyBuffer)
      .digest('hex');

  return safeCompareStrings(signatureHeader, expectedSig);
}

// 1. GET /api/webhooks/whatsapp — Meta webhook verification handshake
router.get('/', (req, res) => {
  const parsed = verifyQuerySchema.safeParse(req.query);
  if (!parsed.success) {
    return res.status(403).send('Forbidden');
  }

  const tokenMatches = safeCompareStrings(
    parsed.data['hub.verify_token'],
    process.env.WHATSAPP_VERIFY_TOKEN
  );

  if (!tokenMatches) {
    logger.warn({ event: 'whatsapp_verify_failed' }, 'Webhook verify token mismatch');
    return res.status(403).send('Forbidden');
  }

  // Must respond 200 with raw hub.challenge as plain text
  return res.status(200).type('text/plain').send(parsed.data['hub.challenge']);
});

// 2. POST /api/webhooks/whatsapp — Incoming messages with strict HMAC-SHA256 check
router.post(
  '/',
  express.raw({ type: 'application/json', limit: '3mb' }),
  async (req, res) => {
    const signature = req.get('X-Hub-Signature-256');

    if (!verifyMetaSignature(req.body, signature)) {
      logger.warn({ event: 'whatsapp_invalid_signature' }, 'Rejected webhook with invalid signature');
      return res.status(401).json({ error: 'Invalid signature' });
    }

    let payload;
    try {
      payload = JSON.parse(req.body.toString('utf8'));
    } catch {
      return res.status(400).json({ error: 'Malformed JSON payload' });
    }

    if (payload.object !== 'whatsapp_business_account') {
      return res.status(404).end();
    }

    // Acknowledge Meta immediately with 200 to prevent duplicate retries
    res.status(200).json({ received: true });

    // Process events idempotently in background (never log message body text)
    try {
      const entries = Array.isArray(payload.entry) ? payload.entry : [];
      for (const entry of entries) {
        const changes = Array.isArray(entry.changes) ? entry.changes : [];
        for (const change of changes) {
          const messages = change.value?.messages ?? [];
          for (const msg of messages) {
            if (!msg.id) continue;
            // Support both phone number (from) and Business-Scoped User ID (from_user_id)
            const senderId = msg.from || msg.from_user_id || 'unknown';

            // Upsert on unique wamid so Meta retries do not duplicate work
            const { error } = await supabaseAdmin
              .from('whatsapp_events')
              .upsert(
                {
                  user_id: process.env.WHATSAPP_DEFAULT_OWNER_USER_ID || null,
                  wamid: msg.id,
                  sender_id: senderId,
                  event_type: msg.type || 'unknown',
                  status: 'received',
                  event_timestamp: Number(msg.timestamp) || null,
                },
                { onConflict: 'wamid', ignoreDuplicates: true }
              );

            if (error) {
              logger.error({ event: 'whatsapp_db_error', code: error.code }, 'Failed saving webhook metadata');
            }
          }
        }
      }
    } catch (err) {
      logger.error({ event: 'whatsapp_process_error' }, 'Error processing verified webhook');
    }
  }
);

export default router;