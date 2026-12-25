// backend/src/config/logger.js
import pino from 'pino';

export const logger = pino({
  level: process.env.NODE_ENV === 'production' ? 'info' : 'debug',
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      'res.headers["set-cookie"]',
      '*.password',
      '*.token',
      '*.access_token',
      '*.refresh_token',
      '*.apiKey',
      '*.secret',
      '*.message',
      '*.text',
      '*.imageBase64',
    ],
    censor: '[REDACTED]',
  },
});