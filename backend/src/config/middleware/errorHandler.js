// backend/src/middleware/errorHandler.js
import crypto from 'crypto';
import { logger } from '../config/logger.js';

export function errorHandler(err, req, res, _next) {
  const errorId = crypto.randomUUID();

  if (err.message === 'CORS_NOT_ALLOWED') {
    return res.status(403).json({ error: 'Origin not allowed.' });
  }

  logger.error({ errorId, path: req.path, method: req.method, code: err.code }, err.message);

  const isProd = process.env.NODE_ENV === 'production';
  res.status(err.statusCode || 500).json({
    error: isProd ? 'An unexpected server error occurred.' : err.message,
    errorId,
  });
}