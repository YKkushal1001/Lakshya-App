// backend/src/middleware/csrf.js
export function verifyOriginAndCsrf(req, res, next) {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  
    const origin = req.get('origin');
    const allowed = (process.env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim());
    if (!origin || !allowed.includes(origin)) {
      return res.status(403).json({ error: 'Invalid request origin.' });
    }
  
    // Require custom non-simple header (browsers block cross-site forms from setting custom headers)
    if (req.get('X-Requested-With') !== 'LakshyaApp') {
      return res.status(403).json({ error: 'Missing required CSRF header.' });
    }
    next();
  }