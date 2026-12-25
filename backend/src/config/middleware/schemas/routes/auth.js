import express from 'express';
import { createClient } from '@supabase/supabase-js';
import { validate } from '../middleware/validate.js';
import { authLimiter } from '../middleware/rateLimiters.js';
import { registerSchema, loginSchema, resetSchema } from '../schemas/authSchemas.js';

const router = express.Router();

const isProd = process.env.NODE_ENV === 'production';
const cookieOptions = {
  httpOnly: true,
  secure: isProd,
  sameSite: isProd ? 'none' : 'lax', // Use 'lax' if frontend & backend share the same root domain
  path: '/',
};

function createAuthClient() {
  return createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, {
    auth: { autoRefreshToken: false, persistSession: false },
  });
}

router.post('/register', authLimiter, validate(registerSchema), async (req, res, next) => {
  try {
    const { email, password, fullName, businessName } = req.validated.body;
    const supabase = createAuthClient();

    const { data, error } = await supabase.auth.signUp({
      email,
      password,
      options: {
        emailRedirectTo: `${process.env.FRONTEND_URL}/login`,
        data: { full_name: fullName, business_name: businessName },
      },
    });

    if (error) return res.status(400).json({ error: 'Registration could not be completed.' });
    res.status(201).json({
      message: 'Registration successful. Check your email to verify your account.',
      userId: data.user?.id,
    });
  } catch (err) {
    next(err);
  }
});

router.post('/login', authLimiter, validate(loginSchema), async (req, res, next) => {
  try {
    const { email, password } = req.validated.body;
    const supabase = createAuthClient();

    const { data, error } = await supabase.auth.signInWithPassword({ email, password });
    if (error || !data.session) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    res.cookie('sb_access_token', data.session.access_token, {
      ...cookieOptions,
      maxAge: data.session.expires_in * 1000,
    });
    res.cookie('sb_refresh_token', data.session.refresh_token, {
      ...cookieOptions,
      maxAge: 7 * 24 * 60 * 60 * 1000,
    });

    res.json({ user: { id: data.user.id, email: data.user.email } });
  } catch (err) {
    next(err);
  }
});

router.post('/logout', async (req, res, next) => {
  try {
    const token = req.cookies?.sb_access_token;
    if (token) {
      const supabase = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, {
        global: { headers: { Authorization: `Bearer ${token}` } },
        auth: { autoRefreshToken: false, persistSession: false },
      });
      await supabase.auth.signOut();
    }
    res.clearCookie('sb_access_token', cookieOptions);
    res.clearCookie('sb_refresh_token', cookieOptions);
    res.json({ message: 'Logged out.' });
  } catch (err) {
    next(err);
  }
});

router.post('/reset-password', authLimiter, validate(resetSchema), async (req, res, next) => {
  try {
    const { email } = req.validated.body;
    const supabase = createAuthClient();
    await supabase.auth.resetPasswordForEmail(email, {
      redirectTo: `${process.env.FRONTEND_URL}/reset-password`,
    });
    // Always return generic 200 to prevent account enumeration
    res.json({ message: 'If an account exists for that email, a reset link has been sent.' });
  } catch (err) {
    next(err);
  }
});

export default router;