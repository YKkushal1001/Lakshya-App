import { createClient } from '@supabase/supabase-js';

export async function requireAuth(req, res, next) {
  try {
    const token = req.cookies?.sb_access_token;
    if (!token) return res.status(401).json({ error: 'Authentication required.' });

    const supabaseUser = createClient(process.env.SUPABASE_URL, process.env.SUPABASE_ANON_KEY, {
      global: { headers: { Authorization: `Bearer ${token}` } },
      auth: { autoRefreshToken: false, persistSession: false },
    });

    const { data, error } = await supabaseUser.auth.getUser(token);
    if (error || !data?.user) {
      return res.status(401).json({ error: 'Invalid or expired session.' });
    }

    req.user = data.user;
    req.supabase = supabaseUser; // Every query through req.supabase enforces RLS
    next();
  } catch (err) {
    next(err);
  }
}