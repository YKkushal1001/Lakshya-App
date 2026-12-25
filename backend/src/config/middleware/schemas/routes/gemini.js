import express from 'express';
import { GoogleGenAI } from '@google/genai';
import { z } from 'zod';
import { requireAuth } from '../middleware/auth.js';
import { geminiUserLimiter } from '../middleware/rateLimiters.js';
import { validate } from '../middleware/validate.js';

const router = express.Router();
const ai = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });

// Limit base64 string to ~4 MB image (~5.5M chars) and strict MIME allowlist
const scanCustomerSchema = z.object({
  body: z.object({
    imageBase64: z.string().min(100).max(5_500_000),
    mimeType: z.enum(['image/jpeg', 'image/png', 'image/webp']),
    exhibitionId: z.string().uuid().optional(),
    note: z.string().max(300).optional(),
  }),
});

const geminiOutputSchema = z.object({
  customers: z.array(
    z.object({
      full_name: z.string().min(1).max(120),
      phone: z.string().min(7).max(20),
      interest_category: z.string().max(80).optional(),
    })
  ).max(50),
});

router.post(
  '/scan-customer',
  requireAuth,
  geminiUserLimiter,
  validate(scanCustomerSchema),
  async (req, res, next) => {
    try {
      const { imageBase64, mimeType, exhibitionId } = req.validated.body;

      const response = await ai.models.generateContent({
        model: process.env.GEMINI_MODEL || 'gemini-2.5-flash',
        contents: [
          {
            role: 'user',
            parts: [
              {
                text: 'Extract all customer names and phone numbers from this handwritten or printed exhibition slip. Return ONLY valid JSON matching {"customers":[{"full_name":"","phone":"","interest_category":""}]}.',
              },
              { inlineData: { mimeType, data: imageBase64 } },
            ],
          },
        ],
        config: {
          responseMimeType: 'application/json',
          maxOutputTokens: 1024,
        },
      });

      const rawJson = JSON.parse(response.text || '{"customers":[]}');
      const parsed = geminiOutputSchema.safeParse(rawJson);
      if (!parsed.success) {
        return res.status(422).json({ error: 'Could not extract structured customer data from image.' });
      }

      if (parsed.data.customers.length === 0) {
        return res.json({ inserted: 0, customers: [] });
      }

      const rows = parsed.data.customers.map((c) => ({
        user_id: req.user.id,
        exhibition_id: exhibitionId ?? null,
        full_name: c.full_name.trim(),
        phone: c.phone.trim(),
        interest_category: c.interest_category?.trim() || null,
        source: 'camera_scan',
      }));

      const { data, error } = await req.supabase.from('customers').insert(rows).select();
      if (error) return res.status(400).json({ error: 'Failed to save scanned customers.' });

      res.status(201).json({ inserted: data.length, customers: data });
    } catch (err) {
      next(err);
    }
  }
);

export default router;