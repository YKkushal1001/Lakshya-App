import { z } from 'zod';

export const registerSchema = z.object({
  body: z.object({
    email: z.string().email(),
    password: z.string().min(8).max(100),
    fullName: z.string().min(1).max(120),
    businessName: z.string().min(1).max(120).optional().default('Lakshya Exhibition'),
  }),
});

export const loginSchema = z.object({
  body: z.object({
    email: z.string().email(),
    password: z.string().min(1).max(100),
  }),
});

export const resetSchema = z.object({
  body: z.object({
    email: z.string().email(),
  }),
});
