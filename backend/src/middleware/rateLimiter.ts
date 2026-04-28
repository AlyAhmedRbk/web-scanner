import rateLimit from 'express-rate-limit';

export const scanRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // max 10 scans per 15 minutes
  message: {
    success: false,
    message: "Too many scan requests. Please try again after 15 minutes."
  },
  standardHeaders: true,
  legacyHeaders: false,
});