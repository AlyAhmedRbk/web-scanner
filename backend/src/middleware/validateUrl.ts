import { Request, Response, NextFunction } from 'express';
import { z } from 'zod';

const urlSchema = z
  .string()
  .url({ message: "Invalid URL format" })
  .refine((url) => {
    try {
      const hostname = new URL(url).hostname;
      const privateRegex = /^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|127\.|::1|0\.0\.0\.0|localhost)/i;
      
      if (privateRegex.test(hostname)) {
        throw new Error("Scanning internal, private IPs, or localhost is not allowed.");
      }
      return true;
    } catch {
      throw new Error("Invalid URL");
    }
  });

export const validateUrl = (req: Request, res: Response, next: NextFunction) => {
  try {
    urlSchema.parse(req.body.targetUrl);
    next();
  } catch (error: any) {
    res.status(400).json({ success: false, message: error.message });
  }
};