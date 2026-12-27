
import { createHmac } from "node:crypto";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST") {
    return res.status(405).json({ success: false });
  }

  const secret = process.env.TURNSTILE_SECRET_KEY;
  const sessionSecret = process.env.SESSION_SECRET;

  if (!secret || !sessionSecret) {
    return res.status(500).json({ success: false });
  }

  try {
    const token = req.body?.token;

    if (typeof token !== "string" || !token || token.length > 2048) {
      return res.status(400).json({ success: false });
    }

    const form = new URLSearchParams();
    form.append("secret", secret);
    form.append("response", token);

    const check = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: form
      }
    );

    const result = await check.json();

    if (
      !result.success ||
      result.hostname !== "aimageg.vercel.app"
    ) {
      return res.status(403).json({ success: false });
    }

    const expiry = Date.now() + 6 * 60 * 60 * 1000;
    const payload = String(expiry);

    const signature = createHmac("sha256", sessionSecret)
      .update(payload)
      .digest("hex");

    res.setHeader(
      "Set-Cookie",
      `imageg_verified=${payload}.${signature}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=21600`
    );

    return res.status(200).json({ success: true });

  } catch {
    return res.status(500).json({ success: false });
  }
}
