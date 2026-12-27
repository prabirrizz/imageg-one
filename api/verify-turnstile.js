
export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ success: false, error: "Method not allowed" });
  }

  try {
    const secret = process.env.TURNSTILE_SECRET_KEY;

    if (!secret) {
      return res.status(500).json({
        success: false,
        error: "Server configuration missing"
      });
    }

    const { token } = req.body || {};

    if (!token || typeof token !== "string") {
      return res.status(400).json({
        success: false,
        error: "Missing verification token"
      });
    }

    const formData = new URLSearchParams();
    formData.append("secret", secret);
    formData.append("response", token);

    const verification = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: formData
      }
    );

    const result = await verification.json();

    return res.status(200).json({
      success: result.success === true
    });
  } catch {
    return res.status(500).json({
      success: false,
      error: "Verification service unavailable"
    });
  }
}
