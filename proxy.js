import { createHmac, timingSafeEqual } from "node:crypto";
import { next } from "@vercel/functions";

function validSession(request) {
  const secret = process.env.SESSION_SECRET;
  if (!secret) return false;

  const cookies = request.headers.get("cookie") || "";
  const match = cookies.match(/(?:^|;\s*)imageg_verified=([^;]+)/);

  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  const [expiry, signature] = parts;

  if (!/^\d+$/.test(expiry) || Number(expiry) <= Date.now()) {
    return false;
  }

  const expected = createHmac("sha256", secret)
    .update(expiry)
    .digest("hex");

  const a = Buffer.from(signature, "hex");
  const b = Buffer.from(expected, "hex");

  return a.length === b.length && timingSafeEqual(a, b);
}

export default function proxy(request) {
  const url = new URL(request.url);
  const path = url.pathname;
  const verified = validSession(request);

  if (path === "/verify.html") {
    if (verified) {
      return Response.redirect(new URL("/", url), 302);
    }
    return next();
  }

  if (
    path.startsWith("/api/") ||
    path.startsWith("/_vercel/") ||
    path.startsWith("/.well-known/") ||
    /\.(js|css|png|jpg|jpeg|webp|svg|ico|wasm|woff2?)$/i.test(path)
  ) {
    return next();
  }

  if (!verified) {
    return Response.redirect(new URL("/verify.html", url), 307);
  }

  return next();
}
