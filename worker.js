
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
  });

async function signToken(secret, payload) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const body = btoa(JSON.stringify(payload))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");

  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(body)
  );

  const sig = btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");

  return body + "." + sig;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "POST" && url.pathname === "/api/admin/login") {
      try {
        const { password } = await request.json();

        if (!password || password !== env.ADMIN_PASSWORD) {
          return json({ success: false, message: "Invalid login" }, 401);
        }

        const token = await signToken(env.ADMIN_SESSION_SECRET, {
          role: "admin",
          exp: Date.now() + 8 * 60 * 60 * 1000
        });

        return json({ success: true, token });
      } catch {
        return json({ success: false, message: "Invalid request" }, 400);
      }
    }

    if (url.pathname === "/api/health") {
      return json({ success: true, message: "STONERRS Admin API ready" });
    }

    return json({ success: false, message: "Not found" }, 404);
  }
};
