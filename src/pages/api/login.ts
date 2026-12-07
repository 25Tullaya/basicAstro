import type { APIRoute } from "astro";
import { API_KEY_BASE64, createSession, verifyUser } from "../../lib/auth";

export const POST: APIRoute = async ({ request, cookies }) => {
  let username = "";
  let userPW = "";

  const contentType = request.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    const body = await request.json().catch(() => ({}));
    username = String(body?.username ?? body?.email ?? "").trim();
    userPW = String(body?.userPW ?? body?.password ?? "");
  } else {
    const form = await request.formData();
    username = String(form.get("username") ?? form.get("email") ?? "").trim();
    userPW = String(form.get("userPW") ?? form.get("password") ?? "");
  }

  const user = await verifyUser(username, userPW);
  if (!user) {
    return new Response(
      JSON.stringify({
        ok: false,
        error: "ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง",
      }),
      {
        status: 401,
        headers: { "Content-Type": "application/json" },
      },
    );
  }

  cookies.set("session", createSession(user.username), {
    httpOnly: true,
    sameSite: "lax",
    secure: import.meta.env.PROD,
    path: "/",
    maxAge: 60 * 60 * 8,
  });

  return new Response(
    JSON.stringify({
      ok: true,
      user,
      apiKeyBase64: API_KEY_BASE64,
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    },
  );
};
