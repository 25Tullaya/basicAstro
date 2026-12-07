import type { APIRoute } from "astro";
//เปลี่ยนมา import loginWithEnvyApi แทน verifyUser เพื่อยิง API ล็อกอินภายนอก
import {
  API_KEY_BASE64,
  createSession,
  loginWithEnvyApi,
} from "../../lib/auth";

export const POST: APIRoute = async ({ request, cookies }) => {
  // เปลี่ยนตัวแปรรับค่าเป็น coEmailOrTel, coPassword และเพิ่ม cfTurnstileToken
  let coEmailOrTel = "";
  let coPassword = "";
  let cfTurnstileToken = "";

  const contentType = request.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    const body = await request.json().catch(() => ({}));
    coEmailOrTel = String(
      body?.co_email_or_tel ?? body?.username ?? body?.email ?? "",
    ).trim();
    coPassword = String(
      body?.co_password ?? body?.userPW ?? body?.password ?? "",
    );
    cfTurnstileToken = String(body?.cf_turnstile_token ?? "");
  } else {
    const form = await request.formData();
    coEmailOrTel = String(
      form.get("co_email_or_tel") ??
        form.get("username") ??
        form.get("email") ??
        "",
    ).trim();
    coPassword = String(
      form.get("co_password") ??
        form.get("userPW") ??
        form.get("password") ??
        "",
    );
    cfTurnstileToken = String(form.get("cf_turnstile_token") ?? "");
  }

  //เรียก loginWithEnvyApi แทนการเช็คกับไฟล์ users.json เดิม
  const result = await loginWithEnvyApi(
    coEmailOrTel,
    coPassword,
    cfTurnstileToken,
  );

  if (!result.ok) {
    return new Response(
      JSON.stringify({
        ok: false,
        error: result.error,
      }),
      {
        status: result.status,
        headers: { "Content-Type": "application/json" },
      },
    );
  }

  // บันทึกข้อมูลผู้ใช้จาก API ลงใน signed session cookie เพื่อให้หน้า /dashboard ใช้งานได้
  cookies.set("session", createSession(result.user), {
    httpOnly: true,
    sameSite: "lax",
    secure: import.meta.env.PROD,
    path: "/",
    maxAge: 60 * 60 * 8,
  });

  // ส่ง access_token และ token_type กลับไปให้ฝั่งหน้า login เก็บลง sessionStorage
  return new Response(
    JSON.stringify({
      ok: true,
      message: result.message,
      access_token: result.access_token,
      token_type: result.token_type,
      user: result.user,
      rawUser: result.rawUser,
      apiKeyBase64: API_KEY_BASE64,
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    },
  );
};
