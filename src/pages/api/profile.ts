import type { APIRoute } from "astro";
import { fetchExternalProfile } from "../../lib/auth";

// [สร้างใหม่] API Proxy สำหรับนำ access_token จากหน้าเว็บไปเรียกข้อมูลลูกค้าที่ http://192.168.0.170:8600/profile
export const GET: APIRoute = async ({ request }) => {
  // อ่าน Header "Authorization: Bearer <access_token>" ที่หน้าเว็บส่งเข้ามา
  const authHeader = request.headers.get("authorization") ?? "";
  const token = authHeader.replace(/^Bearer\s+/i, "").trim(); //แยก Access Token ออกจาก Bearer

  if (!token) {
    return new Response(
      JSON.stringify({
        ok: false,
        error: "ไม่พบ Authorization Bearer Token",
      }),
      {
        status: 401,
        headers: { "Content-Type": "application/json" },
      },
    );
  }

  // เรียกฟังก์ชัน fetchExternalProfile ใน src/lib/auth.ts เพื่อยิงไปยัง API ภายนอก
  const result = await fetchExternalProfile(token, "Bearer");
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

  // ส่งข้อมูลโปรไฟล์ลูกค้า (profile) กลับไปให้หน้าเว็บแสดงผล
  return new Response(
    JSON.stringify({
      ok: true,
      message: result.message,
      profile: result.profile,
    }),
    {
      status: 200,
      headers: { "Content-Type": "application/json" },
    },
  );
};
