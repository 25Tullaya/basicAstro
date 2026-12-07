import type { APIRoute } from "astro";
import {
  createUserRecord,
  deleteUserRecord,
  listUsers,
  readSession,
  updateUserRecord,
} from "../../lib/auth";

function jsonResponse(body: unknown, status = 200) {
  //ประกาศฟังก์ชันสำหรับส่งข้อมูลกลับไปยัง Frontend / body: unknown กำหนดว่าข้อมูลที่รับเข้ามาเป็นชนิด unknown คือยังไม่ระบุชนิดข้อมูลที่แน่นอน
  return new Response(JSON.stringify(body), {
    //สร้าง HTTP Response เพื่อส่งข้อมูลกลับ
    status,
    headers: { "Content-Type": "application/json" }, //ระบุว่าข้อมูลที่ส่งกลับเป็น JSON
  });
} //เพื่อให้ API สามารถส่งข้อมูล JSON กลับไปยัง Frontend ในรูปแบบเดียวกันทุกครั้ง และลดการเขียนโค้ดซ้ำ

export const GET: APIRoute = ({ cookies }) => {
  //ดึงข้อมูลผู้ใช้
  // ส่งออก API Route สำหรับรองรับ HTTP GET Request
  // รับค่า cookies จาก Request ด้วย Destructuring
  // อ่าน Cookie ชื่อ session และนำค่าไปตรวจสอบ Session
  const session = readSession(cookies.get("session")?.value); // ตรวจสอบว่าผู้ใช้งานมี Session หรือไม่
  if (!session) {
    // หากไม่มี Session ส่ง Response เป็น JSON พร้อมแจ้งให้เข้าสู่ระบบ / สถานะ 401 หมายถึง Unauthorized (ไม่ได้รับอนุญาต)
    return jsonResponse({ ok: false, error: "กรุณาเข้าสู่ระบบก่อน" }, 401);
  } // หากมี Session ส่งข้อมูลกลับไปในรูปแบบ JSON
  return jsonResponse({
    ok: true, // ระบุสถานะว่าการทำงานสำเร็จ
    users: listUsers(), // เรียกฟังก์ชัน listUsers() เพื่อดึงรายชื่อผู้ใช้ทั้งหมด
    currentUsername: session.user.username, // ดึงชื่อผู้ใช้งานปัจจุบันจากข้อมูล Session
  });
};

export const POST: APIRoute = async ({ request, cookies }) => {
  //เพิ่มข้อมูลผู้ใช้
  const session = readSession(cookies.get("session")?.value); //cookies ใช้ตรวจสอบ Session
  if (!session) {
    //ตรวจสอบว่าผู้ใช้เข้าสู่ระบบแล้วหรือไม่ หากยังไม่ได้เข้าสู่ระบบจะส่งสถานะ 401 กลับไป
    return jsonResponse({ ok: false, error: "กรุณาเข้าสู่ระบบก่อน" }, 401);
  }

  const body = await request.json().catch(() => ({}));
  const username = String(body?.username ?? body?.name ?? "").trim();
  const password = String(body?.password ?? body?.userPW ?? "");
  const name = String(body?.name ?? username).trim();
  const email = String(body?.email ?? "").trim();
  const role = String(body?.role ?? "User").trim();

  const result = await createUserRecord({
    username,
    password,
    name,
    email,
    role,
  });

  if (!result.ok) {
    return jsonResponse({ ok: false, error: result.error }, result.status);
  }

  return jsonResponse(
    {
      ok: true,
      message: "User created",
      user: result.user,
    },
    201,
  );
};

// แก้ไขข้อมูลผู้ใช้ตาม id (ชื่อผู้ใช้ อีเมล หรือเปลี่ยนรหัสผ่านพร้อมเข้ารหัส bcrypt ใหม่)
export const PUT: APIRoute = async ({ request, cookies }) => {
  const session = readSession(cookies.get("session")?.value);
  if (!session) {
    return jsonResponse({ ok: false, error: "กรุณาเข้าสู่ระบบก่อน" }, 401);
  }

  const body = await request.json().catch(() => ({}));
  const id = String(body?.id ?? "").trim();
  if (!id) {
    return jsonResponse({ ok: false, error: "ไม่พบ ID ผู้ใช้" }, 400);
  }

  const result = await updateUserRecord(id, {
    username: body?.username !== undefined ? String(body.username) : undefined,
    password:
      body?.password !== undefined
        ? String(body.password)
        : body?.userPW !== undefined
          ? String(body.userPW)
          : undefined,
    name: body?.name !== undefined ? String(body.name) : undefined,
    email: body?.email !== undefined ? String(body.email) : undefined,
  });

  if (!result.ok) {
    return jsonResponse({ ok: false, error: result.error }, result.status);
  }

  return jsonResponse({ ok: true, user: result.user }, 200);
};

// ลบผู้ใช้ตาม id ที่ส่งมาทาง query (?id=...) หรือ JSON body โดยห้ามลบบัญชีที่กำลังล็อกอินอยู่
export const DELETE: APIRoute = async ({ request, cookies, url }) => {
  const session = readSession(cookies.get("session")?.value);
  if (!session) {
    return jsonResponse({ ok: false, error: "กรุณาเข้าสู่ระบบก่อน" }, 401);
  }

  let id = url.searchParams.get("id")?.trim() ?? "";
  if (!id) {
    const body = await request.json().catch(() => ({}));
    id = String(body?.id ?? "").trim();
  }

  if (!id) {
    return jsonResponse({ ok: false, error: "ไม่พบ ID ผู้ใช้" }, 400);
  }

  const result = deleteUserRecord(id, session.user.username);
  if (!result.ok) {
    return jsonResponse({ ok: false, error: result.error }, result.status);
  }

  return jsonResponse({ ok: true, deleted: result.deleted }, 200);
};
