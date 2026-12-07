import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import bcrypt from "bcrypt";

const SECRET = import.meta.env.SESSION_SECRET ?? "dev-secret-change-me";
const MAX_AGE_MS = 1000 * 60 * 60 * 8; // 8 ชั่วโมง
const SALT_ROUNDS = 10;
export const API_KEY_BASE64 = "YWJkNjFhMzU2OS0xMTIwMzlkYWZhLXRwZDAyeQ==";

const DATA_DIR = path.resolve(process.cwd(), "data");
const USERS_FILE = path.join(DATA_DIR, "users.json");
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export type StoredUserRecord = {
  id: string;
  username: string;
  password: string; // เก็บเป็น bcrypt hash เสมอ
  name: string;
  email: string;
  role: string;
  createdAt: string;
};

export type User = {
  id: string;
  username: string;
  name: string;
  email: string;
  role: string;
  createdAt: string;
};

export type UserWithHash = User & {
  passwordHash: string;
};

export type Session = {
  user: User;
  apiKeyBase64: string;
};

function createDefaultUsers(): StoredUserRecord[] {
  const now = new Date().toISOString();
  return [
    {
      id: "default-admin",
      username: "admin",
      password: bcrypt.hashSync("111111", SALT_ROUNDS),
      name: "ผู้ดูแลระบบ",
      email: "admin@example.com",
      role: "Admin",
      createdAt: now,
    },
    {
      id: "default-somchai",
      username: "somchai",
      password: bcrypt.hashSync("abcd", SALT_ROUNDS),
      name: "สมชาย ใจดี",
      email: "somchai@example.com",
      role: "User",
      createdAt: now,
    },
  ];
}

function saveUsersToFile(users: StoredUserRecord[]): void {
  if (!existsSync(DATA_DIR)) {
    mkdirSync(DATA_DIR, { recursive: true });
  }
  writeFileSync(USERS_FILE, JSON.stringify(users, null, 2), "utf-8");
}

function loadUsersFromFile(): StoredUserRecord[] {
  if (!existsSync(USERS_FILE)) {
    const defaults = createDefaultUsers();
    saveUsersToFile(defaults);
    return defaults;
  }

  try {
    const raw = readFileSync(USERS_FILE, "utf-8");
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      const defaults = createDefaultUsers();
      saveUsersToFile(defaults);
      return defaults;
    }
    return parsed.filter(
      (item): item is StoredUserRecord =>
        item &&
        typeof item.id === "string" &&
        typeof item.username === "string" &&
        typeof item.password === "string",
    );
  } catch {
    const defaults = createDefaultUsers();
    saveUsersToFile(defaults);
    return defaults;
  }
}

function toPublic(u: StoredUserRecord): User {
  const { password, ...rest } = u;
  return rest;
}

function toPublicWithHash(u: StoredUserRecord): UserWithHash {
  const { password, ...rest } = u;
  return {
    ...rest,
    passwordHash: password,
  };
}

export function listUsers(): UserWithHash[] {
  return loadUsersFromFile().map(toPublicWithHash);
}

export async function createUserRecord(input: {
  username: string;
  password: string;
  name?: string;
  email?: string;
  role?: string;
}): Promise<
  | { ok: true; user: UserWithHash }
  | { ok: false; status: number; error: string }
> {
  const username = input.username.trim();
  const password = input.password;
  const name = (input.name ?? "").trim() || username;
  const rawEmail = (input.email ?? "").trim();
  const email = rawEmail || `${username}@example.com`;
  const role = (input.role ?? "").trim() || "User";

  if (!username) {
    return { ok: false, status: 400, error: "กรุณากรอกชื่อผู้ใช้ (Username)" };
  }
  if (!password) {
    return { ok: false, status: 400, error: "กรุณากรอกรหัสผ่าน (Password)" };
  }
  if (rawEmail && !EMAIL_REGEX.test(rawEmail)) {
    return { ok: false, status: 400, error: "รูปแบบอีเมลไม่ถูกต้อง" };
  }

  const users = loadUsersFromFile();
  const duplicateUsername = users.find(
    (u) => u.username.toLowerCase() === username.toLowerCase(),
  );
  if (duplicateUsername) {
    return { ok: false, status: 409, error: "ชื่อผู้ใช้นี้มีอยู่ในระบบแล้ว" };
  }

  if (rawEmail) {
    const duplicateEmail = users.find(
      (u) => u.email.toLowerCase() === rawEmail.toLowerCase(),
    );
    if (duplicateEmail) {
      return { ok: false, status: 409, error: "อีเมลนี้มีอยู่ในระบบแล้ว" };
    }
  }

  const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
  const newUser: StoredUserRecord = {
    id: randomUUID(),
    username,
    password: hashedPassword,
    name,
    email,
    role,
    createdAt: new Date().toISOString(),
  };

  users.push(newUser);
  saveUsersToFile(users);
  return { ok: true, user: toPublicWithHash(newUser) };
}

export async function updateUserRecord(
  id: string,
  input: {
    username?: string;
    password?: string;
    name?: string;
    email?: string;
  },
): Promise<
  | { ok: true; user: UserWithHash }
  | { ok: false; status: number; error: string }
> {
  const users = loadUsersFromFile();
  const target = users.find((u) => u.id === id);
  if (!target) {
    return { ok: false, status: 404, error: "ไม่พบผู้ใช้ที่ต้องการแก้ไข" };
  }

  const nextUsername =
    input.username !== undefined ? input.username.trim() : target.username;
  if (!nextUsername) {
    return { ok: false, status: 400, error: "ชื่อผู้ใช้ต้องไม่เป็นค่าว่าง" };
  }

  const duplicateUsername = users.find(
    (u) =>
      u.id !== id && u.username.toLowerCase() === nextUsername.toLowerCase(),
  );
  if (duplicateUsername) {
    return { ok: false, status: 409, error: "ชื่อผู้ใช้นี้มีอยู่ในระบบแล้ว" };
  }

  const nextEmail =
    input.email !== undefined ? input.email.trim() : target.email;
  if (nextEmail && !EMAIL_REGEX.test(nextEmail)) {
    return { ok: false, status: 400, error: "รูปแบบอีเมลไม่ถูกต้อง" };
  }

  if (nextEmail) {
    const duplicateEmail = users.find(
      (u) => u.id !== id && u.email.toLowerCase() === nextEmail.toLowerCase(),
    );
    if (duplicateEmail) {
      return { ok: false, status: 409, error: "อีเมลนี้มีอยู่ในระบบแล้ว" };
    }
  }

  target.username = nextUsername;
  target.name =
    input.name !== undefined && input.name.trim()
      ? input.name.trim()
      : nextUsername;
  target.email = nextEmail || target.email;

  if (input.password && input.password.length > 0) {
    target.password = await bcrypt.hash(input.password, SALT_ROUNDS);
  }

  saveUsersToFile(users);
  return { ok: true, user: toPublicWithHash(target) };
}

export function deleteUserRecord(
  id: string,
  currentUsername?: string,
): { ok: true; deleted: User } | { ok: false; status: number; error: string } {
  const users = loadUsersFromFile();
  const target = users.find((u) => u.id === id);
  if (!target) {
    return { ok: false, status: 404, error: "ไม่พบผู้ใช้ที่ต้องการลบ" };
  }

  if (
    currentUsername &&
    target.username.toLowerCase() === currentUsername.toLowerCase()
  ) {
    return {
      ok: false,
      status: 400,
      error: "ไม่สามารถลบบัญชีที่กำลังเข้าสู่ระบบอยู่ได้",
    };
  }

  const nextUsers = users.filter((u) => u.id !== id);
  saveUsersToFile(nextUsers);
  return { ok: true, deleted: toPublic(target) };
}

export async function verifyUser(
  identifier: string,
  password: string,
): Promise<User | null> {
  const cleanId = identifier.trim().toLowerCase();
  if (!cleanId || !password) return null;

  const users = loadUsersFromFile();
  const u = users.find(
    (x) =>
      x.username.toLowerCase() === cleanId || x.email.toLowerCase() === cleanId,
  );
  if (!u) return null;

  const isMatch = await bcrypt.compare(password, u.password);
  return isMatch ? toPublic(u) : null;
}

// [เพิ่มใหม่] ค่าคอนฟิกสำหรับยิง API ล็อกอินภายนอก (อ้างอิงจากคำสั่ง curl)
const EXTERNAL_LOGIN_URL = "http://192.168.0.170:8600/auth/loginenvy";
const EXTERNAL_LOGIN_REFERER = "http://192.168.0.170:4321/";
const EXTERNAL_LOGIN_USER_AGENT =
  "Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36";

export type ExternalLoginSuccess = {
  ok: true;
  access_token: string;
  token_type: string;
  user: User;
  rawUser: Record<string, unknown>;
  message: string;
};

export type ExternalLoginResult =
  | ExternalLoginSuccess
  | { ok: false; status: number; error: string };

// [เพิ่มใหม่] ฟังก์ชันเรียกใช้ API http://192.168.0.170:8600/auth/loginenvy
export async function loginWithEnvyApi(
  coEmailOrTel: string,
  coPassword: string,
  cfTurnstileToken = "",
): Promise<ExternalLoginResult> {
  const emailOrTel = coEmailOrTel.trim();
  if (!emailOrTel || !coPassword) {
    return {
      ok: false,
      status: 400,
      error: "กรุณากรอกอีเมล/เบอร์โทร และรหัสผ่าน",
    };
  }

  try {
    // ส่ง POST request พร้อม Header และ JSON Body ตามรูปแบบ curl ที่กำหนด
    const response = await fetch(EXTERNAL_LOGIN_URL, {
      method: "POST",
      headers: {
        Authorization: "",
        Referer: EXTERNAL_LOGIN_REFERER,
        "User-Agent": EXTERNAL_LOGIN_USER_AGENT,
        Accept: "application/json",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        co_email_or_tel: emailOrTel,
        co_password: coPassword,
        cf_turnstile_token: cfTurnstileToken,
      }),
    });

    const body = await response.json().catch(() => null);
    // ดึง access_token จาก response (โครงสร้าง: data.access_token)
    const accessToken =
      typeof body?.data?.access_token === "string"
        ? body.data.access_token
        : "";

    // API นี้คืน HTTP 200 แม้รหัสผ่านผิด จึงต้องเช็ค body.status === true และต้องมี access_token
    if (!response.ok || body?.status !== true || !accessToken) {
      return {
        ok: false,
        status: response.ok ? 401 : response.status,
        error:
          typeof body?.message === "string" && body.message
            ? body.message
            : "อีเมล/เบอร์โทร หรือรหัสผ่านไม่ถูกต้อง",
      };
    }

    // แปลงข้อมูลผู้ใช้จาก data.user ของ API ให้เข้ากับโครงสร้าง User ของหน้าแดชบอร์ด
    const rawUser =
      body?.data?.user && typeof body.data.user === "object"
        ? (body.data.user as Record<string, unknown>)
        : {};
    const fullName = [
      rawUser.co_prefix,
      rawUser.co_fname,
      rawUser.co_lname,
    ]
      .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
      .join(" ")
      .trim();

    const email =
      typeof rawUser.co_email === "string" && rawUser.co_email
        ? rawUser.co_email
        : emailOrTel;
    const tel = typeof rawUser.co_tel === "string" ? rawUser.co_tel : "";

    const user: User = {
      id: String(rawUser.id ?? emailOrTel),
      username: email || tel || emailOrTel,
      name: fullName || email || emailOrTel,
      email,
      role: "User",
      createdAt: new Date().toISOString(),
    };

    return {
      ok: true,
      access_token: accessToken,
      token_type:
        typeof body?.data?.token_type === "string"
          ? body.data.token_type
          : "Bearer",
      user,
      rawUser,
      message: typeof body?.message === "string" ? body.message : "OK",
    };
  } catch (err) {
    console.error("External login API error:", err);
    return {
      ok: false,
      status: 502,
      error: "ไม่สามารถเชื่อมต่อเซิร์ฟเวอร์เข้าสู่ระบบได้",
    };
  }
}

function sign(value: string) {
  return createHmac("sha256", SECRET).update(value).digest("base64url");
}

// [แก้ไข] รองรับการเก็บ object User ลงใน session token เพื่อใช้กับผู้ใช้ที่ล็อกอินจาก API ภายนอกได้
export function createSession(userOrUsername: string | User) {
  const payloadData =
    typeof userOrUsername === "string"
      ? { u: userOrUsername, t: Date.now(), k: API_KEY_BASE64 }
      : {
          u: userOrUsername.username,
          user: userOrUsername,
          t: Date.now(),
          k: API_KEY_BASE64,
        };
  const payload = Buffer.from(JSON.stringify(payloadData)).toString(
    "base64url",
  );
  return `${payload}.${sign(payload)}`;
}

// [แก้ไข] อ่านข้อมูล user จาก session token โดยตรงก่อน (สำหรับ API ภายนอก) ถ้าไม่มีจึงค่อยค้นหาใน users.json
export function readSession(token?: string): Session | null {
  if (!token) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const a = Buffer.from(sig);
  const b = Buffer.from(sign(payload));
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payload, "base64url").toString());
    const { u, t, k, user: embeddedUser } = parsed;
    if (Date.now() - t > MAX_AGE_MS) return null;

    if (
      embeddedUser &&
      typeof embeddedUser === "object" &&
      typeof embeddedUser.username === "string"
    ) {
      return {
        user: embeddedUser as User,
        apiKeyBase64: typeof k === "string" && k ? k : API_KEY_BASE64,
      };
    }

    const users = loadUsersFromFile();
    const user = users.find((x) => x.username === u);
    if (!user) return null;
    return {
      user: toPublic(user),
      apiKeyBase64: typeof k === "string" && k ? k : API_KEY_BASE64,
    };
  } catch {
    return null;
  }
}
