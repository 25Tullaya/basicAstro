import { createHmac, timingSafeEqual } from "node:crypto";

const SECRET = import.meta.env.SESSION_SECRET ?? "dev-secret-change-me";
const MAX_AGE_MS = 1000 * 60 * 60 * 8; // 8 ชั่วโมง
export const API_KEY_BASE64 = "YWJkNjFhMzU2OS0xMTIwMzlkYWZhLXRwZDAyeQ==";

// ผู้ใช้สำหรับทดสอบ (ของจริงควรใช้ฐานข้อมูล + เก็บรหัสผ่านแบบ hash)
const USERS = [
  {
    username: "admin",
    password: "111111",
    name: "ผู้ดูแลระบบ",
    email: "admin@example.com",
    role: "Admin",
  },
  {
    username: "somchai",
    password: "abcd",
    name: "สมชาย ใจดี",
    email: "somchai@example.com",
    role: "User",
  },
];

export type User = {
  username: string;
  name: string;
  email: string;
  role: string;
};

export type Session = {
  user: User;
  apiKeyBase64: string;
};

function toPublic(u: (typeof USERS)[number]): User {
  const { password, ...rest } = u;
  return rest;
}

export function verifyUser(username: string, password: string): User | null {
  const u = USERS.find(
    (x) => x.username === username && x.password === password,
  );
  return u ? toPublic(u) : null;
}

function sign(value: string) {
  return createHmac("sha256", SECRET).update(value).digest("base64url");
}

export function createSession(username: string) {
  const payload = Buffer.from(
    JSON.stringify({ u: username, t: Date.now(), k: API_KEY_BASE64 }),
  ).toString("base64url");
  return `${payload}.${sign(payload)}`;
}

export function readSession(token?: string): Session | null {
  if (!token) return null;
  const [payload, sig] = token.split(".");
  if (!payload || !sig) return null;

  const a = Buffer.from(sig);
  const b = Buffer.from(sign(payload));
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;

  try {
    const { u, t, k } = JSON.parse(
      Buffer.from(payload, "base64url").toString(),
    );
    if (Date.now() - t > MAX_AGE_MS) return null;
    const user = USERS.find((x) => x.username === u);
    if (!user) return null;
    return {
      user: toPublic(user),
      apiKeyBase64: typeof k === "string" && k ? k : API_KEY_BASE64,
    };
  } catch {
    return null;
  }
}
