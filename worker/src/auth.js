/**
 * 令牌工具：Bearer 提取、SHA-256 哈希、常数时间比较、随机令牌生成。
 *
 * 设计要点：
 * - 节点令牌（env.RELAY_TOKEN）与信箱密钥都只存哈希，明文只在生成时出现一次。
 * - 比较一律比较哈希，且用常数时间比较，避免时序侧信道。
 */

const HEX = "0123456789abcdef";

/** 从 Authorization 头取出 Bearer 令牌；没有则返回空串。 */
export function bearerToken(request) {
  const auth = request.headers.get("Authorization") || "";
  const m = /^Bearer\s+(.+)$/i.exec(auth.trim());
  return m ? m[1].trim() : "";
}

/** SHA-256 十六进制哈希。 */
export async function hashToken(token) {
  const bytes = new TextEncoder().encode(token);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < view.length; i++) {
    out += HEX[view[i] >> 4] + HEX[view[i] & 15];
  }
  return out;
}

/** 常数时间比较两个等长十六进制串；长度不等直接返回 false。 */
export function safeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** 生成 base64url 随机令牌（默认 24 字节 → 32 字符）。 */
export function randomToken(byteLength = 24) {
  const buf = new Uint8Array(byteLength);
  crypto.getRandomValues(buf);
  let bin = "";
  for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
