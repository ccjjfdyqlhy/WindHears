/**
 * WindHears 盲中继 Worker。
 *
 * 设计约束：
 * - 无状态：所有数据存 KV，Worker 自身不持有任何密钥。
 * - 只处理密文：KV Value 全部是 GPG armored 密文，Worker 不解密。
 * - 寻址即凭证：comm_addr 同时是寻址 ID 和访问凭证（详见 README 安全模型）。
 * - 可选实例级令牌：若通过 `wrangler secret put RELAY_TOKEN` 配置了共享令牌，
 *   则所有 /relay 端点额外要求 `Authorization: Bearer <token>`；未配置则关闭。
 */

const ADDR_RE = /^[0-9a-f]{16}$/;

// KV 单 Value 上限 25 MiB，这里预留余量拒绝超大信封。
const MAX_ENVELOPE_BYTES = 24 * 1024 * 1024;

// 单次 GET 最多返回的信封条数 / 单次 DELETE 最多删除的 key 数，
// 防止单请求耗尽免费额度（CPU 时间与子请求数）。
const MAX_GET_MESSAGES = 200;
const MAX_DELETE_KEYS = 500;
const MAX_LIST_KEYS = 2000;

const ARMOR_HEADER = "-----BEGIN PGP MESSAGE-----";

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function checkAuth(request, env) {
  if (!env.RELAY_TOKEN) return true;
  const auth = request.headers.get("Authorization") || "";
  return auth === `Bearer ${env.RELAY_TOKEN}`;
}

function msgPrefix(addr) {
  return `msg:${addr}:`;
}

/** 从 KV key 的第 3 段解析写入时间戳（13 位零填充毫秒）。 */
function parseTs(key, prefix) {
  const rest = key.slice(prefix.length);
  return parseInt(rest.slice(0, 13), 10);
}

function randomSuffix() {
  const buf = new Uint8Array(6);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** 按前缀遍历 KV，返回所有 key 名（带总量上限）。 */
async function listKeys(kv, prefix, cap) {
  const keys = [];
  let cursor;
  do {
    const page = await kv.list({ prefix, cursor, limit: 1000 });
    for (const k of page.keys) {
      keys.push(k.name);
      if (keys.length >= cap) return { keys, truncated: true };
    }
    cursor = page.list_complete ? undefined : page.cursor;
  } while (cursor);
  return { keys, truncated: false };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // ---- 4.4 保活检查 ----
    if (url.pathname === "/health" && request.method === "GET") {
      return json({
        status: "ok",
        service: "windhears-relay",
        wh_version: 1,
        kv_bound: !!env.RELAY_KV,
        time: Date.now(),
      });
    }

    const m = url.pathname.match(/^\/relay\/([0-9a-fA-F]{16})$/);
    if (!m) return json({ error: "not found" }, 404);
    const addr = m[1].toLowerCase();

    if (!env.RELAY_KV) return json({ error: "relay misconfigured: KV namespace not bound" }, 503);
    if (!checkAuth(request, env)) return json({ error: "unauthorized" }, 401);

    const consistentAfter = { "X-KV-Consistent-After": String(Date.now()) };

    // ---- 4.1 消息投递 ----
    if (request.method === "POST") {
      const len = Number(request.headers.get("content-length") || 0);
      if (len > MAX_ENVELOPE_BYTES + 1024) {
        return json({ error: "envelope too large" }, 413);
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return json({ error: "invalid JSON body" }, 400);
      }
      const envelope = body && body.envelope;
      if (typeof envelope !== "string" || !envelope.startsWith(ARMOR_HEADER)) {
        return json({ error: "missing or malformed envelope (expect GPG armored ciphertext)" }, 400);
      }
      if (envelope.length > MAX_ENVELOPE_BYTES) {
        return json({ error: "envelope too large" }, 413);
      }
      const ts = Date.now();
      const key = `msg:${addr}:${String(ts).padStart(13, "0")}:${randomSuffix()}`;
      await env.RELAY_KV.put(key, envelope);
      // 时间戳 + 随机后缀避免同秒写入冲突（KV 同 key 限 1 写/秒）。
      return json({ stored: key, ts }, 201, consistentAfter);
    }

    // ---- 4.2 拉取消息 ----
    if (request.method === "GET") {
      const since = Number(url.searchParams.get("since") || 0);
      if (!Number.isFinite(since) || since < 0) {
        return json({ error: "invalid since parameter" }, 400);
      }
      const prefix = msgPrefix(addr);
      const { keys, truncated } = await listKeys(env.RELAY_KV, prefix, MAX_LIST_KEYS);
      const matching = keys.filter((k) => parseTs(k, prefix) > since);
      const has_more = truncated || matching.length > MAX_GET_MESSAGES;
      const batch = matching.slice(0, MAX_GET_MESSAGES);
      // key 按字典序即按时间序（13 位零填充时间戳），按序取值。
      const values = await Promise.all(batch.map((k) => env.RELAY_KV.get(k)));
      const messages = [];
      for (let i = 0; i < batch.length; i++) {
        if (values[i] === null) continue; // KV 最终一致性：可能已被并发删除
        messages.push({ key: batch[i], ts: parseTs(batch[i], prefix), envelope: values[i] });
      }
      return json({ messages, has_more }, 200, consistentAfter);
    }

    // ---- 4.3 确认已读（删除已消费密文） ----
    if (request.method === "DELETE") {
      const rawBefore = url.searchParams.get("before");
      const before = Number(rawBefore);
      if (rawBefore === null || !Number.isFinite(before) || before < 0) {
        return json({ error: "invalid before parameter" }, 400);
      }
      const prefix = msgPrefix(addr);
      const { keys } = await listKeys(env.RELAY_KV, prefix, MAX_DELETE_KEYS);
      const toDelete = keys.filter((k) => parseTs(k, prefix) <= before);
      await Promise.all(toDelete.map((k) => env.RELAY_KV.delete(k)));
      const remaining = await listKeys(env.RELAY_KV, prefix, 1);
      return json({ deleted: toDelete.length, has_more: remaining.keys.length > 0 }, 200, consistentAfter);
    }

    return json({ error: "method not allowed" }, 405);
  },
};
