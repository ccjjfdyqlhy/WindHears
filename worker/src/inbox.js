/**
 * Inbox Durable Object：每个 comm_addr 一个实例，密文存在实例自带的 SQLite 里。
 *
 * 为什么用 DO 而不是 Workers KV：
 * - KV 免费版每天只有 1000 次写/删/列举额度，且是最终一致（新写入最长 60 秒才可见）；
 * - DO 写入即强一致，没有列举额度，容量按 idea.md 引用的约 5GB 计。
 *
 * 关键设计：
 * - seq 是 AUTOINCREMENT 自增游标。用时间戳当水位会漏掉「同一毫秒到达的多条消息」，
 *   自增游标严格有序、不会因为删除而回退（所以必须 AUTOINCREMENT 而不是裸 rowid）。
 * - 认证放在本 DO 内完成：节点令牌（env.RELAY_TOKEN，通行全节点）或本信箱自己的密钥。
 *   这样「共享中继」与「每人一个节点」两种形态可以共存。
 */

import { bearerToken, hashToken, randomToken, safeEqualHex } from "./auth.js";

const ARMOR_HEADER = "-----BEGIN PGP MESSAGE-----";

// 单条密文上限。
//
// 这个数字是被 Workers 免费版的 10ms CPU 硬约束卡出来的，不是随手定的：
// 实测（真 workerd，3 次取中位数）request.text() 读 body 与 JSON.stringify 响应
// 都约 1.2ms/MB，SQLite 写入约 1ms/MB。一条 6.7MB 的密文（= 5MB 图片加密后）
// 光读取就要 14ms，必然超限。
// 按「单次请求总 CPU ≤ 3ms」留 3 倍余量（生产机 CPU 通常比本机慢），定在 1 MiB。
// 想支持大图只有两条路：付费套餐（CPU 上限 30s），或媒体走 R2 直传（不过 Worker）。
const MAX_ENVELOPE_BYTES = 1024 * 1024;

// 单次 GET 返回的条数上限。
const MAX_GET_MESSAGES = 200;

// 单次 GET 响应的聚合字节上限。除了条数还要卡总字节数，原因同上（JSON 序列化开销）。
const MAX_RESPONSE_BYTES = 1024 * 1024;

// 单次确认删除的 key 数上限。
const MAX_DELETE_KEYS = 500;

// 兼容老客户端的 JSON body 路径。JSON.parse 本身不贵（约 1ms/MB），
// 但比裸 body 路径多一次整串缓冲，留个小上限并提示改用裸 body。
const MAX_JSON_BODY_BYTES = 64 * 1024;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS messages(
     seq INTEGER PRIMARY KEY AUTOINCREMENT,
     ts INTEGER NOT NULL,
     id TEXT NOT NULL UNIQUE,
     envelope TEXT NOT NULL
   )`,
  `CREATE INDEX IF NOT EXISTS idx_messages_ts ON messages(ts)`,
  `CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT)`,
];

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function randomSuffix() {
  const buf = new Uint8Array(6);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

export const LIMITS = {
  max_envelope_bytes: MAX_ENVELOPE_BYTES,
  max_response_bytes: MAX_RESPONSE_BYTES,
  max_get_messages: MAX_GET_MESSAGES,
  max_delete_keys: MAX_DELETE_KEYS,
};

export class Inbox {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this.schemaReady = null;
  }

  /** 本实例对应的 comm_addr（由 idFromName 绑定）。 */
  get addr() {
    return (this.state.id.name || "").toLowerCase();
  }

  async _ensureSchema() {
    if (!this.schemaReady) {
      this.schemaReady = (async () => {
        for (const stmt of SCHEMA) {
          await this.state.storage.sql.exec(stmt);
        }
      })();
    }
    return this.schemaReady;
  }

  async _getMeta(key) {
    const rows = await this.state.storage.sql
      .exec("SELECT v FROM meta WHERE k = ?", key)
      .toArray();
    return rows.length ? rows[0].v : null;
  }

  async _setMeta(key, value) {
    await this.state.storage.sql.exec(
      "INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
      key,
      value
    );
  }

  async _deleteMeta(key) {
    await this.state.storage.sql.exec("DELETE FROM meta WHERE k = ?", key);
  }

  // ---- 认证 ----

  /**
   * 放行条件（任一满足）：
   *  1. 提供了节点令牌且正确 —— 通行本节点的全部信箱；
   *  2. 提供了本信箱密钥且正确 —— 只通行这一个信箱；
   *  3. 节点没配令牌且本信箱也没配密钥 —— 开放（兼容旧部署）。
   */
  async _authorize(request) {
    const presented = bearerToken(request);
    const inboxHash = await this._getMeta("inbox_token_hash");
    const nodeHash = this.env.RELAY_TOKEN ? await hashToken(this.env.RELAY_TOKEN) : null;

    // 节点与本信箱都没配令牌 → 完全开放，带不带令牌都放行。
    // （否则「客户端还留着旧令牌、节点却已开放」的用户会莫名收到 401。）
    if (!nodeHash && !inboxHash) return true;
    if (!presented) return false;
    const presentedHash = await hashToken(presented);
    if (nodeHash && safeEqualHex(presentedHash, nodeHash)) return true;
    if (inboxHash && safeEqualHex(presentedHash, inboxHash)) return true;
    return false;
  }

  /** 节点级管理操作（签发/吊销信箱密钥）要求节点令牌。 */
  async _authorizeNode(request) {
    if (!this.env.RELAY_TOKEN) return false;
    const presented = bearerToken(request);
    if (!presented) return false;
    return safeEqualHex(await hashToken(presented), await hashToken(this.env.RELAY_TOKEN));
  }

  // ---- 路由 ----

  async fetch(request) {
    await this._ensureSchema();
    const url = new URL(request.url);
    const m = url.pathname.match(/^\/relay\/([0-9a-fA-F]{16})(\/token)?$/);
    if (!m) return json({ error: "not found" }, 404);
    const addr = m[1].toLowerCase();
    if (addr !== this.addr) return json({ error: "inbox address mismatch" }, 400);

    if (m[2] === "/token") return this._handleToken(request);
    if (!(await this._authorize(request))) return json({ error: "unauthorized" }, 401);

    if (request.method === "POST") return this._handlePost(request);
    if (request.method === "GET") return this._handleGet(url);
    if (request.method === "DELETE") return this._handleDelete(request, url);
    return json({ error: "method not allowed" }, 405);
  }

  // ---- 信箱密钥管理（节点级） ----

  async _handleToken(request) {
    if (!this.env.RELAY_TOKEN) {
      return json(
        { error: "node token not configured: set RELAY_TOKEN to manage inbox tokens" },
        403
      );
    }
    if (!(await this._authorizeNode(request))) return json({ error: "unauthorized" }, 401);

    if (request.method === "POST") {
      const token = randomToken();
      await this._setMeta("inbox_token_hash", await hashToken(token));
      // 明文只在这里出现一次：客户端拿到后需自行保存（中继侧只有哈希）。
      return json({ token, created_at: Date.now() }, 200);
    }
    if (request.method === "DELETE") {
      await this._deleteMeta("inbox_token_hash");
      return json({ revoked: true }, 200);
    }
    return json({ error: "method not allowed" }, 405);
  }

  // ---- 投递 ----

  async _handlePost(request) {
    const contentType = (request.headers.get("content-type") || "").split(";")[0].trim();

    let envelope;
    if (contentType === "application/json") {
      // 兼容老客户端：JSON body 有 CPU 成本，超过阈值直接拒绝而不是硬扛。
      const declared = Number(request.headers.get("content-length") || 0);
      if (declared > MAX_JSON_BODY_BYTES) {
        return json(
          { error: "json body too large: send the armored envelope as a raw body instead" },
          413
        );
      }
      const raw = await request.text();
      if (raw.length > MAX_JSON_BODY_BYTES) {
        return json(
          { error: "json body too large: send the armored envelope as a raw body instead" },
          413
        );
      }
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return json({ error: "invalid JSON body" }, 400);
      }
      envelope = body && body.envelope;
    } else {
      // 新路径：body 就是 armored 密文本身，省掉 JSON 解析，CPU 成本近零。
      envelope = await request.text();
    }

    if (typeof envelope !== "string" || !envelope.startsWith(ARMOR_HEADER)) {
      return json({ error: "missing or malformed envelope (expect GPG armored ciphertext)" }, 400);
    }
    if (envelope.length > MAX_ENVELOPE_BYTES) {
      return json({ error: "envelope too large" }, 413);
    }

    const ts = Date.now();
    const id = `msg:${this.addr}:${String(ts).padStart(13, "0")}:${randomSuffix()}`;
    await this.state.storage.sql.exec(
      "INSERT INTO messages(ts, id, envelope) VALUES(?, ?, ?)",
      ts,
      id,
      envelope
    );
    const seqRows = await this.state.storage.sql.exec("SELECT last_insert_rowid() AS seq").toArray();
    return json({ stored: id, ts, cursor: seqRows.length ? Number(seqRows[0].seq) : 0 }, 201);
  }

  // ---- 拉取 ----

  async _handleGet(url) {
    const rawSince = url.searchParams.get("since");
    const since = rawSince === null ? 0 : Number(rawSince);
    if (!Number.isFinite(since) || since < 0) {
      return json({ error: "invalid since parameter" }, 400);
    }

    const rows = await this.state.storage.sql
      .exec(
        "SELECT seq, ts, id, envelope FROM messages WHERE seq > ? ORDER BY seq LIMIT ?",
        since,
        MAX_GET_MESSAGES + 1
      )
      .toArray();

    const messages = [];
    let bytes = 0;
    let index = 0;
    for (; index < rows.length; index++) {
      const row = rows[index];
      // 每条消息的 JSON 开销估算：字段名 + 键 + 时间戳 + 游标。
      const size = row.envelope.length + row.id.length + 64;
      if (messages.length > 0 && bytes + size > MAX_RESPONSE_BYTES) break;
      bytes += size;
      messages.push({
        key: row.id,
        ts: Number(row.ts),
        cursor: Number(row.seq),
        envelope: row.envelope,
      });
    }

    const hasMore = index < rows.length;
    const nextCursor = messages.length ? messages[messages.length - 1].cursor : since;
    return json({ messages, has_more: hasMore, next_cursor: nextCursor }, 200);
  }

  // ---- 确认已读（按 key 精确删除） ----

  async _handleDelete(request, url) {
    // 新路径：DELETE 带 JSON body，精确列出要删除的 key。
    // 老路径：?before=<ts> 按时间水位批量删（保留兼容，但存在误删并发消息的风险）。
    const rawBefore = url.searchParams.get("before");
    if (rawBefore !== null) {
      const before = Number(rawBefore);
      if (!Number.isFinite(before) || before < 0) {
        return json({ error: "invalid before parameter" }, 400);
      }
      const rows = await this.state.storage.sql
        .exec("SELECT id FROM messages WHERE ts <= ? LIMIT ?", before, MAX_DELETE_KEYS)
        .toArray();
      let deleted = 0;
      for (const row of rows) {
        const cur = await this.state.storage.sql.exec("DELETE FROM messages WHERE id = ?", row.id);
        deleted += Number(cur.rowsWritten || 0);
      }
      const left = await this.state.storage.sql.exec("SELECT count(*) AS n FROM messages").toArray();
      return json({ deleted, has_more: Number(left[0].n) > 0 }, 200);
    }

    let keys = [];
    const raw = await request.text();
    if (raw) {
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        return json({ error: "invalid JSON body" }, 400);
      }
      if (!body || !Array.isArray(body.keys)) {
        return json({ error: "expected { keys: [...] }" }, 400);
      }
      keys = body.keys;
    }
    if (keys.length > MAX_DELETE_KEYS) {
      return json({ error: `too many keys (max ${MAX_DELETE_KEYS})` }, 413);
    }

    let deleted = 0;
    for (const key of keys) {
      if (typeof key !== "string" || key.length > 256) continue;
      const cur = await this.state.storage.sql.exec("DELETE FROM messages WHERE id = ?", key);
      deleted += Number(cur.rowsWritten || 0);
    }
    const left = await this.state.storage.sql.exec("SELECT count(*) AS n FROM messages").toArray();
    return json({ deleted, has_more: Number(left[0].n) > 0 }, 200);
  }
}
