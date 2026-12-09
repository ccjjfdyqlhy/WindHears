/**
 * WindHears 盲中继 Worker（Durable Objects 版）。
 *
 * 与 KV 版的差别只在存储层：消息落在每个 comm_addr 对应的 Inbox Durable Object 里，
 * 写入即强一致，没有 KV 的列举额度与 60 秒最终一致性延迟。
 *
 * 对外端点（relay_api = 2）：
 *   GET    /health                    健康检查（永远开放）
 *   POST   /relay/{addr}              投递：body 直接是 armored 密文（老客户端可用 JSON {"envelope":...}）
 *   GET    /relay/{addr}?since=<游标>  拉取：按自增游标分页，响应带 next_cursor
 *   DELETE /relay/{addr}              确认已读：body {"keys":[...]} 精确删除
 *   POST   /relay/{addr}/token        签发本信箱密钥（需节点令牌）
 *   DELETE /relay/{addr}/token        吊销本信箱密钥（需节点令牌）
 *
 * 设计约束：
 * - 只处理密文：Worker 与 DO 都不解密、不解析信封内容。
 * - 认证分两级：节点令牌（env.RELAY_TOKEN，通行全节点）与信箱密钥（只通行一个信箱）。
 *   「共享一个中继」与「每人一个节点」两种形态靠这两级同时存在来兼容。
 */

import { Inbox, LIMITS } from "./inbox.js";

export { Inbox };

const ADDR_RE = /^[0-9a-f]{16}$/;

// 盲中继协议版本。客户端据此判断对端是否支持游标分页 / 精确删除。
const RELAY_API = 2;

function json(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // ---- 健康检查（永远开放，且不触碰任何信箱） ----
    if (url.pathname === "/health" && request.method === "GET") {
      return json({
        status: "ok",
        service: "windhears-relay",
        wh_version: 1,
        relay_api: RELAY_API,
        storage: "durable-objects",
        storage_bound: !!env.INBOX,
        node_token_set: !!env.RELAY_TOKEN,
        limits: LIMITS,
        time: Date.now(),
      });
    }

    const m = url.pathname.match(/^\/relay\/([0-9a-fA-F]{16})(\/token)?$/);
    if (!m) return json({ error: "not found" }, 404);
    const addr = m[1].toLowerCase();
    if (!ADDR_RE.test(addr)) return json({ error: "invalid inbox address" }, 404);

    if (!env.INBOX) {
      return json({ error: "relay misconfigured: Durable Object binding not bound" }, 503);
    }

    // 每个 comm_addr 一个 DO 实例：idFromName 保证同名映射到同一实例。
    const id = env.INBOX.idFromName(addr);
    return env.INBOX.get(id).fetch(request);
  },
};
