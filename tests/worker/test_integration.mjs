/**
 * Worker 集成测试：用真实 workerd（wrangler dev --local）+ 真实 Durable Object +
 * 真实 SQLite 跑断言。KV 版时代靠 Mock KV 覆盖逻辑，DO 版必须在真运行时上验证，
 * 因为 DO 的 SQL 游标、事务语义、并发行为都只有真跑才准。
 *
 * 运行：node tests/worker/test_integration.mjs
 * （自动 spawn / kill wrangler dev，不需要 Cloudflare 账号，也不需要网络）
 */

import { strict as assert } from "node:assert";
import { spawn } from "node:child_process";
import { createServer } from "node:net";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const WORKER_DIR = fileURLToPath(new URL("../../worker", import.meta.url));
const WRANGLER = join(WORKER_DIR, "node_modules", ".bin", "wrangler");

const ARMOR = "-----BEGIN PGP MESSAGE-----\n\nhQEMA1fake\n=aBcD\n-----END PGP MESSAGE-----";
const ADDR_A = "a1b2c3d4e5f6a7b8";
const ADDR_B = "f7e6d5c4b3a29180";

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

// ---- 起服务 ----

/** 找一个当前空闲的端口，避免与残留进程/并行测试撞端口。 */
function freePort() {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

const running = [];

async function startServer(port, { nodeToken } = {}) {
  const stateDir = mkdtempSync(join(tmpdir(), "wh-do-test-"));
  const args = ["dev", "--port", String(port), "--ip", "127.0.0.1", "--local", "--persist-to", stateDir];
  if (nodeToken) args.push("--var", `RELAY_TOKEN:${nodeToken}`);
  // detached：让 wrangler 及其 workerd 子进程成组，便于整组杀掉，避免留下孤儿占用端口。
  const child = spawn(WRANGLER, args, { cwd: WORKER_DIR, stdio: ["ignore", "pipe", "pipe"], detached: true });
  running.push(child);

  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 90_000;
  for (;;) {
    if (Date.now() > deadline) {
      child.kill("SIGKILL");
      throw new Error(`wrangler dev 未在 90s 内就绪（端口 ${port}）`);
    }
    try {
      const res = await fetch(`${base}/health`);
      if (res.ok) break;
    } catch {
      /* 还没起来 */
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  return {
    base,
    stop() {
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          /* 已退出 */
        }
      }
      rmSync(stateDir, { recursive: true, force: true });
    },
  };
}

// ---- 请求helpers ----

const post = (base, addr, envelope, headers = {}) =>
  fetch(`${base}/relay/${addr}`, {
    method: "POST",
    body: envelope,
    headers: { "content-type": "application/octet-stream", ...headers },
  });

const postJson = (base, addr, obj, headers = {}) =>
  fetch(`${base}/relay/${addr}`, {
    method: "POST",
    body: JSON.stringify(obj),
    headers: { "content-type": "application/json", ...headers },
  });

const get = (base, addr, since, headers = {}) =>
  fetch(`${base}/relay/${addr}?since=${since ?? 0}`, { headers });

const del = (base, addr, body, headers = {}) =>
  fetch(`${base}/relay/${addr}`, {
    method: "DELETE",
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

const auth = (token) => ({ Authorization: `Bearer ${token}` });

// ======================= 开放节点（无令牌） =======================

test("health 报告 relay_api=2 与 durable-objects 存储", async (ctx) => {
  const res = await fetch(`${ctx.open.base}/health`);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.status, "ok");
  assert.equal(data.relay_api, 2);
  assert.equal(data.storage, "durable-objects");
  assert.equal(data.storage_bound, true);
  assert.equal(data.node_token_set, false);
});

test("未知路径 → 404；非法信箱号 → 404", async (ctx) => {
  const { open } = ctx;
  assert.equal((await fetch(`${open.base}/nope`)).status, 404);
  for (const bad of ["XYZ", "a1b2c3d4e5f6a7b", "a1b2c3d4e5f6a7b8c"]) {
    const res = await post(open.base, bad, ARMOR);
    assert.equal(res.status, 404, bad);
  }
});

test("POST 裸 body 投递成功，返回 stored/ts/cursor", async (ctx) => {
  const res = await post(ctx.open.base, ADDR_A, ARMOR);
  assert.equal(res.status, 201);
  const data = await res.json();
  assert.match(data.stored, new RegExp(`^msg:${ADDR_A}:\\d{13}:[0-9a-f]{12}$`));
  assert.ok(Number.isFinite(data.ts));
  assert.ok(Number.isFinite(data.cursor));
});

test("POST JSON body（老客户端）仍可用", async (ctx) => {
  const res = await postJson(ctx.open.base, ADDR_A, { envelope: ARMOR });
  assert.equal(res.status, 201);
});

test("POST 非 armor 内容 → 400", async (ctx) => {
  assert.equal((await post(ctx.open.base, ADDR_A, "just plain text")).status, 400);
  assert.equal((await postJson(ctx.open.base, ADDR_A, { envelope: "nope" })).status, 400);
  assert.equal((await postJson(ctx.open.base, ADDR_A, {})).status, 400);
});

test("GET 只返回本信箱的消息", async (ctx) => {
  await post(ctx.open.base, ADDR_B, ARMOR);
  const a = await (await get(ctx.open.base, ADDR_A, 0)).json();
  const b = await (await get(ctx.open.base, ADDR_B, 0)).json();
  assert.ok(a.messages.every((m) => m.key.includes(ADDR_A)));
  assert.ok(b.messages.every((m) => m.key.includes(ADDR_B)));
  assert.ok(b.messages.length >= 1);
});

test("游标分页：since 之后严格有序、不重不漏", async (ctx) => {
  const addr = "00112233445566aa";
  for (let i = 0; i < 5; i++) await post(ctx.open.base, addr, ARMOR);
  const all = await (await get(ctx.open.base, addr, 0)).json();
  assert.equal(all.messages.length, 5);
  assert.equal(all.has_more, false);
  assert.equal(all.next_cursor, 5);

  const cursors = all.messages.map((m) => m.cursor);
  assert.deepEqual(cursors, [...cursors].sort((x, y) => x - y), "游标必须严格递增");
  assert.equal(new Set(cursors).size, 5, "游标不得重复");

  const tail = await (await get(ctx.open.base, addr, 3)).json();
  assert.equal(tail.messages.length, 2, "since=3 之后应只剩 2 条");
  assert.equal(tail.messages[0].cursor, 4);
});

test("同一毫秒内到达的多条消息不会互相吞掉（游标而非时间戳做水位）", async (ctx) => {
  const addr = "00112233445566bb";
  const posts = await Promise.all(Array.from({ length: 12 }, () => post(ctx.open.base, addr, ARMOR)));
  const bodies = await Promise.all(posts.map((r) => r.json()));
  assert.ok(bodies.every((b) => b.cursor > 0));

  const all = await (await get(ctx.open.base, addr, 0)).json();
  assert.equal(all.messages.length, 12, "12 条必须一条不少");
  assert.equal(new Set(all.messages.map((m) => m.key)).size, 12, "key 必须互不相同");
  assert.equal(new Set(all.messages.map((m) => m.cursor)).size, 12, "cursor 必须互不相同");

  // 时间戳可能重复，但游标必须能一个不漏地走完
  const seen = new Set();
  let cursor = 0;
  for (;;) {
    const page = await (await get(ctx.open.base, addr, cursor)).json();
    for (const m of page.messages) seen.add(m.cursor);
    cursor = page.next_cursor;
    if (!page.has_more) break;
  }
  assert.equal(seen.size, 12);
});

test("DELETE 按 key 精确删除，只删列出的那些", async (ctx) => {
  const addr = "00112233445566cc";
  const a = await (await post(ctx.open.base, addr, ARMOR)).json();
  const b = await (await post(ctx.open.base, addr, ARMOR)).json();
  const c = await (await post(ctx.open.base, addr, ARMOR)).json();

  const res = await del(ctx.open.base, addr, { keys: [a.stored, c.stored] });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.deleted, 2);

  const left = await (await get(ctx.open.base, addr, 0)).json();
  assert.equal(left.messages.length, 1);
  assert.equal(left.messages[0].key, b.stored);
});

test("DELETE 不存在的 key → deleted=0（不是 1）", async (ctx) => {
  const res = await del(ctx.open.base, ADDR_A, { keys: ["msg:a1b2c3d4e5f6a7b8:0000000000000:ffffffffffff"] });
  assert.equal((await res.json()).deleted, 0);
});

test("DELETE 兼容老的 ?before= 时间水位", async (ctx) => {
  const addr = "00112233445566dd";
  const m = await (await post(ctx.open.base, addr, ARMOR)).json();
  await post(ctx.open.base, addr, ARMOR);
  const res = await fetch(`${ctx.open.base}/relay/${addr}?before=${m.ts}`, { method: "DELETE" });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.deleted, 1);
  const left = await (await get(ctx.open.base, addr, 0)).json();
  assert.equal(left.messages.length, 1);
});

test("DELETE 无参数且无 body → 不报错但删 0 条", async (ctx) => {
  const res = await del(ctx.open.base, ADDR_A, undefined);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).deleted, 0);
});

// ======================= 带节点令牌 =======================

test("配置节点令牌后：未带令牌 → 401，带正确令牌 → 放行", async (ctx) => {
  const { secure } = ctx;
  const res0 = await fetch(`${secure.base}/health`);
  assert.equal((await res0.json()).node_token_set, true);

  assert.equal((await get(secure.base, ADDR_A, 0)).status, 401);
  assert.equal((await get(secure.base, ADDR_A, 0, auth("wrong"))).status, 401);
  assert.equal((await get(secure.base, ADDR_A, 0, auth("s3cret"))).status, 200);
  assert.equal((await post(secure.base, ADDR_A, ARMOR, auth("s3cret"))).status, 201);
  assert.equal((await post(secure.base, ADDR_A, ARMOR)).status, 401);
});

test("信箱密钥：签发后只通行这一个信箱", async (ctx) => {
  const { secure } = ctx;
  const issue = await fetch(`${secure.base}/relay/${ADDR_A}/token`, {
    method: "POST",
    headers: auth("s3cret"),
  });
  assert.equal(issue.status, 200);
  const { token } = await issue.json();
  assert.ok(typeof token === "string" && token.length >= 16);

  // 本信箱密钥可通行本信箱
  assert.equal((await get(secure.base, ADDR_A, 0, auth(token))).status, 200);
  // 但不能通行另一个信箱
  assert.equal((await get(secure.base, ADDR_B, 0, auth(token))).status, 401);
  // 节点令牌仍然通行一切
  assert.equal((await get(secure.base, ADDR_B, 0, auth("s3cret"))).status, 200);
});

test("信箱密钥可吊销，吊销后立即失效", async (ctx) => {
  const { secure } = ctx;
  const issue = await fetch(`${secure.base}/relay/${ADDR_B}/token`, {
    method: "POST",
    headers: auth("s3cret"),
  });
  const { token } = await issue.json();
  assert.equal((await get(secure.base, ADDR_B, 0, auth(token))).status, 200);

  const revoke = await fetch(`${secure.base}/relay/${ADDR_B}/token`, {
    method: "DELETE",
    headers: auth("s3cret"),
  });
  assert.equal(revoke.status, 200);
  assert.equal((await get(secure.base, ADDR_B, 0, auth(token))).status, 401);
  // 吊销后仍可用节点令牌访问
  assert.equal((await get(secure.base, ADDR_B, 0, auth("s3cret"))).status, 200);
});

test("信箱密钥管理需要节点令牌；未配节点令牌时禁用", async (ctx) => {
  // 有节点令牌但令牌不对
  const res = await fetch(`${ctx.secure.base}/relay/${ADDR_A}/token`, {
    method: "POST",
    headers: auth("wrong"),
  });
  assert.equal(res.status, 401);

  // 开放节点上没有 RELAY_TOKEN → 禁止管理（否则任何人都能给别人的信箱改密钥）
  const res2 = await fetch(`${ctx.open.base}/relay/${ADDR_A}/token`, { method: "POST" });
  assert.equal(res2.status, 403);
});

// ======================= runner =======================

// 无论怎么退出，都要把 wrangler/workerd 整组收干净，别留孤儿占端口。
function cleanup() {
  for (const child of running) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      try {
        child.kill("SIGKILL");
      } catch {
        /* 已退出 */
      }
    }
  }
}
process.on("exit", cleanup);
for (const sig of ["SIGINT", "SIGTERM"]) {
  process.on(sig, () => {
    cleanup();
    process.exit(1);
  });
}

const open = await startServer(await freePort());
const secure = await startServer(await freePort(), { nodeToken: "s3cret" });
const ctx = { open, secure };

let failed = 0;
for (const [name, fn] of tests) {
  try {
    await fn(ctx);
    console.log(`  ok  ${name}`);
  } catch (err) {
    failed++;
    console.error(`FAIL  ${name}\n      ${err.message}`);
  }
}

open.stop();
secure.stop();

console.log(failed ? `\n${failed} test(s) FAILED` : `\nall ${tests.length} tests passed`);
process.exit(failed ? 1 : 0);
