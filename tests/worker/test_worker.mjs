/**
 * Worker 路由层快测：用桩 DO 绑定驱动 fetch handler，
 * 只验证「路由分发 + 参数校验 + 绑定缺失处理」这一层。
 * DO 内部逻辑（SQL、游标、认证）由 test_integration.mjs 在真实 workerd 上覆盖。
 *
 * 运行：node tests/worker/test_worker.mjs
 */
import { strict as assert } from "node:assert";
import worker from "../../worker/src/index.js";

/** 桩：记录被路由到哪个信箱、转发什么请求。 */
function makeEnv({ bound = true, nodeToken } = {}) {
  const calls = [];
  const env = {
    calls,
    INBOX: bound
      ? {
          idFromName(name) {
            return { name, toString: () => `do:${name}` };
          },
          get(id) {
            return {
              async fetch(request) {
                calls.push({ name: id.name, method: request.method, url: request.url });
                return new Response(JSON.stringify({ ok: true, inbox: id.name }), {
                  status: 200,
                  headers: { "content-type": "application/json" },
                });
              },
            };
          },
        }
      : undefined,
  };
  if (nodeToken !== undefined) env.RELAY_TOKEN = nodeToken;
  return env;
}

const req = (method, path, { body, headers, token } = {}) =>
  new Request(`https://relay.test${path}`, {
    method,
    body: body === undefined ? undefined : typeof body === "string" ? body : JSON.stringify(body),
    headers: {
      ...(body !== undefined && typeof body !== "string" ? { "content-type": "application/json" } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
  });

const tests = [];
const test = (name, fn) => tests.push([name, fn]);

test("health 报告 relay_api=2 / durable-objects / 绑定状态", async () => {
  const res = await worker.fetch(req("GET", "/health"), makeEnv());
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.status, "ok");
  assert.equal(data.service, "windhears-relay");
  assert.equal(data.relay_api, 2);
  assert.equal(data.storage, "durable-objects");
  assert.equal(data.storage_bound, true);
  assert.equal(data.node_token_set, false);
});

test("health 不依赖 DO 绑定，且不泄露令牌内容", async () => {
  const env = makeEnv({ bound: false, nodeToken: "s3cret" });
  const res = await worker.fetch(req("GET", "/health"), env);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.storage_bound, false);
  assert.equal(data.node_token_set, true);
  assert.equal(JSON.stringify(data).includes("s3cret"), false);
});

test("未知路径 → 404", async () => {
  const env = makeEnv();
  assert.equal((await worker.fetch(req("GET", "/nope"), env)).status, 404);
  assert.equal((await worker.fetch(req("POST", "/relay"), env)).status, 404);
});

test("非法信箱号 → 404，且不路由到 DO", async () => {
  const env = makeEnv();
  for (const bad of ["XYZ", "a1b2c3d4e5f6a7b", "a1b2c3d4e5f6a7b8c", "a1b2c3d4e5f6a7b"]) {
    const res = await worker.fetch(req("POST", `/relay/${bad}`, { body: "x" }), env);
    assert.equal(res.status, 404, bad);
  }
  assert.equal(env.calls.length, 0, "非法地址不应触达 DO");
});

test("信箱号大小写归一化后路由到同一个信箱", async () => {
  const env = makeEnv();
  await worker.fetch(req("POST", "/relay/A1B2C3D4E5F6A7B8", { body: "x" }), env);
  await worker.fetch(req("POST", "/relay/a1b2c3d4e5f6a7b8", { body: "x" }), env);
  assert.deepEqual(env.calls.map((c) => c.name), ["a1b2c3d4e5f6a7b8", "a1b2c3d4e5f6a7b8"]);
});

test("DO 绑定缺失 → 503", async () => {
  const env = makeEnv({ bound: false });
  const res = await worker.fetch(req("GET", "/relay/a1b2c3d4e5f6a7b8?since=0"), env);
  assert.equal(res.status, 503);
  assert.match((await res.json()).error, /Durable Object binding/);
});

test("/relay/{addr} 与 /relay/{addr}/token 都路由到对应信箱", async () => {
  const env = makeEnv();
  await worker.fetch(req("POST", "/relay/a1b2c3d4e5f6a7b8", { body: "x" }), env);
  await worker.fetch(req("POST", "/relay/a1b2c3d4e5f6a7b8/token", { body: "x" }), env);
  assert.deepEqual(env.calls.map((c) => c.name), ["a1b2c3d4e5f6a7b8", "a1b2c3d4e5f6a7b8"]);
  assert.equal(env.calls[1].method, "POST");
});

let failed = 0;
for (const [name, fn] of tests) {
  try {
    await fn();
    console.log(`  ok  ${name}`);
  } catch (err) {
    failed++;
    console.error(`FAIL  ${name}\n      ${err.message}`);
  }
}
console.log(failed ? `\n${failed} test(s) FAILED` : `\nall ${tests.length} tests passed`);
process.exit(failed ? 1 : 0);
