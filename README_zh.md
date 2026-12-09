# WindHears

[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-8A2BE2?style=flat-square)](LICENSE)
[![Encryption](https://img.shields.io/badge/e2ee-GPG-8A2BE2?style=flat-square)](https://www.gnupg.org/)
[![Relay](https://img.shields.io/badge/relay-Cloudflare%20Workers-F6821F?style=flat-square&logo=cloudflare&logoColor=white)](https://workers.cloudflare.com/)

终端里的端到端加密聊天。中继只见过密文。

[English](README.md) | [简体中文](README_zh.md)

## 这是什么

WindHears 是一个终端聊天客户端，消息在离开你的机器之前就已经加密完毕。
一条消息是一个 GPG 信封：用收件人公钥加密，用发件人私钥签名。
中继是一个 Cloudflare Worker，把密文存进 Durable Object，自己不持有任何私钥。
中继即使被完全控制，攻击者能拿到的也只是谁在什么时候和谁联系，而拿不到内容。

其余的东西都留在你自己的机器上。私钥放在独立的 GnuPG home 里，聊天记录存在 SQLCipher 加密库里，你唯一需要部署的是一个 Worker。

## 安装

需要 Python 3.10 或更新版本、GnuPG 2.1 或更新版本；如果要收发消息，还需要一个部署好的中继 Worker。

```bash
git clone https://github.com/ccjjfdyqlhy/WindHears.git
cd WindHears
pip install -e .
```

可选的额外功能：

```bash
pip install -e ".[images]"   # 在 Kitty、iTerm2、WezTerm 里内联显示图片
pip install -e ".[keyring]"  # 把本地口令存进系统钥匙串
```

## 部署中继

```bash
cd worker
npm install
npx wrangler deploy
npx wrangler secret put RELAY_TOKEN
```

最后一条命令会让你自己填一个令牌。保管好它：任何拿到它的人都能读写和删除这个 Worker 上的所有信箱。

## 快速开始

```bash
windhears
```

第一次启动会引导你创建身份：起一个昵称，设一个本地口令，填入中继 URL。
GPG 密钥对就在这一步于你的机器上生成。

之后：

1. 按 `Ctrl+,` 打开设置，导出名片，把 `.whcard` 文件通过任意渠道发给朋友。
2. 导入对方回传的名片。签名验证通过后才会加入联系人。
3. 在左侧选中联系人，在底部输入框打字，用 `Ctrl+Enter` 发送。

### 快捷键

| 按键 | 作用 |
|---|---|
| `Ctrl+Enter` | 发送，这是模式 A，默认模式 |
| `Enter` | 模式 A 里换行，模式 B 里发送 |
| `Ctrl+S` | 立即同步 |
| `Ctrl+O` | 发送图片，png 或 jpg，最大约 763 KiB |
| `Ctrl+,` | 设置页 |
| `Esc` | 关闭对话框 |
| `Ctrl+Q` | 退出 |

大多数终端分不清 `Ctrl+Enter` 和 `Enter`。
如果你的终端也不行，在设置里把发送偏好切到模式 B，那时 `Enter` 发送、`Ctrl+Enter` 换行。

## 工作原理

```text
你的终端                    中继（Worker + DO + SQLite）            对方终端
+----------------+  密文      +---------------------------+  密文      +----------------+
| GPG 信封       | ---------> | 只存 armored 密文         | ---------> | GPG 信封       |
| SQLCipher 库   | <--------- | 只删你确认读过的          | <--------- | SQLCipher 库   |
+----------------+            +---------------------------+            +----------------+
        ^                                                                 ^
        |                                                                 |
        +--------- 通过任何你信得过的渠道交换身份 ------------------------+
```

中继是一个盲信箱，和 Nostr、ActivityPub 用的是同一套模型。
每个信箱是一个 Durable Object，配一份自己的 SQLite，所以写入立刻可见，也没有每天的写入额度上限。

## 中继 API

中继实现的是 `relay_api` 2。所有端点只处理 armored 密文，别的什么都不碰。

| 端点 | 作用 |
|---|---|
| `POST /relay/{addr}` | body 就是 armored 密文，返回存下的 key 和游标 |
| `GET /relay/{addr}?since={游标}` | 读取游标之后的消息，返回 `next_cursor` |
| `DELETE /relay/{addr}` | body 是 `{"keys": [...]}`，精确删除列出的那些消息 |
| `POST /relay/{addr}/token` | 签发信箱密钥，需要节点令牌 |
| `DELETE /relay/{addr}/token` | 吊销信箱密钥，需要节点令牌 |
| `GET /health` | 报告协议版本和容量上限 |

游标是单调递增的数字而不是时间戳，所以同一毫秒到达的两条消息不会互相吞掉。

## 两种部署形态

| | 共享中继 | 个人节点 |
|---|---|---|
| 谁部署 Worker | 一个人部署，大家共用 | 每人部署自己的 |
| 联系人需要什么 | 节点令牌 | 那个信箱的信箱密钥 |
| 适合 | 小圈子，配置省事 | 数据自己掌握，没有单点故障 |

同一个客户端两种都能用。
它会为每个收件人选对令牌，而且不会把你的节点令牌发给第三方地址。

## 安全模型

这套设计能挡住什么：

- 被完全控制或攻破的中继。它手里只有密文、信箱地址和时间戳。
- 传输途中被篡改。每条消息都带发件人密钥的签名。
- 名片被篡改。`.whcard` 是签过名的 JSON 文档，改任何一个字段签名都会失效。
- 数据库文件被拷走。没有本地口令，SQLCipher 数据库打不开。
- 本机被翻。私钥放在独立的 GnuPG home 里，和系统钥匙串分开。

它挡不住什么：

- 元数据。中继看得到谁有信箱、什么时候来了消息、有多大。
- 端点被攻破。没有前向保密，长期私钥一旦泄露，全部历史都能解开。
- 对方是不是他自称的那个人。名片只能证明没被改过，不能证明身份，第一次交换请当面或语音核对指纹。

## 开发

```bash
pip install -e ".[dev]"
python -m pytest tests/python -q
node tests/worker/test_worker.mjs
node tests/worker/test_integration.mjs
```

集成测试会自己起一个 `wrangler dev --local`，跑在真实的 workerd、真实的 Durable Object 和 SQLite 上，不需要 Cloudflare 账号。

## 许可

MIT
