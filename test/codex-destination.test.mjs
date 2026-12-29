/**
 * Where a Codex request goes: ChatGPT for a ChatGPT login, the OpenAI API for
 * an API key. What counts is the login that is really sent, not the one the
 * agent was started with. The real names lead to a stand-in here, inside a
 * network of its own that reaches nothing else.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { inside, runInside } from "./own-network.mjs";
import { VERSIONS, composed, skip, world } from "./two-versions.mjs";

const API = "POST https://api.openai.com/v1/responses", CHATGPT = "POST https://chatgpt.com/backend-api/codex/responses";
const NAMES = ["api.openai.com", "chatgpt.com"], PLACEHOLDER = { Authorization: "Bearer nx_proxy_placeholder_acc_1", "ChatGPT-Account-ID": "" };
const key = (secret = "sk-of-the-account") => ({ ...composed("acc_1", { Authorization: `Bearer ${secret}` }), headersUnset: ["ChatGPT-Account-ID"] });
const chatgpt = { ...composed("acc_1", { Authorization: "Bearer eyJ-of-the-account", "ChatGPT-Account-ID": "org_1" }), upstreamOverride: "https://chatgpt.com/backend-api/codex" };

/** `javascript` stands where that version sends it elsewhere. */
const SCENES = {
  "an attached API key, started with a placeholder": { decisions: [key()], sent: [[API, "Bearer sk-of-the-account"]], javascript: [CHATGPT] },
  "an attached API key, while the agent has a ChatGPT login of its own": { headers: { Authorization: "Bearer eyJ-of-the-agent", "ChatGPT-Account-ID": "org_agent" }, decisions: [key()],
    sent: [[API, "Bearer sk-of-the-account"]], javascript: [CHATGPT] },
  "an attached ChatGPT login, started with a placeholder": { decisions: [chatgpt], sent: [[CHATGPT, "Bearer eyJ-of-the-account"]] },
  "an attached ChatGPT login without an address, while the agent has a key of its own": { headers: { Authorization: "Bearer sk-of-the-agent" },
    decisions: [composed("acc_1", { Authorization: "Bearer eyJ-of-the-account" })], sent: [[CHATGPT, "Bearer eyJ-of-the-account"]], javascript: [API] },
  "an address a person has set": { decisions: [{ ...key(), upstreamOverride: "https://chatgpt.com/own/place" }], sent: [["POST https://chatgpt.com/own/place/responses", "Bearer sk-of-the-account"]] },
  "the agent's own ChatGPT login": { headers: { Authorization: "Bearer eyJ-of-the-agent" }, decisions: [composed()], sent: [[CHATGPT, "Bearer eyJ-of-the-agent"]] },
  "the agent's own API key": { headers: { Authorization: "Bearer sk-of-the-agent" }, decisions: [composed()], sent: [[API, "Bearer sk-of-the-agent"]] },
  "a login that is renewed as another kind": { status: 401, decisions: [chatgpt, key()], sent: [[CHATGPT, "Bearer eyJ-of-the-account"], [API, "Bearer sk-of-the-account"]], javascript: [CHATGPT, CHATGPT] },
};

if (inside) {
  for (const [name, scene] of Object.entries(SCENES)) test(name, async t => {
    for (const version of VERSIONS) {
      const w = await world(t, version, { harness: "codex", tls: { names: NAMES },
        origins: { "anthropic.messages": { origin: "https://api.anthropic.com", basePath: "" }, "openai.responses": { origin: "https://api.openai.com", basePath: "/v1" } } });
      w.decide = () => ({ result: scene.decisions[0] }); await w.use();
      w.decide = question => ({ result: scene.decisions[question.forceRefreshAfter401 ? 1 : 0] });
      w.provider = (_req, res) => { if (scene.status && w.seen.length === 1) res.writeHead(scene.status); res.end("{}"); };
      assert.equal((await w.send("{}", { headers: scene.headers ?? PLACEHOLDER })).status, 200);
      const sent = w.seen.map(({ line, host, headers }) => [line.replace(" ", ` https://${host}`), headers.find(header => /^authorization:/i.test(header)).replace(/^[^:]+: /, "")]);
      t.diagnostic(`${version}: ${sent.map(([where]) => where).join(", then ")}`);
      if (version === "program") assert.deepEqual(sent, scene.sent);
      else assert.deepEqual(sent.map(([where]) => where), scene.javascript ?? scene.sent.map(([where]) => where));
      await w.end();
    }
  });
} else {
  test("a Codex request goes where its login belongs", { skip }, t => {
    const inner = runInside(fileURLToPath(import.meta.url), [...NAMES, "api.anthropic.com"]);
    for (const line of inner.stdout.split("\n")) if (/^(not ok|ok|# (javascript|program|pass|fail))|expected|actual|https:/.test(line)) t.diagnostic(line);
    assert.equal(inner.status, 0, inner.stderr);
    assert.match(inner.stdout, new RegExp(`^# pass ${Object.keys(SCENES).length}$`, "m"));
  });
}
