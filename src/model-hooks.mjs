import { createHash } from "node:crypto";
import zlib from "node:zlib";
import { ProxyControlError } from "./control-auth.mjs";

const sha256 = (text) => createHash("sha256").update(text, "utf8").digest("hex");

function normalizeContentEncoding(raw) {
  if (typeof raw !== "string") return "";
  return raw.trim().toLowerCase();
}

function decompressRequestBody(bodyBuffer, encoding) {
  if (!encoding || encoding === "identity") {
    return { ok: true, buffer: bodyBuffer };
  }
  try {
    if (encoding === "zstd" && typeof zlib.zstdDecompressSync === "function") {
      return { ok: true, buffer: zlib.zstdDecompressSync(bodyBuffer) };
    }
    if (encoding === "gzip" || encoding === "x-gzip") {
      return { ok: true, buffer: zlib.gunzipSync(bodyBuffer) };
    }
    if (encoding === "deflate") {
      return { ok: true, buffer: zlib.inflateSync(bodyBuffer) };
    }
    if (encoding === "br") {
      return { ok: true, buffer: zlib.brotliDecompressSync(bodyBuffer) };
    }
  } catch {
    return { ok: false, buffer: bodyBuffer };
  }
  return { ok: false, buffer: bodyBuffer };
}

function recompressRequestBody(plainBuffer, encoding) {
  if (!encoding || encoding === "identity") {
    return plainBuffer;
  }
  if (encoding === "zstd" && typeof zlib.zstdCompressSync === "function") {
    return zlib.zstdCompressSync(plainBuffer);
  }
  if (encoding === "gzip" || encoding === "x-gzip") {
    return zlib.gzipSync(plainBuffer);
  }
  if (encoding === "deflate") {
    return zlib.deflateSync(plainBuffer);
  }
  if (encoding === "br") {
    return zlib.brotliCompressSync(plainBuffer);
  }
  return plainBuffer;
}

/**
 * Extract editable text parts from a Claude Messages or OpenAI Responses JSON payload
 * WITHOUT touching tool_use, tool_result, function_call, function_call_output,
 * thinking/redacted_thinking blocks, signatures, or unknown vendor fields.
 */
function extractEditableTextParts(protocol, payload) {
  const parts = [];
  if (!payload || typeof payload !== "object") return parts;

  if (protocol === "anthropic.messages" && Array.isArray(payload.messages)) {
    for (let mi = 0; mi < payload.messages.length; mi++) {
      const msg = payload.messages[mi];
      if (!msg || typeof msg !== "object" || msg.role !== "user") continue;
      if (typeof msg.content === "string") {
        parts.push({
          partId: `messages[${mi}].content`,
          sha256: sha256(msg.content),
          text: msg.content,
          apply(newText) {
            msg.content = newText;
          },
        });
      } else if (Array.isArray(msg.content)) {
        for (let bi = 0; bi < msg.content.length; bi++) {
          const block = msg.content[bi];
          if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
            parts.push({
              partId: `messages[${mi}].content[${bi}].text`,
              sha256: sha256(block.text),
              text: block.text,
              apply(newText) {
                block.text = newText;
              },
            });
          }
        }
      }
    }
  } else if (protocol === "openai.responses" && Array.isArray(payload.input)) {
    for (let ii = 0; ii < payload.input.length; ii++) {
      const item = payload.input[ii];
      if (!item || typeof item !== "object" || item.role !== "user") continue;
      if (typeof item.content === "string") {
        parts.push({
          partId: `input[${ii}].content`,
          sha256: sha256(item.content),
          text: item.content,
          apply(newText) {
            item.content = newText;
          },
        });
      } else if (Array.isArray(item.content)) {
        for (let bi = 0; bi < item.content.length; bi++) {
          const block = item.content[bi];
          if (
            block &&
            typeof block === "object" &&
            (block.type === "input_text" || block.type === "text") &&
            typeof block.text === "string"
          ) {
            parts.push({
              partId: `input[${ii}].content[${bi}].text`,
              sha256: sha256(block.text),
              text: block.text,
              apply(newText) {
                block.text = newText;
              },
            });
          }
        }
      }
    }
  } else if (protocol === "google.cloudcode") {
    const container =
      payload.request && typeof payload.request === "object" && !Array.isArray(payload.request)
        ? payload.request
        : payload;
    const prefix = container === payload.request ? "request.contents" : "contents";
    if (Array.isArray(container.contents)) {
      for (let ci = 0; ci < container.contents.length; ci++) {
        const content = container.contents[ci];
        if (!content || typeof content !== "object" || content.role !== "user" || !Array.isArray(content.parts)) continue;
        for (let pi = 0; pi < content.parts.length; pi++) {
          const part = content.parts[pi];
          if (
            part &&
            typeof part === "object" &&
            typeof part.text === "string" &&
            !part.thought &&
            !part.functionCall &&
            !part.functionResponse
          ) {
            parts.push({
              partId: `${prefix}[${ci}].parts[${pi}].text`,
              sha256: sha256(part.text),
              text: part.text,
              apply(newText) {
                part.text = newText;
              },
            });
          }
        }
      }
    }
  } else if (protocol === "openai.chat") {
    if (Array.isArray(payload.messages)) {
      for (let mi = 0; mi < payload.messages.length; mi++) {
        const msg = payload.messages[mi];
        if (!msg || typeof msg !== "object" || msg.role !== "user") continue;
        if (typeof msg.content === "string") {
          parts.push({
            partId: `messages[${mi}].content`,
            sha256: sha256(msg.content),
            text: msg.content,
            apply(newText) {
              msg.content = newText;
            },
          });
        } else if (Array.isArray(msg.content)) {
          for (let bi = 0; bi < msg.content.length; bi++) {
            const block = msg.content[bi];
            if (block && typeof block === "object" && block.type === "text" && typeof block.text === "string") {
              parts.push({
                partId: `messages[${mi}].content[${bi}].text`,
                sha256: sha256(block.text),
                text: block.text,
                apply(newText) {
                  block.text = newText;
                },
              });
            }
          }
        }
      }
    } else if (Array.isArray(payload.input)) {
      for (let ii = 0; ii < payload.input.length; ii++) {
        const item = payload.input[ii];
        if (!item || typeof item !== "object" || item.role !== "user") continue;
        if (typeof item.content === "string") {
          parts.push({
            partId: `input[${ii}].content`,
            sha256: sha256(item.content),
            text: item.content,
            apply(newText) {
              item.content = newText;
            },
          });
        } else if (Array.isArray(item.content)) {
          for (let bi = 0; bi < item.content.length; bi++) {
            const block = item.content[bi];
            if (
              block &&
              typeof block === "object" &&
              (block.type === "input_text" || block.type === "text") &&
              typeof block.text === "string"
            ) {
              parts.push({
                partId: `input[${ii}].content[${bi}].text`,
                sha256: sha256(block.text),
                text: block.text,
                apply(newText) {
                  block.text = newText;
                },
              });
            }
          }
        }
      }
    }
  }
  return parts;
}

/**
 * Attach passive turn-boundary / standing context into the outgoing model request WITHOUT
 * touching `system`, `systemInstruction`, `instructions`, or `developer` messages, and WITHOUT
 * re-ordering, merging, or altering any existing blocks:
 * - Claude (`anthropic.messages`): adds a `<system-reminder>` text block in `messages[firstUser].content`
 *   right alongside Claude Code's native `CLAUDE.md` `<system-reminder>` blocks.
 * - Codex (`openai.responses`): adds a separate `role: "user"` message item in `input` right after
 *   leading `system`/`developer` items (alongside Codex's native `AGENTS.md` `role: "user"` item).
 * - agy (`google.cloudcode`): adds a separate `<RULE[nexus:standing-instructions]>` part at the
 *   front of `contents[firstUser].parts` (never touching `systemInstruction`).
 * - OpenAI Chat (`openai.chat`): inserts a separate `role: "user"` message before the first user
 *   message (never touching `system` or `developer`).
 */
function appendTurnContext(protocol, payload, text) {
  if (protocol === "anthropic.messages") {
    if (!Array.isArray(payload.messages)) return false;
    const userMsg = payload.messages.find((m) => m && typeof m === "object" && m.role === "user");
    if (!userMsg) return false;
    const wrapped = text.trimStart().startsWith("<system-reminder>")
      ? text
      : `<system-reminder>\n${text}\n</system-reminder>`;
    if (Array.isArray(userMsg.content)) {
      let insertAt = 0;
      while (
        insertAt < userMsg.content.length
        && userMsg.content[insertAt]
        && typeof userMsg.content[insertAt] === "object"
        && userMsg.content[insertAt].type === "text"
        && typeof userMsg.content[insertAt].text === "string"
        && userMsg.content[insertAt].text.trimStart().startsWith("<system-reminder>")
      ) {
        insertAt += 1;
      }
      userMsg.content.splice(insertAt, 0, { type: "text", text: wrapped });
      return true;
    }
    if (typeof userMsg.content === "string") {
      userMsg.content = [
        { type: "text", text: wrapped },
        { type: "text", text: userMsg.content },
      ];
      return true;
    }
    return false;
  }
  if (protocol === "openai.responses") {
    if (!Array.isArray(payload.input)) return false;
    let insertAt = 0;
    while (
      insertAt < payload.input.length
      && payload.input[insertAt]
      && typeof payload.input[insertAt] === "object"
      && (payload.input[insertAt].role === "system" || payload.input[insertAt].role === "developer")
    ) {
      insertAt += 1;
    }
    payload.input.splice(insertAt, 0, {
      type: "message",
      role: "user",
      content: [{ type: "input_text", text }],
    });
    return true;
  }
  if (protocol === "google.cloudcode") {
    const container =
      payload.request && typeof payload.request === "object" && !Array.isArray(payload.request)
        ? payload.request
        : payload;
    if (!Array.isArray(container.contents)) return false;
    const userContent = container.contents.find(
      (c) => c && typeof c === "object" && (c.role === "user" || c.role === undefined) && Array.isArray(c.parts),
    );
    if (!userContent) return false;
    const wrapped = text.trimStart().startsWith("<RULE[")
      ? text
      : `<RULE[nexus:standing-instructions]>\n${text}\n</RULE[nexus:standing-instructions]>`;
    userContent.parts.unshift({ text: wrapped });
    return true;
  }
  if (protocol === "openai.chat") {
    if (Array.isArray(payload.messages)) {
      const firstUserIdx = payload.messages.findIndex(
        (m) => m && typeof m === "object" && m.role === "user",
      );
      if (firstUserIdx >= 0) {
        payload.messages.splice(firstUserIdx, 0, { role: "user", content: text });
        return true;
      }
      payload.messages.push({ role: "user", content: text });
      return true;
    }
    if (Array.isArray(payload.input)) {
      let insertAt = 0;
      while (
        insertAt < payload.input.length
        && payload.input[insertAt]
        && typeof payload.input[insertAt] === "object"
        && (payload.input[insertAt].role === "system" || payload.input[insertAt].role === "developer")
      ) {
        insertAt += 1;
      }
      payload.input.splice(insertAt, 0, {
        type: "message",
        role: "user",
        content: [{ type: "input_text", text }],
      });
      return true;
    }
    return false;
  }
  return false;
}

function formatStandingInstructionsBlock(si) {
  const raw = String(si.text ?? "").trim();
  if (!raw) return "";
  if (raw.includes("<!-- nexus:standing-instructions")) {
    return raw;
  }
  const attrs = [];
  if (typeof si.roleId === "string" && si.roleId.trim()) attrs.push(`role=${si.roleId.trim()}`);
  if (typeof si.projectId === "string" && si.projectId.trim()) attrs.push(`project=${si.projectId.trim()}`);
  if (typeof si.versionTag === "string" && si.versionTag.trim()) attrs.push(`version=${si.versionTag.trim()}`);
  if (typeof si.sha256 === "string" && si.sha256.trim()) attrs.push(`sha256=${si.sha256.trim().slice(0, 12)}`);
  const header = attrs.length > 0
    ? `<!-- nexus:standing-instructions ${attrs.join(" ")} -->`
    : "<!-- nexus:standing-instructions -->";
  return `${header}\n${raw}\n<!-- /nexus:standing-instructions -->`;
}

function collectSystemInstructionText(protocol, payload) {
  const chunks = [];
  if (protocol === "anthropic.messages") {
    if (typeof payload.system === "string") chunks.push(payload.system);
    else if (Array.isArray(payload.system)) {
      for (const b of payload.system) {
        if (b && typeof b === "object" && typeof b.text === "string") chunks.push(b.text);
      }
    }
  } else if (protocol === "openai.responses") {
    if (typeof payload.instructions === "string") chunks.push(payload.instructions);
    if (Array.isArray(payload.input)) {
      for (const item of payload.input) {
        if (!item || typeof item !== "object" || (item.role !== "system" && item.role !== "developer")) continue;
        if (typeof item.content === "string") chunks.push(item.content);
        else if (Array.isArray(item.content)) {
          for (const b of item.content) {
            if (b && typeof b === "object" && typeof b.text === "string") chunks.push(b.text);
          }
        }
      }
    }
  } else if (protocol === "google.cloudcode") {
    const container =
      payload.request && typeof payload.request === "object" && !Array.isArray(payload.request)
        ? payload.request
        : payload;
    const parts = container.systemInstruction?.parts;
    if (Array.isArray(parts)) {
      for (const p of parts) {
        if (p && typeof p === "object" && typeof p.text === "string") chunks.push(p.text);
      }
    }
  } else if (protocol === "openai.chat") {
    if (typeof payload.instructions === "string") chunks.push(payload.instructions);
    if (Array.isArray(payload.messages)) {
      for (const m of payload.messages) {
        if (!m || typeof m !== "object" || (m.role !== "system" && m.role !== "developer")) continue;
        if (typeof m.content === "string") chunks.push(m.content);
        else if (Array.isArray(m.content)) {
          for (const b of m.content) {
            if (b && typeof b === "object" && typeof b.text === "string") chunks.push(b.text);
          }
        }
      }
    }
  }
  return chunks.join("\n");
}

/**
 * Filter Claude Code internal helper/compaction side-calls (e.g. Haiku title/classifier
 * calls with small max_tokens, or `/compact` summarization prompts) so standing team
 * rules are injected only into main agent turns.
 */
function isClaudeHelperOrCompactSideCall(protocol, payload) {
  if (protocol !== "anthropic.messages") return false;
  const model = typeof payload.model === "string" ? payload.model.toLowerCase() : "";
  const maxTokens = typeof payload.max_tokens === "number" ? payload.max_tokens : null;
  if (model.includes("haiku") && maxTokens !== null && maxTokens <= 512) {
    return true;
  }
  const sysText = collectSystemInstructionText(protocol, payload).toLowerCase();
  if (
    sysText.includes("tasked with summarizing")
    || sysText.includes("create a detailed summary of the conversation")
    || sysText.includes("summarize the conversation so far")
  ) {
    return true;
  }
  return false;
}

function collectUserContextText(protocol, payload) {
  const chunks = [];
  if (protocol === "anthropic.messages" && Array.isArray(payload.messages)) {
    const firstUser = payload.messages.find((m) => m && typeof m === "object" && m.role === "user");
    if (firstUser) {
      if (typeof firstUser.content === "string") chunks.push(firstUser.content);
      else if (Array.isArray(firstUser.content)) {
        for (const b of firstUser.content) {
          if (b && typeof b === "object" && typeof b.text === "string") chunks.push(b.text);
        }
      }
    }
  } else if (protocol === "openai.responses" && Array.isArray(payload.input)) {
    for (const item of payload.input) {
      if (!item || typeof item !== "object" || item.role !== "user") continue;
      if (typeof item.content === "string") chunks.push(item.content);
      else if (Array.isArray(item.content)) {
        for (const b of item.content) {
          if (b && typeof b === "object" && typeof b.text === "string") chunks.push(b.text);
        }
      }
    }
  } else if (protocol === "google.cloudcode") {
    const container =
      payload.request && typeof payload.request === "object" && !Array.isArray(payload.request)
        ? payload.request
        : payload;
    if (Array.isArray(container.contents)) {
      const firstUser = container.contents.find((c) => c && typeof c === "object" && (c.role === "user" || c.role === undefined));
      if (firstUser && Array.isArray(firstUser.parts)) {
        for (const p of firstUser.parts) {
          if (p && typeof p === "object" && typeof p.text === "string") chunks.push(p.text);
        }
      }
    }
  } else if (protocol === "openai.chat" && Array.isArray(payload.messages)) {
    for (const m of payload.messages) {
      if (!m || typeof m !== "object" || m.role !== "user") continue;
      if (typeof m.content === "string") chunks.push(m.content);
      else if (Array.isArray(m.content)) {
        for (const b of m.content) {
          if (b && typeof b === "object" && typeof b.text === "string") chunks.push(b.text);
        }
      }
    }
  }
  return chunks.join("\n");
}

function payloadAlreadyHasStandingInstructions(protocol, payload, standing) {
  const existingSys = collectSystemInstructionText(protocol, payload);
  const existingUser = collectUserContextText(protocol, payload);
  const combined = `${existingSys}\n${existingUser}`;
  if (!combined.trim()) return false;
  if (standing.block && combined.includes(standing.block)) return true;
  if (standing.rawText && combined.includes(standing.rawText)) return true;
  return false;
}

async function runWithTimeout(fn, timeoutMs) {
  let timer;
  try {
    return await Promise.race([
      Promise.resolve().then(fn),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(new ProxyControlError("proxy_unavailable")), timeoutMs);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/**
 * Model request text-edit & authoritative turn-boundary injection engine.
 * - Never receives auth headers, route tokens, or credentials.
 * - Preserves tool calls/results, opaque thinking/signatures, and unknown vendor fields.
 * - Enforces idempotent `editId` per `{ bindingId, turnId }` so retries never double-inject.
 * - Required hook errors/timeouts fail closed (`proxy_unavailable`).
 */
export function createModelHookEngine({ maxClock = () => Date.now(), enableMutations = false } = {}) {
  const hooks = [];
  const activeTurns = new Map(); // bindingId -> { runtimeId, incarnation, turnId, phase }
  const pendingInjections = new Map(); // editId -> injection
  const appliedReceipts = new Map(); // `${bindingId}\0${turnId}\0${editId}` -> receipt

  return Object.freeze({
    // Standing-instructions proxy injection is removed; control-plane calls remain accepted
    // as no-ops for wire compatibility while keeping proxy traffic observe-only by default.
    setStandingInstructions(bindingId, _standingInstructions) {
      if (!bindingId || typeof bindingId !== "string") {
        throw new ProxyControlError("proxy_protocol_invalid");
      }
    },

    clearStandingInstructions(_bindingId) {},

    setTurnBoundary({ bindingId, runtimeId, incarnation, turnId, phase }) {
      if (!bindingId || !runtimeId || !turnId || (phase !== "start" && phase !== "end")) {
        throw new ProxyControlError("proxy_protocol_invalid");
      }
      if (phase === "start") {
        activeTurns.set(bindingId, Object.freeze({ bindingId, runtimeId, incarnation, turnId, phase }));
      } else {
        const cur = activeTurns.get(bindingId);
        if (cur && cur.turnId === turnId) {
          activeTurns.delete(bindingId);
        }
      }
    },

    registerBeforeRequestHook({ hookId, timeoutMs = 1000, required = true, handler }) {
      if (!hookId || typeof handler !== "function" || !Number.isSafeInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 10_000) {
        throw new ProxyControlError("proxy_protocol_invalid");
      }
      hooks.push({ hookId, timeoutMs, required: Boolean(required), handler });
    },

    queueTurnBoundaryInjection({ editId, bindingId, turnId, content, scope = "turn", expiresAtMs }) {
      if (!editId || !bindingId || !turnId || typeof content !== "string" || !content || (scope !== "turn" && scope !== "once")) {
        throw new ProxyControlError("proxy_protocol_invalid");
      }
      pendingInjections.set(editId, {
        editId,
        bindingId,
        turnId,
        content,
        scope,
        expiresAtMs: Number.isFinite(expiresAtMs) ? expiresAtMs : maxClock() + 60_000,
      });
    },

    getEditReceipt({ bindingId, turnId, editId }) {
      return appliedReceipts.get(`${bindingId}\0${turnId}\0${editId}`) ?? null;
    },

    async transformBeforeRequest({ protocol, binding, bodyBuffer, contentEncoding = "" }) {
      // Observe-only by default: when mutations are disabled (production default), forward
      // raw bytes completely unchanged without parsing or decompressing.
      if (!enableMutations) {
        return { bodyBuffer, appliedEditIds: [] };
      }
      const hasHooks = hooks.length > 0;
      const activeTurn = activeTurns.get(binding.bindingId) ?? null;
      const matchingInjections = [];
      const now = maxClock();
      if (activeTurn && activeTurn.runtimeId === binding.runtimeId && activeTurn.incarnation === binding.incarnation) {
        for (const inj of pendingInjections.values()) {
          if (inj.bindingId !== binding.bindingId || inj.turnId !== activeTurn.turnId) continue;
          if (inj.expiresAtMs < now) {
            appliedReceipts.set(`${inj.bindingId}\0${inj.turnId}\0${inj.editId}`, Object.freeze({
              editId: inj.editId,
              state: "refused",
              reason: "expired",
            }));
            pendingInjections.delete(inj.editId);
            continue;
          }
          matchingInjections.push(inj);
        }
      }

      if (!hasHooks && matchingInjections.length === 0) {
        return { bodyBuffer, appliedEditIds: [] };
      }

      const encoding = normalizeContentEncoding(contentEncoding);
      const decompressed = decompressRequestBody(bodyBuffer, encoding);
      if (!decompressed.ok) {
        // Unsupported or unparseable compressed body: pass compressed bytes through untouched.
        return { bodyBuffer, appliedEditIds: [] };
      }

      let payload;
      try {
        payload = JSON.parse(decompressed.buffer.toString("utf8"));
      } catch {
        if (encoding && encoding !== "identity") {
          return { bodyBuffer, appliedEditIds: [] };
        }
        throw new ProxyControlError("proxy_protocol_invalid");
      }
      if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
        throw new ProxyControlError("proxy_protocol_invalid");
      }

      let mutated = false;
      const appliedEditIds = [];

      // 0. Run registered `model.beforeRequest` hooks over original editable user text parts
      //    BEFORE inserting standing/turn-boundary context blocks (so hooks only see user text
      //    and never collide with injected context part indices).
      for (const hook of hooks) {
        const editableParts = extractEditableTextParts(protocol, payload);
        const readonlyParts = editableParts.map((p) => Object.freeze({
          partId: p.partId,
          sha256: p.sha256,
          editable: true,
          content: Object.freeze({ kind: "text", text: p.text }),
        }));
        let result;
        try {
          result = await runWithTimeout(
            () =>
              hook.handler(
                Object.freeze({
                  protocol,
                  binding: Object.freeze({
                    bindingId: binding.bindingId,
                    agentId: binding.agentId,
                    sessionId: binding.sessionId,
                    runtimeId: binding.runtimeId,
                    incarnation: binding.incarnation,
                  }),
                  turn: activeTurn,
                  textParts: Object.freeze(readonlyParts),
                }),
              ),
            hook.timeoutMs,
          );
        } catch (err) {
          if (hook.required) {
            throw err instanceof ProxyControlError ? err : new ProxyControlError("proxy_unavailable");
          }
          continue;
        }
        if (!result || result.decision === "pass") continue;
        if (result.decision === "deny") {
          throw new ProxyControlError("proxy_route_unenforceable");
        }
        if (result.decision === "edit" && Array.isArray(result.edits)) {
          const partById = new Map(editableParts.map((p) => [p.partId, p]));
          for (const edit of result.edits) {
            if (!edit || edit.kind !== "replace_text" || typeof edit.content?.text !== "string") {
              throw new ProxyControlError("proxy_protocol_invalid");
            }
            const target = partById.get(edit.partId);
            if (!target || target.sha256 !== edit.expectedSha256) {
              throw new ProxyControlError("proxy_binding_conflict");
            }
            target.apply(edit.content.text);
            mutated = true;
          }
        } else {
          throw new ProxyControlError("proxy_protocol_invalid");
        }
      }

      // Apply authoritative transient turn-boundary injections (standing-instructions injection removed).
      for (const inj of matchingInjections) {
        const receiptKey = `${inj.bindingId}\0${inj.turnId}\0${inj.editId}`;
        if (inj.scope === "once" && appliedReceipts.has(receiptKey)) continue;
        const ok = appendTurnContext(protocol, payload, inj.content);
        if (!ok) {
          appliedReceipts.set(receiptKey, Object.freeze({
            editId: inj.editId,
            state: "refused",
            reason: "unsupported_payload_shape",
          }));
          throw new ProxyControlError("proxy_route_unenforceable");
        }
        mutated = true;
        appliedEditIds.push(inj.editId);
        if (!appliedReceipts.has(receiptKey)) {
          appliedReceipts.set(receiptKey, Object.freeze({
            editId: inj.editId,
            state: "applied",
            observedAtMs: now,
          }));
        }
        if (inj.scope === "once") {
          pendingInjections.delete(inj.editId);
        }
      }

      if (!mutated) {
        return { bodyBuffer, appliedEditIds };
      }
      const plainOut = Buffer.from(JSON.stringify(payload), "utf8");
      return {
        bodyBuffer: recompressRequestBody(plainOut, encoding),
        appliedEditIds,
      };
    },
  });
}
