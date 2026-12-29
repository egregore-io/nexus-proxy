/**
 * Redacted in-memory `model_traffic` observe-layer collector.
 *
 * Strictly allowlist-only: parses outbound requests and returning protocol events
 * in memory, matches synthetic fixture markers, and emits only run-local aliases,
 * ordered roles/part kinds, marker counts/order, model alias, sizes, ordinals,
 * monotonic offsets, normalized status/finish reason, and in-memory equality checks.
 *
 * NEVER persists raw bodies, headers, URLs, route tokens, credentials, prompt or
 * reply text, hidden reasoning, tool arguments/results, or provider IDs.
 */

const ALLOWED_PROTOCOLS = new Set([
  "anthropic.messages",
  "openai.responses",
  "google.cloudcode",
  "openai.chat",
]);

function aliasTable(prefix) {
  const map = new Map();
  let seq = 0;
  return {
    alias(raw) {
      if (typeof raw !== "string" || !raw) return null;
      let existing = map.get(raw);
      if (!existing) {
        seq += 1;
        existing = `${prefix}_${seq}`;
        map.set(raw, existing);
      }
      return existing;
    },
  };
}

function normalizeRole(raw) {
  if (typeof raw !== "string") return "unknown";
  const r = raw.trim().toLowerCase();
  if (r === "user" || r === "assistant" || r === "system" || r === "developer" || r === "tool" || r === "model") {
    return r === "model" ? "assistant" : r;
  }
  return "other";
}

function normalizePartKind(raw) {
  if (typeof raw !== "string") return "unknown";
  const k = raw.trim().toLowerCase();
  if (k.includes("tool_use") || k.includes("function_call") || k === "functioncall" || k === "tool_call") return "tool_call";
  if (k.includes("tool_result") || k.includes("function_response") || k === "functionresponse") return "tool_result";
  if (k.includes("thinking") || k.includes("reasoning")) return "reasoning";
  if (k.includes("text") || k === "input_text" || k === "output_text") return "text";
  if (k.includes("image")) return "image";
  return "other";
}

function normalizeFinishReason(raw) {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const f = raw.trim().toLowerCase();
  if (f === "end_turn" || f === "stop" || f === "completed") return "stop";
  if (f === "tool_use" || f === "tool_calls" || f === "function_call") return "tool_use";
  if (f === "max_tokens" || f === "length" || f === "max_output_tokens") return "length";
  if (f === "cancelled" || f === "canceled" || f === "incomplete") return "cancelled";
  if (f === "safety" || f === "content_filter") return "safety";
  return "other";
}

function scanMarkersInString(text, markers, counts, order) {
  if (typeof text !== "string" || !text || markers.length === 0) return;
  const hits = [];
  for (const marker of markers) {
    let idx = text.indexOf(marker.token);
    while (idx !== -1) {
      hits.push({ idx, alias: marker.alias });
      idx = text.indexOf(marker.token, idx + marker.token.length);
    }
  }
  hits.sort((a, b) => a.idx - b.idx);
  for (const hit of hits) {
    counts[hit.alias] = (counts[hit.alias] ?? 0) + 1;
    order.push(hit.alias);
  }
}

function scanMarkersDeep(value, markers, counts, order, depth = 0) {
  if (depth > 10 || value == null) return;
  if (typeof value === "string") {
    scanMarkersInString(value, markers, counts, order);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) scanMarkersDeep(item, markers, counts, order, depth + 1);
    return;
  }
  if (typeof value === "object") {
    for (const v of Object.values(value)) scanMarkersDeep(v, markers, counts, order, depth + 1);
  }
}

function inspectRequestPayload(protocol, bodyBuffer, markers, modelAliasFn) {
  const result = {
    modelAlias: null,
    hasSystemInstruction: false,
    roles: [],
    partKinds: [],
    markerCounts: {},
    markerOrder: [],
    incompleteDecoding: false,
  };
  if (!Buffer.isBuffer(bodyBuffer) || bodyBuffer.length === 0) return result;
  let parsed;
  try {
    parsed = JSON.parse(bodyBuffer.toString("utf8"));
  } catch {
    result.incompleteDecoding = true;
    return result;
  }
  if (!parsed || typeof parsed !== "object") {
    result.incompleteDecoding = true;
    return result;
  }
  const unwrap = protocol === "google.cloudcode" && parsed.request && typeof parsed.request === "object"
    ? parsed.request
    : parsed;
  const rawModel = typeof parsed.model === "string"
    ? parsed.model
    : typeof unwrap.model === "string"
      ? unwrap.model
      : null;
  result.modelAlias = modelAliasFn(rawModel);

  if (protocol === "anthropic.messages") {
    if (parsed.system !== undefined && parsed.system !== null) {
      result.hasSystemInstruction = true;
      scanMarkersDeep(parsed.system, markers, result.markerCounts, result.markerOrder);
    }
    if (Array.isArray(parsed.messages)) {
      for (const msg of parsed.messages) {
        if (!msg || typeof msg !== "object") continue;
        result.roles.push(normalizeRole(msg.role));
        if (typeof msg.content === "string") {
          result.partKinds.push("text");
          scanMarkersInString(msg.content, markers, result.markerCounts, result.markerOrder);
        } else if (Array.isArray(msg.content)) {
          for (const block of msg.content) {
            if (!block || typeof block !== "object") continue;
            result.partKinds.push(normalizePartKind(block.type));
            scanMarkersDeep(block, markers, result.markerCounts, result.markerOrder);
          }
        }
      }
    }
  } else if (protocol === "openai.responses") {
    if (typeof parsed.instructions === "string" && parsed.instructions.length > 0) {
      result.hasSystemInstruction = true;
      scanMarkersInString(parsed.instructions, markers, result.markerCounts, result.markerOrder);
    }
    const items = Array.isArray(parsed.input) ? parsed.input : typeof parsed.input === "string" ? [{ role: "user", content: parsed.input }] : [];
    for (const item of items) {
      if (!item || typeof item !== "object") continue;
      if (item.role) result.roles.push(normalizeRole(item.role));
      else if (item.type) result.roles.push(item.type === "function_call_output" ? "tool" : "assistant");
      if (typeof item.content === "string") {
        result.partKinds.push("text");
        scanMarkersInString(item.content, markers, result.markerCounts, result.markerOrder);
      } else if (Array.isArray(item.content)) {
        for (const part of item.content) {
          if (!part || typeof part !== "object") continue;
          result.partKinds.push(normalizePartKind(part.type));
          scanMarkersDeep(part, markers, result.markerCounts, result.markerOrder);
        }
      } else if (item.type) {
        result.partKinds.push(normalizePartKind(item.type));
        scanMarkersDeep(item, markers, result.markerCounts, result.markerOrder);
      }
    }
  } else if (protocol === "google.cloudcode") {
    if (unwrap.systemInstruction !== undefined && unwrap.systemInstruction !== null) {
      result.hasSystemInstruction = true;
      scanMarkersDeep(unwrap.systemInstruction, markers, result.markerCounts, result.markerOrder);
    }
    if (Array.isArray(unwrap.contents)) {
      for (const item of unwrap.contents) {
        if (!item || typeof item !== "object") continue;
        result.roles.push(normalizeRole(item.role));
        if (Array.isArray(item.parts)) {
          for (const part of item.parts) {
            if (!part || typeof part !== "object") continue;
            if (part.functionCall) result.partKinds.push("tool_call");
            else if (part.functionResponse) result.partKinds.push("tool_result");
            else if (part.thought) result.partKinds.push("reasoning");
            else if (typeof part.text === "string") result.partKinds.push("text");
            else result.partKinds.push("other");
            scanMarkersDeep(part, markers, result.markerCounts, result.markerOrder);
          }
        }
      }
    }
  } else if (protocol === "openai.chat") {
    if (Array.isArray(parsed.messages)) {
      for (const msg of parsed.messages) {
        if (!msg || typeof msg !== "object") continue;
        const role = normalizeRole(msg.role);
        if (role === "system" || role === "developer") result.hasSystemInstruction = true;
        result.roles.push(role);
        if (Array.isArray(msg.tool_calls) && msg.tool_calls.length > 0) {
          for (const _tc of msg.tool_calls) result.partKinds.push("tool_call");
        }
        if (role === "tool") {
          result.partKinds.push("tool_result");
          scanMarkersDeep(msg.content, markers, result.markerCounts, result.markerOrder);
        } else if (typeof msg.content === "string") {
          result.partKinds.push("text");
          scanMarkersInString(msg.content, markers, result.markerCounts, result.markerOrder);
        } else if (Array.isArray(msg.content)) {
          for (const part of msg.content) {
            if (!part || typeof part !== "object") continue;
            result.partKinds.push(normalizePartKind(part.type));
            scanMarkersDeep(part, markers, result.markerCounts, result.markerOrder);
          }
        }
      }
    }
  }
  return result;
}

function extractResponseEvent(protocol, evt) {
  const out = {
    eventKind: "other",
    visibleTextDelta: "",
    toolCallDelta: false,
    responseModel: null,
    finishReason: null,
    isTerminal: false,
  };
  if (!evt || typeof evt !== "object") return out;

  if (protocol === "anthropic.messages") {
    if (evt.type === "message_start") {
      out.eventKind = "message_start";
      out.responseModel = typeof evt.message?.model === "string" ? evt.message.model : null;
    } else if (evt.type === "content_block_start") {
      out.eventKind = "block_start";
      if (evt.content_block?.type === "tool_use") out.toolCallDelta = true;
    } else if (evt.type === "content_block_delta") {
      out.eventKind = "delta";
      if (evt.delta?.type === "text_delta" && typeof evt.delta.text === "string") {
        out.visibleTextDelta = evt.delta.text;
      } else if (evt.delta?.type === "input_json_delta") {
        out.toolCallDelta = true;
      }
    } else if (evt.type === "message_delta") {
      out.eventKind = "message_delta";
      out.finishReason = normalizeFinishReason(evt.delta?.stop_reason);
    } else if (evt.type === "message_stop") {
      out.eventKind = "message_end";
      out.isTerminal = true;
    } else if (evt.type === "message" && Array.isArray(evt.content)) {
      out.eventKind = "message_complete";
      out.responseModel = typeof evt.model === "string" ? evt.model : null;
      out.finishReason = normalizeFinishReason(evt.stop_reason);
      out.isTerminal = true;
      for (const b of evt.content) {
        if (b?.type === "text" && typeof b.text === "string") out.visibleTextDelta += b.text;
        if (b?.type === "tool_use") out.toolCallDelta = true;
      }
    }
    return out;
  }

  if (protocol === "openai.responses") {
    if (evt.type === "response.created") {
      out.eventKind = "message_start";
      out.responseModel = typeof evt.response?.model === "string" ? evt.response.model : null;
    } else if (evt.type === "response.output_text.delta") {
      out.eventKind = "delta";
      if (typeof evt.delta === "string") out.visibleTextDelta = evt.delta;
    } else if (evt.type === "response.function_call_arguments.delta" || evt.type === "response.output_item.added" && evt.item?.type === "function_call") {
      out.eventKind = "delta";
      out.toolCallDelta = true;
    } else if (evt.type === "response.completed" || evt.type === "response.incomplete" || evt.type === "response.failed") {
      out.eventKind = "message_end";
      out.responseModel = typeof evt.response?.model === "string" ? evt.response.model : null;
      out.finishReason = normalizeFinishReason(evt.response?.status ?? evt.type.split(".")[1]);
      out.isTerminal = true;
    } else if (evt.object === "response" || Array.isArray(evt.output)) {
      out.eventKind = "message_complete";
      out.responseModel = typeof evt.model === "string" ? evt.model : null;
      out.finishReason = normalizeFinishReason(evt.status ?? "completed");
      out.isTerminal = true;
      if (Array.isArray(evt.output)) {
        for (const item of evt.output) {
          if (item?.type === "function_call") out.toolCallDelta = true;
          if (Array.isArray(item?.content)) {
            for (const c of item.content) {
              if (typeof c?.text === "string") out.visibleTextDelta += c.text;
            }
          }
        }
      }
    }
    return out;
  }

  if (protocol === "google.cloudcode") {
    const resp = evt.response && typeof evt.response === "object" ? evt.response : evt;
    if (typeof resp.modelVersion === "string") out.responseModel = resp.modelVersion;
    const cand = Array.isArray(resp.candidates) ? resp.candidates[0] : null;
    if (cand && typeof cand === "object") {
      out.eventKind = "delta";
      if (Array.isArray(cand.content?.parts)) {
        for (const part of cand.content.parts) {
          if (part?.thought) continue;
          if (typeof part?.text === "string") out.visibleTextDelta += part.text;
          if (part?.functionCall) out.toolCallDelta = true;
        }
      }
      if (typeof cand.finishReason === "string" && cand.finishReason) {
        out.finishReason = normalizeFinishReason(cand.finishReason);
        out.isTerminal = true;
        out.eventKind = "message_end";
      }
    }
    return out;
  }

  if (protocol === "openai.chat") {
    if (typeof evt.model === "string") out.responseModel = evt.model;
    const choice = Array.isArray(evt.choices) ? evt.choices[0] : null;
    if (choice && typeof choice === "object") {
      const src = choice.delta ?? choice.message;
      if (src && typeof src === "object") {
        out.eventKind = choice.delta ? "delta" : "message_complete";
        if (typeof src.content === "string") out.visibleTextDelta = src.content;
        if (Array.isArray(src.tool_calls) && src.tool_calls.length > 0) out.toolCallDelta = true;
      }
      if (typeof choice.finish_reason === "string" && choice.finish_reason) {
        out.finishReason = normalizeFinishReason(choice.finish_reason);
        out.isTerminal = true;
        if (choice.delta) out.eventKind = "message_end";
      }
    }
    return out;
  }

  return out;
}

/**
 * Create a strict allowlist-only in-memory redacted model-traffic observer.
 *
 * @param {object} [options]
 * @param {Array<{ alias: string, token: string }>} [options.markers]
 * @param {Record<string, string>} [options.modelAliases]
 * @param {() => number} [options.now]
 */
export function createRedactedModelTrafficObserver({
  markers = [],
  modelAliases = {},
  now = () => Date.now(),
} = {}) {
  const startedAtMs = now();
  const bindingAliases = aliasTable("route");
  const agentAliases = aliasTable("agent");
  const dynamicModelAliases = aliasTable("model");
  const safeMarkers = markers
    .filter(m => m && typeof m.alias === "string" && typeof m.token === "string" && m.token.length > 0)
    .map(m => ({ alias: m.alias, token: m.token }));

  const resolveModelAlias = raw => {
    if (typeof raw !== "string" || !raw.trim()) return null;
    if (Object.prototype.hasOwnProperty.call(modelAliases, raw)) {
      return String(modelAliases[raw]);
    }
    return dynamicModelAliases.alias(raw);
  };

  let attemptOrdinal = 0;
  const attempts = [];
  const inMemoryVisibleByAttempt = new Map();

  function beginAttempt({
    bindingId,
    agentId,
    harness,
    protocol,
    compactCall = false,
    requestBytes = 0,
    bodyBuffer = Buffer.alloc(0),
    submittedAtMs = now(),
  }) {
    if (!ALLOWED_PROTOCOLS.has(protocol)) return null;
    attemptOrdinal += 1;
    const ordinal = attemptOrdinal;
    const attemptAlias = `attempt_${ordinal}`;
    const reqInfo = inspectRequestPayload(protocol, bodyBuffer, safeMarkers, resolveModelAlias);

    const record = {
      attemptAlias,
      attemptOrdinal: ordinal,
      routeAlias: bindingAliases.alias(bindingId),
      agentAlias: agentAliases.alias(agentId),
      harness: String(harness),
      protocol: String(protocol),
      compactCall: Boolean(compactCall),
      requestModelAlias: reqInfo.modelAlias,
      responseModelAlias: null,
      hasSystemInstruction: reqInfo.hasSystemInstruction,
      requestRoles: reqInfo.roles,
      requestPartKinds: reqInfo.partKinds,
      requestMarkerCounts: reqInfo.markerCounts,
      requestMarkerOrder: reqInfo.markerOrder,
      responseMarkerCounts: {},
      responseMarkerOrder: [],
      requestBytes: Number(requestBytes) || 0,
      responseBytes: 0,
      submittedOffsetMs: Math.max(0, submittedAtMs - startedAtMs),
      writtenOffsetMs: null,
      firstResponseOffsetMs: null,
      lastResponseOffsetMs: null,
      completedOffsetMs: null,
      eventCount: 0,
      deltaEventCount: 0,
      toolCallEventCount: 0,
      visibleCharCount: 0,
      streamingObserved: false,
      statusCode: null,
      finishReason: null,
      upstreamState: "pending",
      downstreamState: "pending",
      incompleteDecoding: reqInfo.incompleteDecoding,
    };
    attempts.push(record);
    let visibleBuffer = "";
    let finished = false;

    return {
      attemptAlias,
      markWritten(atMs = now()) {
        if (record.writtenOffsetMs === null) {
          record.writtenOffsetMs = Math.max(0, atMs - startedAtMs);
        }
      },
      markFirstResponse(atMs = now()) {
        if (record.firstResponseOffsetMs === null) {
          record.firstResponseOffsetMs = Math.max(0, atMs - startedAtMs);
        }
      },
      observeEvent(evt, atMs = now()) {
        if (finished) return;
        const off = Math.max(0, atMs - startedAtMs);
        if (record.firstResponseOffsetMs === null) record.firstResponseOffsetMs = off;
        record.lastResponseOffsetMs = off;
        record.eventCount += 1;
        const parsed = extractResponseEvent(protocol, evt);
        if (parsed.responseModel) {
          record.responseModelAlias = resolveModelAlias(parsed.responseModel);
        }
        if (parsed.eventKind === "delta") {
          record.deltaEventCount += 1;
          record.streamingObserved = true;
        }
        if (parsed.toolCallDelta) {
          record.toolCallEventCount += 1;
        }
        if (parsed.visibleTextDelta) {
          visibleBuffer += parsed.visibleTextDelta;
          record.visibleCharCount = visibleBuffer.length;
          scanMarkersInString(
            parsed.visibleTextDelta,
            safeMarkers,
            record.responseMarkerCounts,
            record.responseMarkerOrder,
          );
        }
        if (parsed.finishReason) {
          record.finishReason = parsed.finishReason;
        }
      },
      markIncompleteDecoding() {
        record.incompleteDecoding = true;
      },
      finish({
        statusCode = null,
        bytesIn = 0,
        upstreamTerminated = "complete",
        downstreamDelivered = true,
        incompleteDecoding = false,
        finishedAtMs = now(),
      } = {}) {
        if (finished) return;
        finished = true;
        record.statusCode = typeof statusCode === "number" ? statusCode : null;
        record.responseBytes = Number(bytesIn) || 0;
        record.completedOffsetMs = Math.max(0, finishedAtMs - startedAtMs);
        record.upstreamState = upstreamTerminated;
        record.downstreamState = downstreamDelivered ? "complete" : "aborted";
        if (incompleteDecoding) record.incompleteDecoding = true;
        inMemoryVisibleByAttempt.set(attemptAlias, visibleBuffer);
      },
    };
  }

  /** Compare in-memory visible output of an attempt against an expected string without persisting either. */
  function compareVisibleOutput(attemptAlias, expectedText) {
    const actual = inMemoryVisibleByAttempt.get(attemptAlias);
    if (actual === undefined) {
      return { found: false, exactMatch: false, prefixMatch: false, actualChars: 0, expectedChars: expectedText.length };
    }
    return {
      found: true,
      exactMatch: actual === expectedText,
      prefixMatch: expectedText.length > 0 && actual.startsWith(expectedText),
      actualChars: actual.length,
      expectedChars: expectedText.length,
    };
  }

  function snapshot() {
    return attempts.map(a => structuredClone(a));
  }

  return {
    beginAttempt,
    compareVisibleOutput,
    snapshot,
  };
}

/**
 * Mandatory canary self-check required before collecting any evidence.
 * Feeds synthetic canary secrets/text/headers/IDs through all four protocols
 * and throws if ANY canary substring survives in the serialized redacted snapshot.
 */
export function validateRedactorCanary() {
  const canaries = [
    "CANARY_RAW_PROMPT_9911",
    "CANARY_RAW_REPLY_8822",
    "CANARY_SECRET_TOKEN_7733",
    "CANARY_TOOL_ARG_6644",
    "CANARY_PROVIDER_MODEL_5555",
    "CANARY_BINDING_ID_4466",
    "CANARY_AGENT_ID_3377",
    "CANARY_HIDDEN_REASONING_2288",
  ];
  const observer = createRedactedModelTrafficObserver({
    markers: [{ alias: "marker_a", token: "FIXTURE_MARKER_A" }],
  });

  const cases = [
    {
      protocol: "anthropic.messages",
      harness: "claude",
      req: {
        model: "CANARY_PROVIDER_MODEL_5555",
        system: "CANARY_SECRET_TOKEN_7733 FIXTURE_MARKER_A",
        messages: [{ role: "user", content: "CANARY_RAW_PROMPT_9911 FIXTURE_MARKER_A" }],
      },
      events: [
        { type: "message_start", message: { model: "CANARY_PROVIDER_MODEL_5555" } },
        { type: "content_block_delta", delta: { type: "thinking_delta", thinking: "CANARY_HIDDEN_REASONING_2288" } },
        { type: "content_block_delta", delta: { type: "text_delta", text: "CANARY_RAW_REPLY_8822 FIXTURE_MARKER_A" } },
        { type: "message_delta", delta: { stop_reason: "end_turn" } },
        { type: "message_stop" },
      ],
    },
    {
      protocol: "openai.responses",
      harness: "codex",
      req: {
        model: "CANARY_PROVIDER_MODEL_5555",
        instructions: "CANARY_SECRET_TOKEN_7733",
        input: [{ role: "user", content: [{ type: "input_text", text: "CANARY_RAW_PROMPT_9911 FIXTURE_MARKER_A" }] }],
      },
      events: [
        { type: "response.created", response: { model: "CANARY_PROVIDER_MODEL_5555" } },
        { type: "response.output_text.delta", delta: "CANARY_RAW_REPLY_8822" },
        { type: "response.completed", response: { status: "completed", model: "CANARY_PROVIDER_MODEL_5555" } },
      ],
    },
    {
      protocol: "google.cloudcode",
      harness: "agy",
      req: {
        model: "CANARY_PROVIDER_MODEL_5555",
        request: {
          systemInstruction: { parts: [{ text: "CANARY_SECRET_TOKEN_7733" }] },
          contents: [{ role: "user", parts: [{ text: "CANARY_RAW_PROMPT_9911 FIXTURE_MARKER_A" }, { functionCall: { name: "bash", args: { cmd: "CANARY_TOOL_ARG_6644" } } }] }],
        },
      },
      events: [
        { response: { modelVersion: "CANARY_PROVIDER_MODEL_5555", candidates: [{ content: { parts: [{ thought: true, text: "CANARY_HIDDEN_REASONING_2288" }, { text: "CANARY_RAW_REPLY_8822" }] }, finishReason: "STOP" }] } },
      ],
    },
    {
      protocol: "openai.chat",
      harness: "opencode",
      req: {
        model: "CANARY_PROVIDER_MODEL_5555",
        messages: [{ role: "user", content: "CANARY_RAW_PROMPT_9911 FIXTURE_MARKER_A" }],
      },
      events: [
        { model: "CANARY_PROVIDER_MODEL_5555", choices: [{ delta: { content: "CANARY_RAW_REPLY_8822" }, finish_reason: "stop" }] },
      ],
    },
  ];

  for (const c of cases) {
    const attempt = observer.beginAttempt({
      bindingId: "CANARY_BINDING_ID_4466",
      agentId: "CANARY_AGENT_ID_3377",
      harness: c.harness,
      protocol: c.protocol,
      requestBytes: 128,
      bodyBuffer: Buffer.from(JSON.stringify(c.req)),
    });
    attempt.markWritten();
    for (const ev of c.events) attempt.observeEvent(ev);
    attempt.finish({ statusCode: 200, bytesIn: 64, upstreamTerminated: "complete", downstreamDelivered: true });
  }

  const serialized = JSON.stringify(observer.snapshot());
  for (const canary of canaries) {
    if (serialized.includes(canary)) {
      throw new Error(`Redactor canary leak detected: ${canary}`);
    }
  }
  return { ok: true, attemptsChecked: cases.length };
}
