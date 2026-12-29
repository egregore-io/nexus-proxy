/**
 * Phase-1 same-user outbound secret-egress leak guard.
 * Explicitly NOT an OS security boundary (requires separate OS isolation).
 * Scans outbound HTTP headers, URL path/query, and request bodies for tagged
 * secret values across raw UTF-8 and common encodings (base64, base64url,
 * URL-encoding, hex). Never returns or logs raw secret values.
 */

const MIN_SECRET_LENGTH = 8;

function buildSecretNeedles(secretValue) {
  if (typeof secretValue !== "string" || secretValue.length < MIN_SECRET_LENGTH) {
    return [];
  }
  const buf = Buffer.from(secretValue, "utf8");
  const needles = [
    { encoding: "raw", needle: secretValue },
    { encoding: "base64", needle: buf.toString("base64") },
    { encoding: "base64url", needle: buf.toString("base64url") },
    { encoding: "hex_lower", needle: buf.toString("hex") },
    { encoding: "hex_upper", needle: buf.toString("hex").toUpperCase() },
  ];
  const urlEncoded = encodeURIComponent(secretValue);
  if (urlEncoded !== secretValue) {
    needles.push({ encoding: "url", needle: urlEncoded });
  }
  return needles;
}

/**
 * Scan outbound request components for tagged secret leaks.
 * `authorizedHeaderSlots` excludes header names that were explicitly authorized
 * for host-side credential injection on this exact allowlisted destination.
 */
export function scanForSecretLeaks({
  taggedSecrets = [],
  pathAndQuery = "",
  headers = [],
  bodyText = "",
  authorizedHeaderSlots = [],
} = {}) {
  if (!Array.isArray(taggedSecrets) || taggedSecrets.length === 0) {
    return Object.freeze({ matched: false, hits: Object.freeze([]) });
  }
  const exemptHeaders = new Set(authorizedHeaderSlots.map((h) => String(h).toLowerCase()));
  const hits = [];

  for (const entry of taggedSecrets) {
    if (!entry || typeof entry.tag !== "string" || typeof entry.value !== "string") continue;
    const needles = buildSecretNeedles(entry.value);
    if (needles.length === 0) continue;

    for (const { encoding, needle } of needles) {
      if (pathAndQuery && pathAndQuery.includes(needle)) {
        hits.push(Object.freeze({ tag: entry.tag, location: "path", encoding }));
        break;
      }
      if (bodyText && bodyText.includes(needle)) {
        hits.push(Object.freeze({ tag: entry.tag, location: "body", encoding }));
        break;
      }
      let headerHit = false;
      for (let i = 0; i + 1 < headers.length; i += 2) {
        const name = String(headers[i]).toLowerCase();
        if (exemptHeaders.has(name)) continue;
        if (String(headers[i + 1]).includes(needle)) {
          hits.push(Object.freeze({ tag: entry.tag, location: `header:${name}`, encoding }));
          headerHit = true;
          break;
        }
      }
      if (headerHit) break;
    }
  }

  return Object.freeze({
    matched: hits.length > 0,
    hits: Object.freeze(hits),
  });
}
