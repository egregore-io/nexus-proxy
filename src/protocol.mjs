import { readFileSync } from 'node:fs';

const invalid = () => { throw new TypeError('proxy_protocol_invalid'); };
const own = (value, key) => Object.hasOwn(value, key);
const schema = JSON.parse(readFileSync(new URL('../schemas/control/protocol.json', import.meta.url), 'utf8'));
const metadata = new Set(['$schema', '$id', 'title', 'description', '$comment']);
const keywords = new Set([
  '$defs', '$ref', 'oneOf', 'const', 'enum', 'type', 'properties', 'required',
  'additionalProperties', 'items', 'uniqueItems', 'minItems', 'maxItems',
  'minLength', 'maxLength', 'pattern', 'minimum', 'maximum',
]);
const patterns = new WeakMap();

function resolve(reference) {
  if (typeof reference !== 'string' || !/^#\/\$defs\/[^/]+$/.test(reference)) invalid();
  const name = reference.slice('#/$defs/'.length);
  if (!own(schema.$defs, name)) invalid();
  return schema.$defs[name];
}

// Fail closed when the authority document starts using a new schema keyword.
function audit(node) {
  if (!node || typeof node !== 'object' || Array.isArray(node)) invalid();
  for (const key of Object.keys(node)) {
    if (!keywords.has(key) && !metadata.has(key)) invalid();
  }
  if (own(node, '$ref')) resolve(node.$ref);
  if (own(node, '$defs')) for (const definition of Object.values(node.$defs)) audit(definition);
  if (own(node, 'properties')) for (const property of Object.values(node.properties)) audit(property);
  if (own(node, 'oneOf')) {
    if (!Array.isArray(node.oneOf) || node.oneOf.length === 0) invalid();
    for (const alternative of node.oneOf) audit(alternative);
  }
  if (own(node, 'items')) audit(node.items);
  if (own(node, 'type') && !['object', 'array', 'string', 'integer', 'number', 'boolean', 'null'].includes(node.type)) invalid();
  if (own(node, 'additionalProperties') && node.additionalProperties !== false) invalid();
  if (own(node, 'uniqueItems') && typeof node.uniqueItems !== 'boolean') invalid();
  if (own(node, 'pattern')) patterns.set(node, new RegExp(node.pattern, 'u'));
}

try { audit(schema); } catch { invalid(); }

export const CONTROL_OPERATIONS = Object.freeze([...schema.$defs.controlOperation.enum]);
export const REFUSAL_CODES = Object.freeze([...schema.$defs.refusalCode.enum]);

// Inspect descriptors before reading values: JSON cannot contain getters, symbols,
// cycles, sparse arrays, exotic prototypes, or non-enumerable user properties.
function inspectJSON(value) {
  const seen = new Set();
  let nodes = 0;
  let bytes = 0;
  const addString = (string) => {
    bytes += Buffer.byteLength(string, 'utf8');
    if (bytes > 1_048_576) invalid();
    for (let i = 0; i < string.length; i += 1) {
      const code = string.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff) {
        const next = string.charCodeAt(++i);
        if (!(next >= 0xdc00 && next <= 0xdfff)) invalid();
      } else if (code >= 0xdc00 && code <= 0xdfff) invalid();
    }
  };
  function visit(current, depth) {
    if (++nodes > 100_000 || depth > 64) invalid();
    if (current === null || typeof current === 'boolean') return;
    if (typeof current === 'number') {
      if (!Number.isFinite(current) || Math.abs(current) > Number.MAX_SAFE_INTEGER ||
          (Number.isInteger(current) && !Number.isSafeInteger(current))) invalid();
      return;
    }
    if (typeof current === 'string') { addString(current); return; }
    if (typeof current !== 'object' || seen.has(current)) invalid();
    const array = Array.isArray(current);
    const prototype = Object.getPrototypeOf(current);
    if (array ? prototype !== Array.prototype : prototype !== Object.prototype && prototype !== null) invalid();
    seen.add(current);
    const keys = Reflect.ownKeys(current);
    if (keys.length > 100_001 || (array && current.length > 100_000)) invalid();
    let elements = 0;
    for (const key of keys) {
      if (typeof key !== 'string') invalid();
      const descriptor = Object.getOwnPropertyDescriptor(current, key);
      if (!descriptor || !own(descriptor, 'value')) invalid();
      if (array && key === 'length') continue;
      if (!descriptor.enumerable) invalid();
      if (array) {
        if (!/^(0|[1-9][0-9]*)$/.test(key) || Number(key) >= current.length) invalid();
        elements += 1;
      }
      addString(key);
      visit(descriptor.value, depth + 1);
    }
    if (array && elements !== current.length) invalid();
    seen.delete(current);
  }
  visit(value, 0);
}

function equal(left, right) {
  if (left === right) return true;
  if (!left || !right || typeof left !== 'object' || typeof right !== 'object') return false;
  if (Array.isArray(left) !== Array.isArray(right)) return false;
  const keys = Object.keys(left);
  if (keys.length !== Object.keys(right).length) return false;
  return keys.every((key) => own(right, key) && equal(left[key], right[key]));
}

function matches(node, value) {
  if (own(node, '$ref') && !matches(resolve(node.$ref), value)) return false;
  if (own(node, 'oneOf')) {
    let count = 0;
    for (const alternative of node.oneOf) if (matches(alternative, value)) count += 1;
    if (count !== 1) return false;
  }
  if (own(node, 'const') && !equal(node.const, value)) return false;
  if (own(node, 'enum') && !node.enum.some((entry) => equal(entry, value))) return false;
  if (own(node, 'type')) {
    const validType = node.type === 'null' ? value === null
      : node.type === 'array' ? Array.isArray(value)
      : node.type === 'object' ? value !== null && typeof value === 'object' && !Array.isArray(value)
      : node.type === 'integer' ? Number.isSafeInteger(value)
      : typeof value === node.type;
    if (!validType) return false;
  }
  if (typeof value === 'number') {
    if (own(node, 'minimum') && value < node.minimum) return false;
    if (own(node, 'maximum') && value > node.maximum) return false;
  }
  if (typeof value === 'string') {
    const length = Array.from(value).length;
    if (own(node, 'minLength') && length < node.minLength) return false;
    if (own(node, 'maxLength') && length > node.maxLength) return false;
    if (own(node, 'pattern') && !patterns.get(node).test(value)) return false;
  }
  if (Array.isArray(value)) {
    if (own(node, 'minItems') && value.length < node.minItems) return false;
    if (own(node, 'maxItems') && value.length > node.maxItems) return false;
    if (own(node, 'items') && !value.every((item) => matches(node.items, item))) return false;
    if (node.uniqueItems && value.some((item, index) => value.slice(0, index).some((other) => equal(item, other)))) return false;
  } else if (value !== null && typeof value === 'object') {
    if (own(node, 'required') && !node.required.every((key) => own(value, key))) return false;
    for (const key of Object.keys(value)) {
      if (own(node, 'properties') && own(node.properties, key)) {
        if (!matches(node.properties[key], value[key])) return false;
      } else if (node.additionalProperties === false) return false;
    }
  }
  return true;
}

function validate(name, value) {
  try {
    inspectJSON(value);
    if (!own(schema.$defs, name) || !matches(schema.$defs[name], value)) invalid();
    return value;
  } catch { invalid(); }
}

export function validateManifest(value) {
  return validate('manifest', value);
}

export function validateProof(value) {
  const result = validate('proof', value);
  if (result.expiresAtMs <= result.issuedAtMs) invalid();
  return result;
}

export function validateRequest(operation, value) {
  if (!CONTROL_OPERATIONS.includes(operation)) invalid();
  return validate(`request.${operation}`, value);
}

export function validateResponse(operation, value) {
  if (!CONTROL_OPERATIONS.includes(operation)) invalid();
  return validate(`response.${operation}`, value);
}
