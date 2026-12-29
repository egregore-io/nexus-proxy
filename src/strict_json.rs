//! JSON for signed messages and private files. Repeated keys, fractions and
//! unsafe integers are refused, so that Nexus and the proxy can never read the
//! same signed bytes differently.

use serde::de::{DeserializeSeed, Deserializer, Error, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::cell::Cell;
use std::fmt;

use crate::refusal::{Outcome, PROTOCOL_INVALID};

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;
const MAX_DEPTH: usize = 64;
const MAX_NODES: usize = 65_536;

#[derive(Clone, Copy)]
struct Strict<'a> {
    depth: usize,
    nodes: &'a Cell<usize>,
}

impl Strict<'_> {
    fn inner(&self) -> Self {
        Self { depth: self.depth + 1, nodes: self.nodes }
    }
}

impl<'de> DeserializeSeed<'de> for Strict<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, input: D) -> Result<Value, D::Error> {
        self.nodes.set(self.nodes.get() + 1);
        if self.depth > MAX_DEPTH || self.nodes.get() > MAX_NODES {
            return Err(D::Error::custom("too large"));
        }
        input.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Strict<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("strict JSON")
    }

    fn visit_unit<E: Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_bool<E: Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: Error>(self, value: i64) -> Result<Value, E> {
        if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
            Ok(value.into())
        } else {
            Err(E::custom("unsafe integer"))
        }
    }

    fn visit_u64<E: Error>(self, value: u64) -> Result<Value, E> {
        self.visit_i64(i64::try_from(value).map_err(E::custom)?)
    }

    fn visit_f64<E: Error>(self, _value: f64) -> Result<Value, E> {
        Err(E::custom("not an integer"))
    }

    fn visit_str<E: Error>(self, value: &str) -> Result<Value, E> {
        Ok(value.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(item) = items.next_element_seed(self.inner())? {
            out.push(item);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(key) = entries.next_key::<String>()? {
            let value = entries.next_value_seed(self.inner())?;
            if out.insert(key, value).is_some() {
                return Err(A::Error::custom("repeated key"));
            }
        }
        Ok(Value::Object(out))
    }
}

pub fn parse(bytes: &[u8], maximum: usize) -> Outcome<Value> {
    if bytes.len() > maximum {
        return Err(PROTOCOL_INVALID);
    }
    let nodes = Cell::new(0);
    let mut input = serde_json::Deserializer::from_slice(bytes);
    let value = Strict { depth: 0, nodes: &nodes }
        .deserialize(&mut input)
        .map_err(|_| PROTOCOL_INVALID)?;
    input.end().map_err(|_| PROTOCOL_INVALID)?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &[u8]) {
        assert_eq!(parse(text, 1024), Err(PROTOCOL_INVALID), "{:?}", String::from_utf8_lossy(text));
    }

    #[test]
    fn repeated_escaped_keys_fractions_and_invalid_utf8_are_refused() {
        refused(br#"{"a":1,"a":1}"#);
        refused(br#"{"a":1,"\u0061":1}"#);
        refused(br#"{"b":{"a":1,"a":2}}"#);
        for number in ["1.0", "1e2", "-0", "9007199254740992", "01"] {
            refused(format!("{{\"a\":{number}}}").as_bytes());
        }
        refused(b"{\"a\":\"\xff\"}");
        refused(b"\xef\xbb\xbf{}");
        refused(b"{} {}");
        refused(br#""\ud800""#);
    }

    #[test]
    fn plain_values_keep_their_meaning() {
        let value = parse(br#" {"a":[1,-2,null,true,"x"],"b":9007199254740991} "#, 1024).unwrap();
        assert_eq!(value, serde_json::json!({"a": [1, -2, null, true, "x"], "b": MAX_SAFE_INTEGER}));
    }

    #[test]
    fn size_and_depth_are_bounded() {
        assert_eq!(parse(b"{}   ", 4), Err(PROTOCOL_INVALID));
        let deep = |levels: usize| ["[".repeat(levels), "]".repeat(levels)].concat();
        assert!(parse(deep(64).as_bytes(), 1024).is_ok());
        assert!(parse(deep(66).as_bytes(), 1024).is_err());
    }
}
