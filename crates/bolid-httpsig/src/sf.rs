//! The parts of Structured Field Values (RFC 8941) that HTTP Message
//! Signatures use: dictionaries whose members are inner lists of strings
//! with parameters (`Signature-Input`) or byte sequences (`Signature`).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// A bare item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    String(String),
    Integer(i64),
    Token(String),
    Boolean(bool),
    Bytes(Vec<u8>),
}

/// Parameters, in order.
pub type Params = Vec<(String, Item)>;

/// A dictionary member value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Member {
    Item(Item, Params),
    InnerList(Vec<(Item, Params)>, Params),
}

/// Parses a dictionary (RFC 8941 §4.2.2). `None` if it is malformed.
pub fn dictionary(input: &str) -> Option<Vec<(String, Member)>> {
    let mut p = Parser {
        s: input.as_bytes(),
        i: 0,
    };
    let mut members: Vec<(String, Member)> = Vec::new();
    p.skip_sp();
    if p.done() {
        return Some(members);
    }
    loop {
        let key = p.key()?;
        let member = if p.eat(b'=') {
            p.member()?
        } else {
            Member::Item(Item::Boolean(true), p.params()?)
        };
        members.retain(|(k, _)| *k != key);
        members.push((key, member));
        p.skip_ows();
        if p.done() {
            return Some(members);
        }
        if !p.eat(b',') {
            return None;
        }
        p.skip_ows();
        if p.done() {
            return None;
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn done(&self) -> bool {
        self.i >= self.s.len()
    }
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn skip_sp(&mut self) {
        while self.peek() == Some(b' ') {
            self.i += 1;
        }
    }
    fn skip_ows(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    fn key(&mut self) -> Option<String> {
        let start = self.i;
        match self.peek()? {
            b'a'..=b'z' | b'*' => self.i += 1,
            _ => return None,
        }
        while matches!(
            self.peek(),
            Some(b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'*')
        ) {
            self.i += 1;
        }
        Some(String::from_utf8_lossy(&self.s[start..self.i]).into_owned())
    }
    fn member(&mut self) -> Option<Member> {
        if self.peek() == Some(b'(') {
            self.i += 1;
            let mut items = Vec::new();
            loop {
                self.skip_sp();
                if self.eat(b')') {
                    return Some(Member::InnerList(items, self.params()?));
                }
                let item = self.bare_item()?;
                items.push((item, self.params()?));
                if !matches!(self.peek(), Some(b' ' | b')')) {
                    return None;
                }
            }
        }
        let item = self.bare_item()?;
        Some(Member::Item(item, self.params()?))
    }
    fn params(&mut self) -> Option<Params> {
        let mut params: Params = Vec::new();
        while self.eat(b';') {
            self.skip_sp();
            let key = self.key()?;
            let value = if self.eat(b'=') {
                self.bare_item()?
            } else {
                Item::Boolean(true)
            };
            params.retain(|(k, _)| *k != key);
            params.push((key, value));
        }
        Some(params)
    }
    fn bare_item(&mut self) -> Option<Item> {
        match self.peek()? {
            b'"' => self.string(),
            b':' => self.bytes(),
            b'?' => {
                self.i += 1;
                match self.peek()? {
                    b'0' => {
                        self.i += 1;
                        Some(Item::Boolean(false))
                    }
                    b'1' => {
                        self.i += 1;
                        Some(Item::Boolean(true))
                    }
                    _ => None,
                }
            }
            b'-' | b'0'..=b'9' => self.integer(),
            b'a'..=b'z' | b'A'..=b'Z' | b'*' => self.token(),
            _ => None,
        }
    }
    fn string(&mut self) -> Option<Item> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = self.peek()?;
            self.i += 1;
            match c {
                b'"' => return Some(Item::String(out)),
                b'\\' => {
                    let e = self.peek()?;
                    if e != b'"' && e != b'\\' {
                        return None;
                    }
                    self.i += 1;
                    out.push(e as char);
                }
                0x20..=0x7e => out.push(c as char),
                _ => return None,
            }
        }
    }
    fn bytes(&mut self) -> Option<Item> {
        self.i += 1;
        let start = self.i;
        while self.peek()? != b':' {
            self.i += 1;
        }
        let encoded = &self.s[start..self.i];
        self.i += 1;
        STANDARD.decode(encoded).ok().map(Item::Bytes)
    }
    fn integer(&mut self) -> Option<Item> {
        let start = self.i;
        self.eat(b'-');
        let digits = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        if self.i == digits || self.i - digits > 15 || self.peek() == Some(b'.') {
            return None;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse()
            .ok()
            .map(Item::Integer)
    }
    fn token(&mut self) -> Option<Item> {
        let start = self.i;
        self.i += 1;
        while matches!(self.peek(), Some(c) if c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~:/".contains(&c))
        {
            self.i += 1;
        }
        Some(Item::Token(
            String::from_utf8_lossy(&self.s[start..self.i]).into_owned(),
        ))
    }
}

/// Serializes a bare item (RFC 8941 §4.1).
pub fn serialize_item(item: &Item) -> String {
    match item {
        Item::String(s) => {
            let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
            format!("\"{escaped}\"")
        }
        Item::Integer(i) => i.to_string(),
        Item::Token(t) => t.clone(),
        Item::Boolean(true) => "?1".to_owned(),
        Item::Boolean(false) => "?0".to_owned(),
        Item::Bytes(b) => format!(":{}:", STANDARD.encode(b)),
    }
}

/// Serializes parameters.
pub fn serialize_params(params: &Params) -> String {
    params
        .iter()
        .map(|(k, v)| match v {
            Item::Boolean(true) => format!(";{k}"),
            v => format!(";{k}={}", serialize_item(v)),
        })
        .collect()
}

/// Serializes an inner list with its parameters.
pub fn serialize_inner_list(items: &[(Item, Params)], params: &Params) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|(i, p)| format!("{}{}", serialize_item(i), serialize_params(p)))
        .collect();
    format!("({}){}", inner.join(" "), serialize_params(params))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_signature_headers() {
        let input = dictionary(
            r#"sig1=("@method" "@target-uri" "authorization");created=1618884475;keyid="k\"1";alg="ed25519", sig2=();nonce=?0"#,
        )
        .unwrap();
        assert_eq!(input.len(), 2);
        let Member::InnerList(items, params) = &input[0].1 else {
            panic!()
        };
        assert_eq!(items.len(), 3);
        assert_eq!(params[0], ("created".into(), Item::Integer(1618884475)));
        assert_eq!(params[1], ("keyid".into(), Item::String("k\"1".into())));
        assert_eq!(
            serialize_inner_list(items, params),
            r#"("@method" "@target-uri" "authorization");created=1618884475;keyid="k\"1";alg="ed25519""#
        );
        let Member::InnerList(items, params) = &input[1].1 else {
            panic!()
        };
        assert!(items.is_empty());
        assert_eq!(serialize_inner_list(items, params), "();nonce=?0");

        let sig = dictionary("sig1=:aGVsbG8=:;x, flag, t=tok/en").unwrap();
        assert_eq!(
            sig[0].1,
            Member::Item(
                Item::Bytes(b"hello".to_vec()),
                vec![("x".into(), Item::Boolean(true))]
            )
        );
        assert_eq!(sig[1].1, Member::Item(Item::Boolean(true), vec![]));
        assert_eq!(sig[2].1, Member::Item(Item::Token("tok/en".into()), vec![]));
        assert_eq!(dictionary("").unwrap(), vec![]);
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            "Sig=1",
            "a=(\"x\"",
            "a=\"unterminated",
            "a=:not base64!:",
            "a=1.5",
            "a=1,",
            "a=1 b=2",
            "a=?2",
            "a=\"\\n\"",
            "a=(\"x\"\"y\")",
            "a=@",
            "a=1234567890123456",
        ] {
            assert!(dictionary(bad).is_none(), "{bad}");
        }
        assert_eq!(serialize_item(&Item::Boolean(false)), "?0");
        assert_eq!(serialize_item(&Item::Boolean(true)), "?1");
        assert_eq!(serialize_item(&Item::Integer(-3)), "-3");
        assert_eq!(serialize_item(&Item::Bytes(b"hi".to_vec())), ":aGk=:");
    }
}
