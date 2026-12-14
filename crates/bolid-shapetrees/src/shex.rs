//! A ShEx 2 subset: the ShExC syntax and validation that shape trees use in
//! practice (Solid Application Interoperability shapes, the Shape Trees
//! examples).
//!
//! Supported: `PREFIX`/`BASE`, shape declarations with `CLOSED` and
//! `EXTRA`, nested `{ }` shapes, `;`-separated triple constraints, `|`
//! alternatives and `( )` groups without cardinality, inverse constraints
//! (`^`), the predicate `a`, cardinalities (`?`, `*`, `+`, `{m}`, `{m,}`,
//! `{m,n}`), node kinds (`IRI`, `LITERAL`, `BNODE`, `NONLITERAL`),
//! datatypes, value sets of IRIs and literals, `.` and shape references
//! (`@<Shape>`, also after a node kind). `start = ...` is accepted and
//! ignored. Anything else (facets, stems, semantic actions, annotations,
//! imports, shape `AND`/`OR`/`NOT`, group cardinalities) is a parse error,
//! so a shape is never validated more loosely than written.

use std::collections::{HashMap, HashSet};

use bolid_vocab::rdf;
use oxiri::{Iri, IriRef};
use oxrdf::{Graph, Literal, NamedNode, NamedOrBlankNodeRef, Term, TermRef};

#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
#[error("ShExC: {0}")]
pub struct ShexError(pub String);

fn error<T>(m: impl Into<String>) -> Result<T, ShexError> {
    Err(ShexError(m.into()))
}

/// A parsed schema: shapes by IRI.
#[derive(Debug, Clone, Default)]
pub struct Schema {
    shapes: HashMap<String, Shape>,
}

#[derive(Debug, Clone, Default)]
struct Shape {
    closed: bool,
    extra: HashSet<String>,
    expression: Option<TripleExpr>,
}

#[derive(Debug, Clone)]
enum TripleExpr {
    EachOf(Vec<TripleExpr>),
    OneOf(Vec<TripleExpr>),
    Constraint(Constraint),
}

#[derive(Debug, Clone)]
struct Constraint {
    predicate: String,
    inverse: bool,
    value: ValueExpr,
    min: u32,
    /// `None` is unbounded.
    max: Option<u32>,
}

#[derive(Debug, Clone, Default)]
struct ValueExpr {
    kind: Option<NodeKind>,
    datatype: Option<String>,
    values: Option<Vec<Term>>,
    shape: Option<ShapeRef>,
}

#[derive(Debug, Clone)]
enum ShapeRef {
    Named(String),
    Inline(Box<Shape>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    Iri,
    Literal,
    BlankNode,
    NonLiteral,
}

impl Schema {
    /// Parses ShExC, resolving relative IRIs against `base`.
    pub fn parse(text: &str, base: &str) -> Result<Self, ShexError> {
        Parser::new(text, base)?.schema()
    }

    /// Whether the schema declares `shape`.
    pub fn has_shape(&self, shape: &str) -> bool {
        self.shapes.contains_key(shape)
    }

    /// Whether `node` in `graph` conforms to `shape`.
    pub fn conforms(
        &self,
        graph: &Graph,
        node: NamedOrBlankNodeRef<'_>,
        shape: &str,
    ) -> Result<bool, ShexError> {
        let Some(s) = self.shapes.get(shape) else {
            return error(format!("the schema has no shape {shape}"));
        };
        let mut validator = Validator {
            schema: self,
            graph,
            assumed: HashSet::new(),
        };
        Ok(validator.shape(TermRef::from(node).into_owned(), s, Some(shape)))
    }
}

struct Validator<'a> {
    schema: &'a Schema,
    graph: &'a Graph,
    /// (node, shape) pairs being checked: recursion assumes they hold.
    assumed: HashSet<(Term, String)>,
}

impl Validator<'_> {
    fn shape(&mut self, node: Term, shape: &Shape, label: Option<&str>) -> bool {
        if let Some(label) = label {
            let key = (node.clone(), label.to_owned());
            if !self.assumed.insert(key.clone()) {
                return true;
            }
            let result = self.shape_body(&node, shape);
            self.assumed.remove(&key);
            result
        } else {
            self.shape_body(&node, shape)
        }
    }

    fn shape_body(&mut self, node: &Term, shape: &Shape) -> bool {
        let subject: Option<NamedOrBlankNodeRef<'_>> = match node {
            Term::NamedNode(n) => Some(n.as_ref().into()),
            Term::BlankNode(b) => Some(b.as_ref().into()),
            _ => None,
        };
        // Outgoing and incoming neighbourhood.
        let outgoing: Vec<(String, Term)> = subject
            .map(|s| {
                self.graph
                    .triples_for_subject(s)
                    .map(|t| (t.predicate.as_str().to_owned(), t.object.into_owned()))
                    .collect()
            })
            .unwrap_or_default();
        let incoming: Vec<(String, Term)> = self
            .graph
            .triples_for_object(node.as_ref())
            .map(|t| {
                let s: Term = match t.subject {
                    NamedOrBlankNodeRef::NamedNode(n) => n.into_owned().into(),
                    NamedOrBlankNodeRef::BlankNode(b) => b.into_owned().into(),
                };
                (t.predicate.as_str().to_owned(), s)
            })
            .collect();

        let Some(expression) = &shape.expression else {
            return !shape.closed || outgoing.is_empty();
        };
        let mentioned: HashSet<(String, bool)> = constraints(expression)
            .iter()
            .map(|c| (c.predicate.clone(), c.inverse))
            .collect();
        if shape.closed
            && outgoing
                .iter()
                .any(|(p, _)| !mentioned.contains(&(p.clone(), false)))
        {
            return false;
        }
        alternatives(expression)
            .iter()
            .any(|alternative| self.each_of(alternative, &outgoing, &incoming, &mentioned, shape))
    }

    /// Matches a flat list of constraints against the neighbourhood.
    fn each_of(
        &mut self,
        constraints: &[&Constraint],
        outgoing: &[(String, Term)],
        incoming: &[(String, Term)],
        mentioned: &HashSet<(String, bool)>,
        shape: &Shape,
    ) -> bool {
        let mut counts = vec![0u32; constraints.len()];
        for (inverse, triples) in [(false, outgoing), (true, incoming)] {
            for (predicate, value) in triples {
                if !mentioned.contains(&(predicate.clone(), inverse)) {
                    continue;
                }
                let slot = constraints.iter().enumerate().position(|(i, c)| {
                    c.inverse == inverse
                        && c.predicate == *predicate
                        && c.max.is_none_or(|m| counts[i] < m)
                        && self.value(value, &c.value)
                });
                match slot {
                    Some(i) => counts[i] += 1,
                    // Unmatched triples are allowed only for EXTRA predicates.
                    None if !inverse && shape.extra.contains(predicate) => {}
                    None => return false,
                }
            }
        }
        constraints.iter().zip(&counts).all(|(c, n)| *n >= c.min)
    }

    fn value(&mut self, value: &Term, expr: &ValueExpr) -> bool {
        if let Some(kind) = expr.kind {
            let ok = match kind {
                NodeKind::Iri => matches!(value, Term::NamedNode(_)),
                NodeKind::Literal => matches!(value, Term::Literal(_)),
                NodeKind::BlankNode => matches!(value, Term::BlankNode(_)),
                NodeKind::NonLiteral => !matches!(value, Term::Literal(_)),
            };
            if !ok {
                return false;
            }
        }
        if let Some(datatype) = &expr.datatype {
            match value {
                Term::Literal(l) if l.datatype().as_str() == datatype => {}
                _ => return false,
            }
        }
        if let Some(values) = &expr.values {
            if !values.contains(value) {
                return false;
            }
        }
        match &expr.shape {
            None => true,
            Some(ShapeRef::Inline(shape)) => self.shape(value.clone(), shape, None),
            Some(ShapeRef::Named(name)) => match self.schema.shapes.get(name) {
                Some(shape) => {
                    let shape = shape.clone();
                    self.shape(value.clone(), &shape, Some(name))
                }
                None => false,
            },
        }
    }
}

fn constraints(expr: &TripleExpr) -> Vec<&Constraint> {
    match expr {
        TripleExpr::Constraint(c) => vec![c],
        TripleExpr::EachOf(items) | TripleExpr::OneOf(items) => {
            items.iter().flat_map(constraints).collect()
        }
    }
}

/// The expression as alternatives of flat constraint lists.
fn alternatives(expr: &TripleExpr) -> Vec<Vec<&Constraint>> {
    match expr {
        TripleExpr::Constraint(c) => vec![vec![c]],
        TripleExpr::OneOf(items) => items.iter().flat_map(alternatives).collect(),
        TripleExpr::EachOf(items) => {
            let mut out: Vec<Vec<&Constraint>> = vec![Vec::new()];
            for item in items {
                let options = alternatives(item);
                out = out
                    .iter()
                    .flat_map(|prefix| {
                        options.iter().map(move |o| {
                            let mut v = prefix.clone();
                            v.extend(o.iter().copied());
                            v
                        })
                    })
                    .collect();
            }
            out
        }
    }
}

// --- Parser -----------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Iri(String),
    PrefixedName(String, String),
    Word(String),
    String(String),
    Number(u32),
    Punct(char),
    /// `^^` before a literal datatype.
    DatatypeMark,
    LanguageTag(String),
}

struct Parser {
    tokens: Vec<Token>,
    i: usize,
    base: String,
    prefixes: HashMap<String, String>,
}

fn tokenize(text: &str) -> Result<Vec<Token>, ShexError> {
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
        } else if c == '<' {
            let start = i + 1;
            while i < chars.len() && chars[i] != '>' {
                i += 1;
            }
            if i >= chars.len() {
                return error("unterminated IRI");
            }
            out.push(Token::Iri(chars[start..i].iter().collect()));
            i += 1;
        } else if c == '"' || c == '\'' {
            let quote = c;
            i += 1;
            let mut s = String::new();
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 1;
                    s.push(match chars[i] {
                        'n' => '\n',
                        't' => '\t',
                        other => other,
                    });
                } else {
                    s.push(chars[i]);
                }
                i += 1;
            }
            if i >= chars.len() {
                return error("unterminated string");
            }
            i += 1;
            out.push(Token::String(s));
        } else if c == '^' && chars.get(i + 1) == Some(&'^') {
            out.push(Token::DatatypeMark);
            i += 2;
        } else if c == '@' && chars.get(i + 1).is_some_and(|c| c.is_ascii_alphabetic()) {
            let start = i + 1;
            i += 1;
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '-') {
                i += 1;
            }
            let tag: String = chars[start..i].iter().collect();
            // `@ex:Shape` is a shape reference, `@en` a language tag.
            if chars.get(i) == Some(&':') {
                i = start - 1;
                out.push(Token::Punct('@'));
                i += 1;
            } else {
                out.push(Token::LanguageTag(tag));
            }
        } else if c.is_ascii_digit() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_digit() {
                i += 1;
            }
            let n: String = chars[start..i].iter().collect();
            out.push(Token::Number(
                n.parse()
                    .map_err(|_| ShexError(format!("bad number {n}")))?,
            ));
        } else if c.is_alphabetic() || c == '_' || c == ':' {
            let start = i;
            while i < chars.len()
                && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '-' | ':' | '.'))
            {
                i += 1;
            }
            // A trailing '.' ends a statement, not a name.
            while i > start && chars[i - 1] == '.' {
                i -= 1;
            }
            let word: String = chars[start..i].iter().collect();
            match word.split_once(':') {
                Some((prefix, local)) => {
                    out.push(Token::PrefixedName(prefix.to_owned(), local.to_owned()));
                }
                None => out.push(Token::Word(word)),
            }
        } else if "{}[]()|;,.@*+?^=$&%/~!".contains(c) {
            out.push(Token::Punct(c));
            i += 1;
        } else {
            return error(format!("unexpected character {c:?}"));
        }
    }
    Ok(out)
}

impl Parser {
    fn new(text: &str, base: &str) -> Result<Self, ShexError> {
        Ok(Self {
            tokens: tokenize(text)?,
            i: 0,
            base: base.to_owned(),
            prefixes: HashMap::new(),
        })
    }

    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.i)
    }

    fn next(&mut self) -> Option<Token> {
        let t = self.tokens.get(self.i).cloned();
        self.i += 1;
        t
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(&Token::Punct(c)) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, c: char) -> Result<(), ShexError> {
        if self.eat(c) {
            Ok(())
        } else {
            error(format!("expected '{c}', found {:?}", self.peek()))
        }
    }

    fn word_is(&self, w: &str) -> bool {
        matches!(self.peek(), Some(Token::Word(x)) if x.eq_ignore_ascii_case(w))
    }

    fn resolve(&self, iri: &str) -> Result<String, ShexError> {
        let base = Iri::parse(self.base.as_str())
            .map_err(|e| ShexError(format!("bad base {}: {e}", self.base)))?;
        let reference = IriRef::parse(iri).map_err(|e| ShexError(format!("bad IRI {iri}: {e}")))?;
        Ok(base
            .resolve(&reference)
            .map_err(|e| ShexError(format!("bad IRI {iri}: {e}")))?
            .into_inner())
    }

    fn iri_from(&self, token: &Token) -> Result<Option<String>, ShexError> {
        match token {
            Token::Iri(i) => self.resolve(i).map(Some),
            Token::PrefixedName(p, l) => match self.prefixes.get(p) {
                Some(ns) => Ok(Some(format!("{ns}{l}"))),
                None => error(format!("undeclared prefix {p}:")),
            },
            _ => Ok(None),
        }
    }

    fn iri(&mut self) -> Result<String, ShexError> {
        let t = self.next();
        match t.as_ref().map(|t| self.iri_from(t)).transpose()?.flatten() {
            Some(iri) => Ok(iri),
            None => error(format!("expected an IRI, found {t:?}")),
        }
    }

    fn schema(mut self) -> Result<Schema, ShexError> {
        let mut schema = Schema::default();
        while self.peek().is_some() {
            if self.word_is("PREFIX") {
                self.i += 1;
                let Some(Token::PrefixedName(prefix, local)) = self.next() else {
                    return error("PREFIX needs a name ending with ':'");
                };
                if !local.is_empty() {
                    return error("PREFIX needs a name ending with ':'");
                }
                let Some(Token::Iri(ns)) = self.next() else {
                    return error("PREFIX needs an IRI");
                };
                let ns = self.resolve(&ns)?;
                self.prefixes.insert(prefix, ns);
            } else if self.word_is("BASE") {
                self.i += 1;
                let Some(Token::Iri(base)) = self.next() else {
                    return error("BASE needs an IRI");
                };
                self.base = self.resolve(&base)?;
            } else if self.word_is("start") {
                self.i += 1;
                self.expect('=')?;
                self.shape_expression()?;
            } else if self.word_is("IMPORT") {
                return error("IMPORT is not supported");
            } else {
                let label = self.iri()?;
                let shape = match self.shape_expression()? {
                    ValueExpr {
                        shape: Some(ShapeRef::Inline(shape)),
                        kind: None,
                        datatype: None,
                        values: None,
                    } => *shape,
                    _ => return error(format!("{label}: only {{ }} shapes are supported")),
                };
                schema.shapes.insert(label, shape);
            }
        }
        // Every reference must resolve.
        for shape in schema.shapes.values() {
            if let Some(e) = &shape.expression {
                check_refs(e, &schema)?;
            }
        }
        Ok(schema)
    }

    /// A shape expression: node constraint, optional shape reference or
    /// inline shape.
    fn shape_expression(&mut self) -> Result<ValueExpr, ShexError> {
        let mut expr = ValueExpr::default();
        if self.eat('.') {
            return Ok(expr);
        }
        for (word, kind) in [
            ("IRI", NodeKind::Iri),
            ("LITERAL", NodeKind::Literal),
            ("BNODE", NodeKind::BlankNode),
            ("NONLITERAL", NodeKind::NonLiteral),
        ] {
            if self.word_is(word) {
                self.i += 1;
                expr.kind = Some(kind);
            }
        }
        if expr.kind.is_none() {
            if self.eat('[') {
                expr.values = Some(self.value_set()?);
            } else if matches!(self.peek(), Some(Token::Iri(_) | Token::PrefixedName(..))) {
                expr.datatype = Some(self.iri()?);
            }
        }
        if self.eat('@') {
            expr.shape = Some(ShapeRef::Named(self.iri()?));
        } else if (matches!(self.peek(), Some(Token::Punct('{')))
            // `{3}` after a value is a cardinality.
            && !matches!(self.tokens.get(self.i + 1), Some(Token::Number(_))))
            || self.word_is("CLOSED")
            || self.word_is("EXTRA")
        {
            expr.shape = Some(ShapeRef::Inline(Box::new(self.shape()?)));
        }
        if self.word_is("AND") || self.word_is("OR") || self.word_is("NOT") {
            return error("AND, OR and NOT are not supported");
        }
        if matches!(self.peek(), Some(Token::Word(w)) if w.ends_with("LENGTH") || w.starts_with("MIN") || w.starts_with("MAX") || w == "PATTERN")
        {
            return error("facets are not supported");
        }
        Ok(expr)
    }

    fn shape(&mut self) -> Result<Shape, ShexError> {
        let mut shape = Shape::default();
        loop {
            if self.word_is("CLOSED") {
                self.i += 1;
                shape.closed = true;
            } else if self.word_is("EXTRA") {
                self.i += 1;
                loop {
                    if self.word_is("a") {
                        self.i += 1;
                        shape.extra.insert(rdf::TYPE.as_str().to_owned());
                    } else if matches!(self.peek(), Some(Token::Iri(_) | Token::PrefixedName(..))) {
                        let p = self.iri()?;
                        shape.extra.insert(p);
                    } else {
                        break;
                    }
                }
            } else {
                break;
            }
        }
        self.expect('{')?;
        if !self.eat('}') {
            shape.expression = Some(self.one_of()?);
            self.expect('}')?;
        }
        if matches!(self.peek(), Some(Token::Punct('%' | '/'))) {
            return error("semantic actions and annotations are not supported");
        }
        Ok(shape)
    }

    fn one_of(&mut self) -> Result<TripleExpr, ShexError> {
        let mut items = vec![self.each_of()?];
        while self.eat('|') {
            items.push(self.each_of()?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            TripleExpr::OneOf(items)
        })
    }

    fn each_of(&mut self) -> Result<TripleExpr, ShexError> {
        let mut items = vec![self.unary()?];
        while self.eat(';') || self.eat(',') {
            if matches!(self.peek(), Some(Token::Punct('}' | ')' | '|')) | None) {
                break;
            }
            items.push(self.unary()?);
        }
        Ok(if items.len() == 1 {
            items.remove(0)
        } else {
            TripleExpr::EachOf(items)
        })
    }

    fn unary(&mut self) -> Result<TripleExpr, ShexError> {
        if matches!(self.peek(), Some(Token::Punct('$' | '&'))) {
            return error("triple expression labels are not supported");
        }
        if self.eat('(') {
            let inner = self.one_of()?;
            self.expect(')')?;
            if matches!(self.peek(), Some(Token::Punct('*' | '+' | '?' | '{'))) {
                return error("cardinality on groups is not supported");
            }
            return Ok(inner);
        }
        let inverse = self.eat('^');
        let predicate = if self.word_is("a") {
            self.i += 1;
            rdf::TYPE.as_str().to_owned()
        } else {
            self.iri()?
        };
        let value = self.shape_expression()?;
        let (min, max) = self.cardinality()?;
        if matches!(self.peek(), Some(Token::Punct('%' | '/'))) {
            return error("semantic actions and annotations are not supported");
        }
        Ok(TripleExpr::Constraint(Constraint {
            predicate,
            inverse,
            value,
            min,
            max,
        }))
    }

    fn cardinality(&mut self) -> Result<(u32, Option<u32>), ShexError> {
        Ok(if self.eat('*') {
            (0, None)
        } else if self.eat('+') {
            (1, None)
        } else if self.eat('?') {
            (0, Some(1))
        } else if self.eat('{') {
            let Some(Token::Number(min)) = self.next() else {
                return error("expected a number in {m,n}");
            };
            let max = if self.eat(',') {
                if self.eat('*') {
                    None
                } else if let Some(Token::Number(n)) = self.peek().cloned() {
                    self.i += 1;
                    Some(n)
                } else {
                    None
                }
            } else {
                Some(min)
            };
            self.expect('}')?;
            if max.is_some_and(|m| m < min) {
                return error("cardinality maximum below minimum");
            }
            (min, max)
        } else {
            (1, Some(1))
        })
    }

    fn value_set(&mut self) -> Result<Vec<Term>, ShexError> {
        let mut values = Vec::new();
        loop {
            match self.next() {
                Some(Token::Punct(']')) => return Ok(values),
                Some(Token::String(s)) => {
                    let literal = match self.peek().cloned() {
                        Some(Token::LanguageTag(tag)) => {
                            self.i += 1;
                            Literal::new_language_tagged_literal(s, tag)
                                .map_err(|e| ShexError(e.to_string()))?
                        }
                        Some(Token::DatatypeMark) => {
                            self.i += 1;
                            let dt = self.iri()?;
                            Literal::new_typed_literal(
                                s,
                                NamedNode::new(dt).map_err(|e| ShexError(e.to_string()))?,
                            )
                        }
                        _ => Literal::new_simple_literal(s),
                    };
                    values.push(literal.into());
                }
                Some(Token::Number(n)) => values.push(Literal::from(i64::from(n)).into()),
                Some(Token::Word(w)) if w == "true" || w == "false" => {
                    values.push(Literal::from(w == "true").into());
                }
                Some(t @ (Token::Iri(_) | Token::PrefixedName(..))) => {
                    let iri = self.iri_from(&t)?.unwrap_or_default();
                    if self.eat('~') {
                        return error("stems are not supported");
                    }
                    values.push(
                        NamedNode::new(iri)
                            .map_err(|e| ShexError(e.to_string()))?
                            .into(),
                    );
                }
                Some(Token::Punct('-' | '~')) => return error("exclusions are not supported"),
                t => return error(format!("unexpected {t:?} in a value set")),
            }
        }
    }
}

fn check_refs(expr: &TripleExpr, schema: &Schema) -> Result<(), ShexError> {
    for c in constraints(expr) {
        match &c.value.shape {
            Some(ShapeRef::Named(n)) if !schema.shapes.contains_key(n) => {
                return error(format!("undefined shape {n}"));
            }
            Some(ShapeRef::Inline(s)) => {
                if let Some(e) = &s.expression {
                    check_refs(e, schema)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}
