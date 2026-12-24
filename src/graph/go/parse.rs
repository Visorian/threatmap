//! gosyn nodes contain Rc and stay on the parsing thread. Keep only the facts
//! needed to resolve a package, independent of the revision's conventions.

use super::{Command, Literal, Parsed, Reference, Value};
use gosyn::ast::{self, Declaration, Element, Expression as E, Statement as S};
use gosyn::token::{LitKind, Operator};

pub(super) fn parse(text: &str) -> Option<Box<Parsed>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let file = gosyn::parse_source(text).ok()?;
    let mut scan = Scan {
        // gosyn positions count Unicode scalar values, not UTF-8 bytes.
        breaks: text
            .chars()
            .enumerate()
            .filter_map(|(i, c)| (c == '\n').then_some(i))
            .collect(),
        out: Parsed {
            package: file.pkg_name.name,
            imports: file
                .imports
                .into_iter()
                .map(|i| (i.name.map(|n| n.name), unquote(&i.path.value)))
                .collect(),
            ..Parsed::default()
        },
        refs: Vec::new(),
    };
    for decl in &file.decl {
        match decl {
            Declaration::Function(f) => {
                if let Some(body) = &f.body {
                    scan.statements(&body.list);
                    scan.out
                        .functions
                        .push((f.name.name.clone(), std::mem::take(&mut scan.refs)));
                }
            }
            Declaration::Variable(v) => {
                for spec in &v.specs {
                    scan.bind(&spec.name, &spec.values);
                    for (i, expr) in spec.values.iter().enumerate() {
                        scan.expr(expr, spec.name.get(i).map(|id| id.name.as_str()));
                    }
                    scan.refs.clear();
                }
            }
            Declaration::Const(c) => {
                for spec in &c.specs {
                    scan.bind(&spec.name, &spec.values);
                }
            }
            Declaration::Type(_) => {}
        }
    }
    Some(Box::new(scan.out))
}

fn unquote(s: &str) -> String {
    let inner = &s[1..s.len() - 1];
    if s.starts_with('`') {
        inner.to_owned()
    } else {
        inner.replace("\\\"", "\"").replace("\\\\", "\\")
    }
}

fn ident(e: &E) -> Option<&str> {
    if let E::Ident(id) = e {
        Some(&id.name)
    } else {
        None
    }
}

fn value(e: &E, depth: usize) -> Option<Value> {
    if depth > 20 {
        return None;
    }
    match e {
        E::BasicLit(l) if l.kind == LitKind::String => Some(Value::Text(unquote(&l.value))),
        E::Ident(id) => Some(Value::Name(id.name.clone())),
        E::Selector(s) if ident(&s.x) == Some("http") => Some(Value::Text(
            s.sel.name.strip_prefix("Method")?.to_ascii_uppercase(),
        )),
        E::Paren(p) => value(&p.expr, depth + 1),
        E::Operation(op) if op.op == Operator::Add => Some(Value::Add(Box::new((
            value(&op.x, depth + 1)?,
            value(op.y.as_ref()?, depth + 1)?,
        )))),
        _ => None,
    }
}

/// A scope field can contain several strings wrapped in named types, calls or
/// nested literals. Keep them separate from values used as a path or method.
fn field(e: &E) -> Option<Value> {
    if let Some(v) = value(e, 0) {
        return Some(v);
    }
    let mut scopes = Vec::new();
    collect_scopes(e, &mut scopes);
    (!scopes.is_empty()).then_some(Value::List(scopes))
}

fn collect_scopes(e: &E, scopes: &mut Vec<Value>) {
    if let Some(v) = value(e, 0) {
        scopes.push(v);
        return;
    }
    let mut visit = |e: &E| collect_scopes(e, scopes);
    match e {
        E::CompositeLit(c) => elements(&c.val, &mut visit),
        E::Call(call) => {
            visit(&call.func);
            call.args.iter().for_each(visit);
        }
        E::Selector(s) => visit(&s.x),
        E::Paren(p) => visit(&p.expr),
        E::Star(s) => visit(&s.right),
        E::Operation(op) => {
            visit(&op.x);
            if let Some(y) = &op.y {
                visit(y);
            }
        }
        E::Index(i) => {
            visit(&i.left);
            visit(&i.index);
        }
        _ => {}
    }
}

/// Visit map keys and values, including literals whose type Go infers.
fn elements(lit: &ast::LiteralValue, visit: &mut impl FnMut(&E)) {
    for item in &lit.values {
        for part in item.key.iter().chain([&item.val]) {
            match part {
                Element::Expr(e) => visit(e),
                Element::LitValue(v) => elements(v, visit),
            }
        }
    }
}

struct Scan {
    breaks: Vec<usize>,
    out: Parsed,
    refs: Vec<Reference>,
}

impl Scan {
    fn line(&self, pos: usize) -> usize {
        1 + self.breaks.partition_point(|&b| b < pos)
    }

    fn bind(&mut self, names: &[ast::Ident], values: &[E]) {
        for (id, expr) in names.iter().zip(values) {
            if let Some(v) = value(expr, 0) {
                self.out.bindings.insert(id.name.clone(), v);
            }
        }
    }

    fn literal(&mut self, lit: &ast::CompositeLit, var: Option<&str>) {
        let elements = &lit.val.values;
        let typ = match &*lit.typ {
            E::Ident(id) => id.name.clone(),
            E::Selector(s) => format!("{}.{}", ident(&s.x).unwrap_or_default(), s.sel.name),
            E::TypeMap(m) if ident(&m.key) == Some("string") && ident(&m.val) == Some("string") => {
                let pairs = elements
                    .iter()
                    .filter_map(|item| {
                        let (Some(Element::Expr(k)), Element::Expr(v)) = (&item.key, &item.val)
                        else {
                            return None;
                        };
                        Some(Command {
                            key: value(k, 0)?,
                            value: value(v, 0)?,
                            start: self.line(k.pos()),
                            end: self.line(end(v)),
                        })
                    })
                    .collect();
                self.out.maps.push(pairs);
                return;
            }
            _ => return,
        };
        let fields = elements
            .iter()
            .filter_map(|item| {
                let (Some(Element::Expr(E::Ident(k))), Element::Expr(v)) = (&item.key, &item.val)
                else {
                    return None;
                };
                Some((k.name.clone(), field(v)?))
            })
            .collect();
        self.out.literals.push(Literal {
            typ,
            fields,
            var: var.map(str::to_owned),
            start: self.line(lit.typ.pos()),
            end: self.line(lit.val.pos.1),
        });
    }

    fn expressions(&mut self, exprs: &[E]) {
        for e in exprs {
            self.expr(e, None);
        }
    }

    fn call(&mut self, call: &ast::Call, var: Option<&str>) {
        self.expr(&call.func, None);
        if ident(&call.func) == Some("new")
            && let [arg] = call.args.as_slice()
        {
            self.expr(arg, var);
        } else {
            self.expressions(&call.args);
        }
    }

    fn expr(&mut self, e: &E, var: Option<&str>) {
        match e {
            E::CompositeLit(c) => {
                self.literal(c, var);
                elements(&c.val, &mut |e| self.expr(e, None));
            }
            E::Ident(id) => self.refs.push(Reference {
                qualifier: None,
                name: id.name.clone(),
                line: self.line(id.pos),
            }),
            E::Selector(s) => {
                if let E::Ident(id) = &*s.x {
                    self.refs.push(Reference {
                        qualifier: Some(id.name.clone()),
                        name: s.sel.name.clone(),
                        line: self.line(id.pos),
                    });
                }
                self.expr(&s.x, None);
            }
            E::Paren(p) => self.expr(&p.expr, var),
            E::Operation(op) => {
                self.expr(
                    &op.x,
                    if op.op == Operator::And && op.y.is_none() {
                        var
                    } else {
                        None
                    },
                );
                if let Some(y) = &op.y {
                    self.expr(y, None)
                }
            }
            E::Star(x) => self.expr(&x.right, None),
            E::Call(c) => self.call(c, var),
            E::List(l) => self.expressions(l),
            E::FuncLit(f) => self.statements(&f.body.list),
            E::Range(r) => self.expr(&r.right, None),
            E::TypeAssert(a) => self.expr(&a.left, None),
            E::Index(i) => {
                self.expr(&i.left, None);
                self.expr(&i.index, None);
            }
            E::IndexList(i) => {
                self.expr(&i.left, None);
                self.expressions(&i.indices);
            }
            E::Slice(s) => {
                self.expr(&s.left, None);
                for i in s.index.iter().flatten() {
                    self.expr(i, None)
                }
            }
            _ => {}
        }
    }

    fn cases(&mut self, block: &ast::CaseBlock) {
        for c in &block.body {
            self.expressions(&c.list);
            self.statements(&c.body);
        }
    }

    fn statements(&mut self, stmts: &[S]) {
        for stmt in stmts {
            self.statement(stmt);
        }
    }

    fn optional(&mut self, stmt: Option<&S>) {
        if let Some(s) = stmt {
            self.statement(s)
        }
    }

    fn statement(&mut self, stmt: &S) {
        match stmt {
            S::Expr(s) => self.expr(&s.expr, None),
            S::Return(s) => self.expressions(&s.ret),
            S::Assign(s) => {
                self.expressions(&s.left);
                self.expressions(&s.right);
            }
            S::Declaration(ast::DeclStmt::Variable(v)) => {
                for spec in &v.specs {
                    self.expressions(&spec.values)
                }
            }
            S::Block(b) => self.statements(&b.list),
            S::Label(l) => self.statement(&l.stmt),
            S::IncDec(s) => self.expr(&s.expr, None),
            S::Go(s) => self.call(&s.call, None),
            S::Defer(s) => self.call(&s.call, None),
            S::Send(s) => {
                self.expr(&s.chan, None);
                self.expr(&s.value, None);
            }
            S::If(s) => {
                self.optional(s.init.as_deref());
                self.expr(&s.cond, None);
                self.statements(&s.body.list);
                self.optional(s.else_.as_deref());
            }
            S::For(s) => {
                self.optional(s.init.as_deref());
                self.optional(s.cond.as_deref());
                self.optional(s.post.as_deref());
                self.statements(&s.body.list);
            }
            S::Range(s) => {
                self.expr(&s.expr, None);
                self.statements(&s.body.list);
            }
            S::Switch(s) => {
                self.optional(s.init.as_deref());
                if let Some(e) = &s.tag {
                    self.expr(e, None);
                }
                self.cases(&s.block);
            }
            S::TypeSwitch(s) => {
                self.optional(s.init.as_deref());
                self.optional(s.tag.as_deref());
                self.cases(&s.block);
            }
            S::Select(s) => {
                for c in &s.body.body {
                    self.optional(c.comm.as_deref());
                    self.statements(&c.body);
                }
            }
            S::Empty(_) | S::Branch(_) | S::Declaration(_) => {}
        }
    }
}

/// Last character of a command string expression, including multiline raw strings.
fn end(e: &E) -> usize {
    match e {
        E::BasicLit(l) => l.pos + l.value.chars().count() - 1,
        E::Paren(p) => p.pos.1,
        E::Operation(op) if let Some(y) = &op.y => end(y),
        E::Selector(s) => s.sel.pos,
        _ => e.pos(),
    }
}
