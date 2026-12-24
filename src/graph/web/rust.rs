//! Axum router builders and direct calls of configured Rust functions.

use super::{Call, Cite, Conventions, METHODS, Parsed, Preset, Route, SourceFile};
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ExprCall, ExprMethodCall, Item, Lit, Member, UseTree};

pub(super) fn parse(f: &SourceFile, conv: &Conventions) -> Option<Parsed> {
    let file = syn::parse_file(&f.text).ok()?;
    let mut scan = Scan {
        file: &f.path,
        conv,
        router: false,
        module: String::new(),
        scope: None,
        parsed: Parsed::default(),
    };
    if !test(&file.attrs) {
        scan.items(&file.items);
    }
    Some(scan.parsed)
}

struct Scan<'a> {
    file: &'a str,
    conv: &'a Conventions,
    router: bool,
    module: String,
    scope: Option<String>,
    parsed: Parsed,
}

fn test(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        a.path().segments.last().is_some_and(|s| s.ident == "test")
            || (a.path().is_ident("cfg") && a.parse_args::<syn::Ident>().is_ok_and(|i| i == "test"))
    })
}

fn literal(expr: &Expr) -> Option<String> {
    if let Expr::Lit(l) = expr
        && let Lit::Str(s) = &l.lit
    {
        return Some(s.value());
    }
    None
}

fn method(options: Option<&Expr>) -> Option<String> {
    match options {
        None => Some("GET".into()),
        Some(Expr::Struct(s)) => {
            for field in &s.fields {
                if let Member::Named(name) = &field.member
                    && name == "method"
                {
                    return literal(&field.expr);
                }
            }
            s.rest.is_none().then(|| "GET".into())
        }
        _ => None,
    }
}

fn imports_router(tree: &UseTree) -> bool {
    match tree {
        UseTree::Group(g) => g.items.iter().any(imports_router),
        UseTree::Name(n) => n.ident == "Router",
        UseTree::Glob(_) => true,
        _ => false,
    }
}

impl Scan<'_> {
    fn items(&mut self, items: &[Item]) {
        let outer = self.router;
        self.router = items.iter().any(|item| {
            matches!(item, Item::Use(u) if !test(&u.attrs)
                && matches!(&u.tree, UseTree::Path(p)
                    if (p.ident == "axum" || (outer && p.ident == "super")) && imports_router(&p.tree)))
        });
        for item in items {
            self.visit_item(item);
        }
        self.router = outer;
    }

    fn cite(&self, start: proc_macro2::Span, end: proc_macro2::Span) -> Cite {
        Cite {
            file: self.file.to_owned(),
            start: start.start().line,
            end: end.end().line,
        }
    }

    /// The methods in `get(read).post(write)` share a path, but each has its own handler.
    fn route(&mut self, route: &ExprMethodCall) {
        let Some(mut action) = route.args.get(1) else {
            return;
        };
        let path = route.args.first().and_then(literal);
        loop {
            let (verb, args) = match action {
                Expr::Call(call) if let Expr::Path(p) = &*call.func => {
                    let Some(last) = p.path.segments.last() else {
                        return;
                    };
                    (&last.ident, &call.args)
                }
                Expr::MethodCall(call) => (&call.method, &call.args),
                _ => return,
            };
            let method = verb.to_string();
            if METHODS.contains(&method.as_str()) {
                let handler = args.first().and_then(|arg| {
                    let Expr::Path(p) = arg else { return None };
                    Some(format!("{}{}", self.module, p.path.get_ident()?).into())
                });
                self.parsed.routes.push(Route {
                    method,
                    path: path.clone(),
                    handler,
                    cite: self.cite(route.method.span(), route.paren_token.span.close()),
                });
            }
            let Expr::MethodCall(call) = action else {
                return;
            };
            action = &call.receiver;
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_mod(&mut self, item: &'ast syn::ItemMod) {
        if let Some((_, items)) = &item.content
            && !test(&item.attrs)
        {
            let len = self.module.len();
            self.module.push_str(&format!("{}::", item.ident));
            self.items(items);
            self.module.truncate(len);
        }
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        if !test(&item.attrs) {
            visit::visit_item_impl(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if !test(&item.attrs) {
            self.visit_block(&item.block);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if !test(&item.attrs) {
            let outer = self
                .scope
                .replace(format!("{}{}", self.module, item.sig.ident));
            self.visit_block(&item.block);
            self.scope = outer;
        }
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if test(&call.attrs) {
            return;
        }
        if !self.conv.clients.is_empty()
            && let Expr::Path(p) = &*call.func
            && let Some(id) = p.path.get_ident()
            && let Some(client) = self.conv.client(&id.to_string())
        {
            self.parsed.calls.push(Call {
                scope: self.scope.clone().map(Into::into),
                service: call.args.get(client.service).and_then(literal),
                path: call.args.get(client.path).and_then(literal),
                method: method(client.options.and_then(|i| call.args.get(i))),
                cite: self.cite(id.span(), call.paren_token.span.close()),
            });
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr(&mut self, mut expr: &'ast Expr) {
        // Walk each builder chain once. A method named route on an unrelated object
        // does not register a handler.
        let mut routes = Vec::new();
        while let Expr::MethodCall(call) = expr {
            if test(&call.attrs) {
                return;
            }
            for arg in &call.args {
                self.visit_expr(arg);
            }
            if call.method == "route" {
                routes.push(call);
            }
            expr = &call.receiver;
        }
        visit::visit_expr(self, expr);
        if !routes.is_empty()
            && self.conv.enabled(Preset::Axum)
            && let Expr::Call(new) = expr
            && let Expr::Path(p) = &*new.func
        {
            let parts = p.path.segments.iter().map(|s| &s.ident);
            if parts.clone().eq(["axum", "Router", "new"])
                || (self.router && parts.eq(["Router", "new"]))
            {
                for route in routes.into_iter().rev() {
                    self.route(route);
                }
            }
        }
    }
}
