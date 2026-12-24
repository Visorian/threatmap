//! FastAPI decorators on local app and router instances, and configured client calls.

use super::{
    BTreeMap, Call, Cite, Conventions, Handler, METHODS, Parsed, Preset, Route, SourceFile,
};
use ruff_python_ast::visitor::{self, Visitor};
use ruff_python_ast::{Arguments, Expr, Stmt, StmtFunctionDef};
use ruff_text_size::{Ranged, TextRange};
use std::collections::BTreeSet;

pub(super) fn parse(file: &SourceFile, conv: &Conventions) -> Option<Parsed> {
    let module = ruff_python_parser::parse_module(&file.text).ok()?;
    let mut scan = Scan {
        file,
        conv,
        newlines: file.text.match_indices('\n').map(|(i, _)| i).collect(),
        scope: None,
        parsed: Parsed::default(),
    };
    let body = &module.syntax().body;
    if conv.enabled(Preset::Fastapi) {
        scan.routes(body);
    }
    if !conv.clients.is_empty() {
        scan.visit_body(body);
    }
    Some(scan.parsed)
}

struct Scan<'a> {
    file: &'a SourceFile,
    conv: &'a Conventions,
    newlines: Vec<usize>,
    scope: Option<Handler>,
    parsed: Parsed,
}

fn literal(expr: &Expr) -> Option<&str> {
    Some(expr.as_string_literal_expr()?.value.to_str())
}

// Python permits reusing a function name after its decorator has registered it.
fn handler(f: &StmtFunctionDef) -> Handler {
    Handler {
        name: f.name.to_string(),
        offset: f.start().to_usize(),
    }
}

fn assignment(stmt: &Stmt) -> Option<(&[Expr], &Expr)> {
    match stmt {
        Stmt::Assign(a) => Some((&a.targets, &a.value)),
        Stmt::AnnAssign(a) => Some((std::slice::from_ref(&a.target), a.value.as_deref()?)),
        _ => None,
    }
}

impl Scan<'_> {
    fn cite(&self, range: TextRange) -> Cite {
        let line = |pos| self.newlines.partition_point(|&i| i < pos) + 1;
        Cite {
            file: self.file.path.clone(),
            start: line(range.start().to_usize()),
            end: line(range.end().to_usize()),
        }
    }

    fn routes(&mut self, body: &[Stmt]) {
        let mut constructors = BTreeSet::new();
        let mut routers = BTreeMap::new();
        for stmt in body {
            match stmt {
                Stmt::Import(import) => {
                    for alias in &import.names {
                        if alias.name.as_str() == "fastapi" {
                            let name = alias.asname.as_ref().unwrap_or(&alias.name);
                            constructors
                                .extend([format!("{name}.FastAPI"), format!("{name}.APIRouter")]);
                        }
                    }
                }
                Stmt::ImportFrom(import)
                    if import.level == 0
                        && import
                            .module
                            .as_ref()
                            .is_some_and(|m| m.as_str() == "fastapi") =>
                {
                    for alias in &import.names {
                        if matches!(alias.name.as_str(), "FastAPI" | "APIRouter") {
                            constructors
                                .insert(alias.asname.as_ref().unwrap_or(&alias.name).to_string());
                        }
                    }
                }
                _ if let Some((targets, value)) = assignment(stmt) => {
                    for target in targets {
                        let Some(name) = target.as_name_expr() else {
                            continue;
                        };
                        routers.remove(name.id.as_str());
                        if let Some(call) = value.as_call_expr()
                            && constructors.contains(&self.file.text[call.func.range()])
                        {
                            let args = &call.arguments;
                            let prefix = match args.find_keyword("prefix") {
                                Some(kw) => literal(&kw.value),
                                None => {
                                    (!args.keywords.iter().any(|kw| kw.arg.is_none())).then_some("")
                                }
                            };
                            routers.insert(name.id.as_str(), prefix);
                        }
                    }
                }
                Stmt::FunctionDef(f) => {
                    for decorator in &f.decorator_list {
                        if let Some(call) = decorator.expression.as_call_expr()
                            && let Some(attr) = call.func.as_attribute_expr()
                            && METHODS.contains(&attr.attr.as_str())
                            && let Some(name) = attr.value.as_name_expr()
                            && let Some(&prefix) = routers.get(name.id.as_str())
                        {
                            let path = call
                                .arguments
                                .find_argument_value("path", 0)
                                .and_then(literal);
                            self.parsed.routes.push(Route {
                                method: attr.attr.to_string(),
                                path: prefix.zip(path).map(|(p, s)| format!("{p}{s}")),
                                handler: Some(handler(f)),
                                cite: self.cite(decorator.range),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

fn method(args: &Arguments, index: Option<usize>) -> Option<String> {
    if let Some(index) = index {
        if let Some(options) = args.find_positional(index) {
            for item in options.as_dict_expr()?.items.iter().rev() {
                if literal(item.key.as_ref()?)? == "method" {
                    return literal(&item.value).map(str::to_owned);
                }
            }
        } else if !args.keywords.is_empty() || args.args.iter().any(Expr::is_starred_expr) {
            return None;
        }
    }
    Some("GET".into())
}

impl<'a> Visitor<'a> for Scan<'_> {
    fn visit_stmt(&mut self, stmt: &'a Stmt) {
        if let Stmt::FunctionDef(f) = stmt {
            let outer = self.scope.replace(handler(f));
            self.visit_body(&f.body);
            self.scope = outer;
        } else {
            visitor::walk_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'a Expr) {
        if let Expr::Call(call) = expr
            && let Some(client) = self.conv.client(&self.file.text[call.func.range()])
        {
            let arg = |i| {
                call.arguments
                    .find_positional(i)
                    .and_then(literal)
                    .map(str::to_owned)
            };
            self.parsed.calls.push(Call {
                scope: self.scope.clone(),
                service: arg(client.service),
                path: arg(client.path),
                method: method(&call.arguments, client.options),
                cite: self.cite(call.range()),
            });
        }
        visitor::walk_expr(self, expr);
    }
}
