//! The syntax tree the TypeScript rules read. Oxc's own tree borrows its arena and stays on one
//! thread, so the parts a rule reads are copied into a flat list of nodes that threads and
//! revisions share, and the arena is dropped.
//!
//! A node is named by its kind (`call_expression`, `string`). Callers' evidence digests spell
//! kinds, so renaming one makes recorded evidence lapse. A token no node covers is a child
//! without a name, which keeps operators and modifiers. A type is one node of kind `type`
//! without children, since no rule reads into it, and comments are ranges beside the tree.

use oxc_allocator::Allocator;
use oxc_ast::{AstKind, ast::*};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::{ParseOptions, Parser, Token, config::TokensParserConfig};
use oxc_span::{GetSpan, SourceType, Span};
use oxc_syntax::scope::ScopeFlags;
use std::ops::Range;

/// The stack a parse may need for each byte of its text: Oxc recurses at every level of nesting,
/// and a level can be one byte. The deepest forms, unclosed brackets, were measured at 1120 bytes
/// in a release build and 4992 in a debug build.
pub(super) const STACK_PER_BYTE: usize = if cfg!(debug_assertions) { 8192 } else { 2048 };
/// The stack a parse needs whatever its text.
const STACK: usize = 1 << 20;

/// What a child is to its parent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum F {
    Alias,
    Alternative,
    Arguments,
    Body,
    Condition,
    Consequence,
    Declaration,
    Function,
    Index,
    Initializer,
    Key,
    Left,
    Name,
    Object,
    Operator,
    Parameter,
    Parameters,
    Pattern,
    Property,
    Right,
    Source,
    Value,
}

/// A node with its place in the list, where the nodes below it follow it.
struct Data {
    /// For a token, its text if [`TOKENS`] lists it, else empty.
    kind: &'static str,
    named: bool,
    field: Option<F>,
    start: u32,
    end: u32,
    parent: u32,
    /// The first node after those below it.
    after: u32,
}

/// The tokens a rule tells apart by kind.
const TOKENS: [&str; 12] = [
    "const", "let", "var", "using", "type", "typeof", "default", "get", "set", "?.", ",", ";",
];

pub struct Tree {
    nodes: Vec<Data>,
    /// The offset each line starts at.
    lines: Vec<u32>,
    comments: Vec<Range<usize>>,
    broken: bool,
}

/// A node of a tree.
#[derive(Clone, Copy)]
pub struct Node<'t> {
    tree: &'t Tree,
    i: usize,
}

impl PartialEq for Node<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.tree, other.tree) && self.i == other.i
    }
}

impl Tree {
    pub fn root(&self) -> Node<'_> {
        Node { tree: self, i: 0 }
    }

    /// The node with the id `id`, which it has in every tree of the same text.
    pub fn node(&self, id: usize) -> Node<'_> {
        Node { tree: self, i: id }
    }

    /// Whether the text has a syntax error. The tree then lacks what the parser gave up on,
    /// which can be all of it.
    pub fn is_broken(&self) -> bool {
        self.broken
    }

    pub fn comments(&self) -> &[Range<usize>] {
        &self.comments
    }

    /// The line of the byte at `at`, from 1.
    fn line(&self, at: u32) -> usize {
        self.lines.partition_point(|&l| l <= at)
    }

    /// The deepest node over the byte at `at`.
    pub fn at(&self, at: usize) -> Node<'_> {
        let mut n = self.root();
        while let Some(k) = n.children().find(|k| k.byte_range().contains(&at)) {
            n = k;
        }
        n
    }
}

impl<'t> Node<'t> {
    fn data(self) -> &'t Data {
        &self.tree.nodes[self.i]
    }

    pub fn id(self) -> usize {
        self.i
    }

    pub fn kind(self) -> &'static str {
        self.data().kind
    }

    /// Whether it is a node rather than a token.
    pub fn is_named(self) -> bool {
        self.data().named
    }

    pub fn start_byte(self) -> usize {
        self.data().start as usize
    }

    pub fn end_byte(self) -> usize {
        self.data().end as usize
    }

    pub fn byte_range(self) -> Range<usize> {
        self.start_byte()..self.end_byte()
    }

    /// Its first and last line, from 1.
    pub fn lines(self) -> (usize, usize) {
        let d = self.data();
        (self.tree.line(d.start), self.tree.line(d.end))
    }

    pub fn parent(self) -> Option<Node<'t>> {
        (self.i > 0).then(|| self.tree.node(self.data().parent as usize))
    }

    /// Its children, tokens included.
    pub fn children(self) -> impl Iterator<Item = Node<'t>> {
        let end = self.data().after as usize;
        let within = move |i: usize| (i < end).then(|| self.tree.node(i));
        std::iter::successors(within(self.i + 1), move |k| within(k.data().after as usize))
    }

    pub fn named_children(self) -> impl Iterator<Item = Node<'t>> {
        self.children().filter(|k| k.is_named())
    }

    pub fn first_named(self) -> Option<Node<'t>> {
        self.named_children().next()
    }

    /// Its child in the field `f`.
    pub fn field(self, f: F) -> Option<Node<'t>> {
        self.children().find(|k| k.data().field == Some(f))
    }

    /// Every node of one of the kinds `kinds` from it down, in source order.
    pub fn all_of(self, kinds: &[&str]) -> impl Iterator<Item = Node<'t>> {
        (self.i..self.data().after as usize)
            .map(|i| self.tree.node(i))
            .filter(|n| n.is_named() && kinds.contains(&n.kind()))
    }
}

/// The syntax tree of `src`, read as TypeScript, with JSX if `jsx`.
///
/// It is parsed on a thread of its own whose stack holds any nesting its length allows: running
/// out of stack would end the process, and no error could be reported. A text of several
/// megabytes the system has no such stack for counts as broken.
pub fn parse(src: &str, jsx: bool) -> Tree {
    with_parse_stack(src, STACK_PER_BYTE, || lowered(src, jsx)).unwrap_or_else(|| Tree {
        broken: true,
        ..lowered("", jsx)
    })
}

/// Parse and visit recursive syntax trees on a stack sized for the input.
/// Return no result if the system cannot allocate the thread.
pub(super) fn with_parse_stack<T: Send>(
    src: &str,
    stack_per_byte: usize,
    parse: impl FnOnce() -> T + Send,
) -> Option<T> {
    std::thread::scope(|s| {
        let parsing = std::thread::Builder::new()
            .stack_size(src.len().checked_mul(stack_per_byte)?.checked_add(STACK)?)
            .spawn_scoped(s, parse)
            .ok()?;
        Some(
            parsing
                .join()
                .unwrap_or_else(|p| std::panic::resume_unwind(p)),
        )
    })
}

fn lowered(src: &str, jsx: bool) -> Tree {
    let arena = Allocator::default();
    // A script without `import` or `export` may be CommonJS, which is not strict.
    let source = SourceType::ts().with_unambiguous(true).with_jsx(jsx);
    let parsed = Parser::new(&arena, src, source)
        .with_options(ParseOptions {
            allow_return_outside_function: true,
            ..ParseOptions::default()
        })
        .with_config(TokensParserConfig)
        .parse();
    let mut l = Lowering {
        src,
        tokens: &parsed.tokens,
        next: 0,
        nodes: Vec::with_capacity(parsed.tokens.len() * 2),
        open: Vec::new(),
        field: None,
    };
    let whole = Span::new(0, u32::try_from(src.len()).unwrap_or(u32::MAX));
    l.node("program", whole, |l| {
        l.visit_directives(&parsed.program.directives);
        l.visit_statements(&parsed.program.body);
    });
    Tree {
        nodes: l.nodes,
        lines: std::iter::once(0)
            .chain(
                (1..)
                    .zip(src.bytes())
                    .filter(|(_, b)| *b == b'\n')
                    .map(|(i, _)| i),
            )
            .collect(),
        comments: parsed
            .program
            .comments
            .iter()
            .map(|c| c.span.start as usize..c.span.end as usize)
            .collect(),
        broken: parsed.fatal_error || !parsed.diagnostics.is_empty(),
    }
}

/// Copies Oxc's tree in source order.
struct Lowering<'s> {
    src: &'s str,
    tokens: &'s [Token],
    /// The first token no node holds yet.
    next: usize,
    nodes: Vec<Data>,
    /// The nodes around the one read, outermost first.
    open: Vec<u32>,
    /// The field of the node read next.
    field: Option<F>,
}

impl Lowering<'_> {
    fn push(&mut self, kind: &'static str, named: bool, span: Span) -> u32 {
        let i = u32::try_from(self.nodes.len()).expect("a script has fewer nodes than 2^32");
        self.nodes.push(Data {
            kind,
            named,
            field: self.field.take(),
            start: span.start,
            end: span.end,
            parent: self.open.last().copied().unwrap_or(0),
            after: i + 1,
        });
        i
    }

    /// Adds the tokens before `at` that no node holds to the node being read.
    fn tokens_before(&mut self, at: u32) {
        let field = self.field.take();
        while let Some(t) = self.tokens.get(self.next).filter(|t| t.start() < at) {
            self.next += 1;
            // The end of the file is a token without text.
            if t.end() > t.start() {
                let text = &self.src[t.start() as usize..t.end() as usize];
                let kind = TOKENS.iter().find(|k| **k == text).copied();
                self.push(kind.unwrap_or(""), false, t.span());
            }
        }
        self.field = field;
    }

    fn skip_tokens(&mut self, to: u32) {
        while self.tokens.get(self.next).is_some_and(|t| t.start() < to) {
            self.next += 1;
        }
    }

    fn open(&mut self, kind: &'static str, span: Span) {
        self.tokens_before(span.start);
        let i = self.push(kind, true, span);
        self.open.push(i);
    }

    fn close(&mut self) {
        let Some(&i) = self.open.last() else { return };
        self.tokens_before(self.nodes[i as usize].end);
        self.open.pop();
        self.nodes[i as usize].after = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
    }

    /// A node whose children `inner` reads.
    fn node(&mut self, kind: &'static str, span: Span, inner: impl FnOnce(&mut Self)) {
        self.open(kind, span);
        inner(self);
        self.close();
    }

    /// A node without children.
    fn leaf(&mut self, kind: &'static str, span: Span) {
        self.tokens_before(span.start);
        self.push(kind, true, span);
        self.skip_tokens(span.end);
    }

    /// Puts the node read next in the field `f`.
    fn at(&mut self, f: F) -> &mut Self {
        self.field = Some(f);
        self
    }

    /// The first token from `from` on that reads `text`, before `to`.
    fn token(&self, text: &str, from: u32, to: u32) -> Option<Span> {
        self.tokens[self.tokens.partition_point(|t| t.start() < from)..]
            .iter()
            .map(Token::span)
            .take_while(|s| s.start < to)
            .find(|s| &self.src[s.start as usize..s.end as usize] == text)
    }

    /// Where the last token before `at` starts.
    fn token_before(&self, at: u32) -> u32 {
        let i = self.tokens.partition_point(|t| t.start() < at);
        i.checked_sub(1).map_or(at, |i| self.tokens[i].start())
    }

    /// The first token from `from` on.
    fn token_from(&self, from: u32) -> Option<Span> {
        let i = self.tokens.partition_point(|t| t.start() < from);
        self.tokens.get(i).map(Token::span)
    }

    /// The braces between `from` and `to`.
    fn braces(&self, from: u32, to: u32) -> Option<Span> {
        let open = self.token("{", from, to)?;
        let close = self.token("}", open.end, to)?;
        Some(Span::new(open.start, close.end))
    }

    /// The operator of the expression being read, after `from`.
    fn operator(&mut self, from: u32) {
        if let Some(span) = self.token_from(from) {
            self.tokens_before(span.start);
            self.at(F::Operator).push("", false, span);
            self.skip_tokens(span.end);
        }
    }

    /// A declaration that has a name but no value at run time.
    fn erased(&mut self, kind: &'static str, span: Span, name: Option<Span>) {
        self.node(kind, span, |l| {
            if let Some(name) = name {
                l.at(F::Name).leaf("type_identifier", name);
            }
            l.skip_tokens(span.end);
        });
    }

    fn module_name(&mut self, n: &ModuleExportName) {
        let string = matches!(n, ModuleExportName::StringLiteral(_));
        self.leaf(if string { "string" } else { "identifier" }, n.span());
    }

    /// The clause of an export statement between `from` and `to`.
    fn export_clause(&mut self, specifiers: &[ExportSpecifier], from: u32, to: u32) {
        let Some(braces) = self.braces(from, to) else {
            return;
        };
        self.node("export_clause", braces, |l| {
            for s in specifiers {
                l.node("export_specifier", s.span, |l| {
                    l.at(F::Name).module_name(&s.local);
                    if s.local.span() != s.exported.span() {
                        l.at(F::Alias).module_name(&s.exported);
                    }
                });
            }
        });
    }
}

fn is_declare(d: &Declaration) -> bool {
    match d {
        Declaration::VariableDeclaration(x) => x.declare,
        Declaration::FunctionDeclaration(x) => x.declare,
        Declaration::ClassDeclaration(x) => x.declare,
        Declaration::TSEnumDeclaration(x) => x.declare,
        Declaration::TSTypeAliasDeclaration(x) => x.declare,
        Declaration::TSInterfaceDeclaration(x) => x.declare,
        Declaration::TSNamespaceDeclaration(x) => x.declare,
        Declaration::TSExternalModuleDeclaration(x) => x.declare,
        Declaration::TSGlobalDeclaration(x) => x.declare,
        Declaration::TSImportEqualsDeclaration(_) => false,
    }
}

/// The kind of the node Oxc calls `k`, for one whose children need no field. `None` for one
/// that holds nothing but its child.
fn kind(k: AstKind) -> Option<&'static str> {
    Some(match k {
        AstKind::ChainExpression(_) | AstKind::Elision(_) | AstKind::JSXEmptyExpression(_) => {
            return None;
        }
        AstKind::ArrayAssignmentTarget(_) | AstKind::ArrayPattern(_) => "array_pattern",
        AstKind::ArrayExpression(_) => "array",
        AstKind::AssignmentTargetRest(_) | AstKind::BindingRestElement(_) => "rest_pattern",
        AstKind::AwaitExpression(_) => "await_expression",
        AstKind::BlockStatement(_) | AstKind::FunctionBody(_) | AstKind::TSModuleBlock(_) => {
            "statement_block"
        }
        AstKind::BreakStatement(_) => "break_statement",
        AstKind::ClassBody(_) => "class_body",
        AstKind::ContinueStatement(_) => "continue_statement",
        AstKind::DebuggerStatement(_) => "debugger_statement",
        AstKind::Decorator(_) => "decorator",
        AstKind::Directive(_) | AstKind::ExpressionStatement(_) => "expression_statement",
        AstKind::DoWhileStatement(_) => "do_statement",
        AstKind::EmptyStatement(_) => "empty_statement",
        AstKind::IfStatement(_) => "if_statement",
        AstKind::ImportAttribute(_) | AstKind::WithClause(_) => "import_attribute",
        AstKind::JSXAttribute(_) => "jsx_attribute",
        AstKind::JSXClosingElement(_) | AstKind::JSXClosingFragment(_) => "jsx_closing_element",
        AstKind::JSXElement(_) | AstKind::JSXFragment(_) => "jsx_element",
        AstKind::JSXExpressionContainer(_)
        | AstKind::JSXSpreadAttribute(_)
        | AstKind::JSXSpreadChild(_) => "jsx_expression",
        AstKind::JSXNamespacedName(_) => "jsx_namespace_name",
        AstKind::JSXOpeningElement(_) | AstKind::JSXOpeningFragment(_) => "jsx_opening_element",
        AstKind::LabeledStatement(_) => "labeled_statement",
        AstKind::NewTarget(_) | AstKind::ImportMeta(_) => "meta_property",
        AstKind::ObjectAssignmentTarget(_) | AstKind::ObjectPattern(_) => "object_pattern",
        AstKind::ObjectExpression(_) => "object",
        AstKind::ParenthesizedExpression(_) => "parenthesized_expression",
        AstKind::ReturnStatement(_) => "return_statement",
        AstKind::SequenceExpression(_) => "sequence_expression",
        AstKind::SpreadElement(_) => "spread_element",
        AstKind::TSAsExpression(_) => "as_expression",
        AstKind::TSEnumBody(_) => "enum_body",
        AstKind::TSEnumMember(_) => "enum_assignment",
        AstKind::TSExportAssignment(_) | AstKind::TSNamespaceExportDeclaration(_) => {
            "export_statement"
        }
        AstKind::TSInstantiationExpression(_) => "instantiation_expression",
        AstKind::TSNonNullExpression(_) => "non_null_expression",
        AstKind::TSSatisfiesExpression(_) => "satisfies_expression",
        AstKind::TSTypeAssertion(_) => "type_assertion",
        AstKind::ThrowStatement(_) => "throw_statement",
        AstKind::TryStatement(_) => "try_statement",
        AstKind::UpdateExpression(_) => "update_expression",
        AstKind::WhileStatement(_) => "while_statement",
        AstKind::WithStatement(_) => "with_statement",
        AstKind::YieldExpression(_) => "yield_expression",
        // Its tokens and children still tell it apart.
        _ => "other",
    })
}

impl<'a> Visit<'a> for Lowering<'_> {
    fn enter_node(&mut self, k: AstKind<'a>) {
        if let Some(kind) = kind(k) {
            self.open(kind, k.span());
        }
    }

    fn leave_node(&mut self, k: AstKind<'a>) {
        if kind(k).is_some() {
            self.close();
        }
    }

    // ---- names and literals -------------------------------------------------------------------

    fn visit_identifier_reference(&mut self, x: &IdentifierReference<'a>) {
        let undefined = x.name == "undefined";
        self.leaf(if undefined { "undefined" } else { "identifier" }, x.span);
    }

    fn visit_binding_identifier(&mut self, x: &BindingIdentifier<'a>) {
        self.leaf("identifier", x.span);
    }

    /// The name of a property: every other name Oxc reads as one is read with its parent.
    fn visit_identifier_name(&mut self, x: &IdentifierName<'a>) {
        self.leaf("property_identifier", x.span);
    }

    fn visit_private_identifier(&mut self, x: &PrivateIdentifier<'a>) {
        self.leaf("private_property_identifier", x.span);
    }

    fn visit_label_identifier(&mut self, x: &LabelIdentifier<'a>) {
        self.leaf("statement_identifier", x.span);
    }

    fn visit_this_expression(&mut self, x: &ThisExpression) {
        self.leaf("this", x.span);
    }

    fn visit_super(&mut self, x: &Super) {
        self.leaf("super", x.span);
    }

    fn visit_null_literal(&mut self, x: &NullLiteral) {
        self.leaf("null", x.span);
    }

    fn visit_boolean_literal(&mut self, x: &BooleanLiteral) {
        self.leaf(if x.value { "true" } else { "false" }, x.span);
    }

    fn visit_numeric_literal(&mut self, x: &NumericLiteral<'a>) {
        self.leaf("number", x.span);
    }

    fn visit_big_int_literal(&mut self, x: &BigIntLiteral<'a>) {
        self.leaf("number", x.span);
    }

    fn visit_reg_exp_literal(&mut self, x: &RegExpLiteral<'a>) {
        self.leaf("regex", x.span);
    }

    fn visit_string_literal(&mut self, x: &StringLiteral<'a>) {
        self.leaf("string", x.span);
    }

    /// Its children are its substitutions; the text between them is literal.
    fn visit_template_literal(&mut self, x: &TemplateLiteral<'a>) {
        self.node("template_string", x.span, |l| {
            for (e, around) in x.expressions.iter().zip(x.quasis.windows(2)) {
                let span = Span::new(around[0].span.end, around[1].span.start);
                l.skip_tokens(e.span().start);
                l.push_substitution(span, |l| l.visit_expression(e));
            }
            l.skip_tokens(x.span.end);
        });
    }

    // ---- types --------------------------------------------------------------------------------

    fn visit_ts_type(&mut self, x: &TSType<'a>) {
        self.leaf("type", x.span());
    }

    fn visit_ts_type_annotation(&mut self, x: &TSTypeAnnotation<'a>) {
        self.leaf("type", x.span);
    }

    fn visit_ts_type_parameter_instantiation(&mut self, x: &TSTypeParameterInstantiation<'a>) {
        self.leaf("type", x.span);
    }

    fn visit_ts_type_parameter_declaration(&mut self, x: &TSTypeParameterDeclaration<'a>) {
        self.leaf("type", x.span);
    }

    fn visit_ts_class_implements_list(
        &mut self,
        x: &oxc_allocator::Vec<'a, TSClassImplements<'a>>,
    ) {
        if let (Some(first), Some(last)) = (x.first(), x.last()) {
            // The keyword too.
            let start = self.token_before(first.span.start);
            self.leaf("type", Span::new(start, last.span.end));
        }
    }

    fn visit_ts_index_signature(&mut self, x: &TSIndexSignature<'a>) {
        self.leaf("type", x.span);
    }

    fn visit_ts_interface_declaration(&mut self, x: &TSInterfaceDeclaration<'a>) {
        self.erased("interface_declaration", x.span, Some(x.id.span));
    }

    fn visit_ts_type_alias_declaration(&mut self, x: &TSTypeAliasDeclaration<'a>) {
        self.erased("type_alias_declaration", x.span, Some(x.id.span));
    }

    // ---- expressions --------------------------------------------------------------------------

    fn visit_call_expression(&mut self, x: &CallExpression<'a>) {
        self.node("call_expression", x.span, |l| {
            l.at(F::Function).visit_expression(&x.callee);
            if let Some(t) = &x.type_arguments {
                l.visit_ts_type_parameter_instantiation(t);
            }
            let from = x
                .type_arguments
                .as_ref()
                .map_or(x.callee.span().end, |t| t.span.end);
            l.arguments(&x.arguments, from, x.span.end);
        });
    }

    fn visit_new_expression(&mut self, x: &NewExpression<'a>) {
        self.node("new_expression", x.span, |l| {
            l.visit_expression(&x.callee);
            if let Some(t) = &x.type_arguments {
                l.visit_ts_type_parameter_instantiation(t);
            }
            let from = x
                .type_arguments
                .as_ref()
                .map_or(x.callee.span().end, |t| t.span.end);
            l.arguments(&x.arguments, from, x.span.end);
        });
    }

    /// A tag is called with its template.
    fn visit_tagged_template_expression(&mut self, x: &TaggedTemplateExpression<'a>) {
        self.node("call_expression", x.span, |l| {
            l.at(F::Function).visit_expression(&x.tag);
            if let Some(t) = &x.type_arguments {
                l.visit_ts_type_parameter_instantiation(t);
            }
            l.at(F::Arguments).visit_template_literal(&x.quasi);
        });
    }

    /// `import(...)` is a call of `import`.
    fn visit_import_expression(&mut self, x: &ImportExpression<'a>) {
        self.node("call_expression", x.span, |l| {
            let import = Span::sized(x.span.start, 6);
            l.at(F::Function).node("import", import, |_| {});
            let Some(open) = l.token("(", import.end, x.span.end) else {
                return;
            };
            let arguments = Span::new(open.start, x.span.end);
            l.at(F::Arguments).node("arguments", arguments, |l| {
                l.visit_expression(&x.source);
                if let Some(o) = &x.options {
                    l.visit_expression(o);
                }
            });
        });
    }

    fn visit_static_member_expression(&mut self, x: &StaticMemberExpression<'a>) {
        self.node("member_expression", x.span, |l| {
            l.at(F::Object).visit_expression(&x.object);
            l.at(F::Property).visit_identifier_name(&x.property);
        });
    }

    fn visit_private_field_expression(&mut self, x: &PrivateFieldExpression<'a>) {
        self.node("member_expression", x.span, |l| {
            l.at(F::Object).visit_expression(&x.object);
            l.at(F::Property).visit_private_identifier(&x.field);
        });
    }

    fn visit_computed_member_expression(&mut self, x: &ComputedMemberExpression<'a>) {
        self.node("subscript_expression", x.span, |l| {
            l.at(F::Object).visit_expression(&x.object);
            l.at(F::Index).visit_expression(&x.expression);
        });
    }

    fn visit_unary_expression(&mut self, x: &UnaryExpression<'a>) {
        self.node("unary_expression", x.span, |l| {
            l.operator(x.span.start);
            l.visit_expression(&x.argument);
        });
    }

    fn visit_binary_expression(&mut self, x: &BinaryExpression<'a>) {
        self.node("binary_expression", x.span, |l| {
            l.at(F::Left).visit_expression(&x.left);
            l.operator(x.left.span().end);
            l.at(F::Right).visit_expression(&x.right);
        });
    }

    fn visit_logical_expression(&mut self, x: &LogicalExpression<'a>) {
        self.node("binary_expression", x.span, |l| {
            l.at(F::Left).visit_expression(&x.left);
            l.operator(x.left.span().end);
            l.at(F::Right).visit_expression(&x.right);
        });
    }

    fn visit_private_in_expression(&mut self, x: &PrivateInExpression<'a>) {
        self.node("binary_expression", x.span, |l| {
            l.at(F::Left).visit_private_identifier(&x.left);
            l.operator(x.left.span.end);
            l.at(F::Right).visit_expression(&x.right);
        });
    }

    fn visit_conditional_expression(&mut self, x: &ConditionalExpression<'a>) {
        self.node("ternary_expression", x.span, |l| {
            l.at(F::Condition).visit_expression(&x.test);
            l.at(F::Consequence).visit_expression(&x.consequent);
            l.at(F::Alternative).visit_expression(&x.alternate);
        });
    }

    fn visit_assignment_expression(&mut self, x: &AssignmentExpression<'a>) {
        let kind = if x.operator.is_assign() {
            "assignment_expression"
        } else {
            "augmented_assignment_expression"
        };
        self.node(kind, x.span, |l| {
            l.at(F::Left).visit_assignment_target(&x.left);
            l.at(F::Right).visit_expression(&x.right);
        });
    }

    fn visit_object_property(&mut self, x: &ObjectProperty<'a>) {
        if x.shorthand {
            self.leaf("shorthand_property_identifier", x.span);
            return;
        }
        self.node("pair", x.span, |l| {
            l.key(F::Key, &x.key);
            l.at(F::Value).visit_expression(&x.value);
        });
    }

    fn visit_object_method_property(&mut self, x: &ObjectMethodProperty<'a>) {
        self.node("method_definition", x.span, |l| {
            l.key(F::Name, &x.key);
            l.function(&x.value);
        });
    }

    fn visit_jsx_element(&mut self, x: &JSXElement<'a>) {
        if x.closing_element.is_some() {
            walk::walk_jsx_element(self, x);
            return;
        }
        self.node("jsx_self_closing_element", x.span, |l| {
            l.visit_jsx_element_name(&x.opening_element.name);
            if let Some(t) = &x.opening_element.type_arguments {
                l.visit_ts_type_parameter_instantiation(t);
            }
            l.visit_jsx_attribute_items(&x.opening_element.attributes);
        });
    }

    fn visit_jsx_member_expression(&mut self, x: &JSXMemberExpression<'a>) {
        self.node("member_expression", x.span, |l| {
            l.at(F::Object)
                .visit_jsx_member_expression_object(&x.object);
            l.at(F::Property)
                .leaf("property_identifier", x.property.span);
        });
    }

    fn visit_jsx_attribute_name(&mut self, x: &JSXAttributeName<'a>) {
        self.leaf("property_identifier", x.span());
    }

    /// A string attribute has no escapes.
    fn visit_jsx_attribute_value(&mut self, x: &JSXAttributeValue<'a>) {
        if let JSXAttributeValue::StringLiteral(s) = x {
            self.leaf("jsx_string", s.span);
        } else {
            walk::walk_jsx_attribute_value(self, x);
        }
    }

    fn visit_jsx_identifier(&mut self, x: &JSXIdentifier<'a>) {
        self.leaf("identifier", x.span);
    }

    /// Whitespace with a line break only lays the source out.
    fn visit_jsx_text(&mut self, x: &JSXText<'a>) {
        if x.value.contains('\n') && x.value.trim().is_empty() {
            self.skip_tokens(x.span.end);
        } else {
            self.leaf("jsx_text", x.span);
        }
    }

    // ---- patterns -----------------------------------------------------------------------------

    fn visit_assignment_pattern(&mut self, x: &AssignmentPattern<'a>) {
        self.node("assignment_pattern", x.span, |l| {
            l.at(F::Left).visit_binding_pattern(&x.left);
            l.at(F::Right).visit_expression(&x.right);
        });
    }

    fn visit_assignment_target_with_default(&mut self, x: &AssignmentTargetWithDefault<'a>) {
        self.node("assignment_pattern", x.span, |l| {
            l.at(F::Left).visit_assignment_target(&x.binding);
            l.at(F::Right).visit_expression(&x.init);
        });
    }

    fn visit_binding_property(&mut self, x: &BindingProperty<'a>) {
        if x.shorthand {
            let default = match &x.value {
                BindingPattern::AssignmentPattern(p) => Some(&p.right),
                _ => None,
            };
            self.shorthand_pattern(x.span, x.key.span(), default);
            return;
        }
        self.node("pair_pattern", x.span, |l| {
            l.key(F::Key, &x.key);
            l.at(F::Value).visit_binding_pattern(&x.value);
        });
    }

    fn visit_assignment_target_property_identifier(
        &mut self,
        x: &AssignmentTargetPropertyIdentifier<'a>,
    ) {
        self.shorthand_pattern(x.span, x.binding.span, x.init.as_ref());
    }

    fn visit_assignment_target_property_property(
        &mut self,
        x: &AssignmentTargetPropertyProperty<'a>,
    ) {
        self.node("pair_pattern", x.span, |l| {
            l.key(F::Key, &x.name);
            l.at(F::Value)
                .visit_assignment_target_maybe_default(&x.binding);
        });
    }

    // ---- functions and classes ----------------------------------------------------------------

    fn visit_function(&mut self, x: &Function<'a>, _: ScopeFlags) {
        let name = x.id.as_ref().map(|i| i.span);
        if x.body.is_none() {
            self.erased("function_signature", x.span, name);
            return;
        }
        let declaration = x.r#type == FunctionType::FunctionDeclaration;
        let kind = match (declaration, x.generator) {
            (true, false) => "function_declaration",
            (true, true) => "generator_function_declaration",
            (false, false) => "function_expression",
            (false, true) => "generator_function",
        };
        self.node(kind, x.span, |l| {
            if let Some(name) = name {
                l.at(F::Name).leaf("identifier", name);
            }
            l.function(x);
        });
    }

    fn visit_arrow_function_expression(&mut self, x: &ArrowFunctionExpression<'a>) {
        self.node("arrow_function", x.span, |l| {
            if let Some(t) = &x.type_parameters {
                l.visit_ts_type_parameter_declaration(t);
            }
            match x.params.items.first() {
                // `x => ...`, without parentheses.
                Some(p) if l.src.as_bytes()[x.params.span.start as usize] != b'(' => {
                    l.at(F::Parameter).visit_binding_pattern(&p.pattern);
                }
                _ => l.parameters(&x.params, None),
            }
            if let Some(t) = &x.return_type {
                l.visit_ts_type_annotation(t);
            }
            l.at(F::Body).visit_arrow_function_body(&x.body);
        });
    }

    fn visit_formal_parameter(&mut self, x: &FormalParameter<'a>) {
        let kind = if x.optional {
            "optional_parameter"
        } else {
            "required_parameter"
        };
        self.node(kind, x.span, |l| {
            l.visit_decorators(&x.decorators);
            l.at(F::Pattern).visit_binding_pattern(&x.pattern);
            if let Some(t) = &x.type_annotation {
                l.visit_ts_type_annotation(t);
            }
            if let Some(v) = &x.initializer {
                l.at(F::Value).visit_expression(v);
            }
        });
    }

    fn visit_formal_parameter_rest(&mut self, x: &FormalParameterRest<'a>) {
        self.node("required_parameter", x.span, |l| {
            l.visit_decorators(&x.decorators);
            l.at(F::Pattern).visit_binding_rest_element(&x.rest);
            if let Some(t) = &x.type_annotation {
                l.visit_ts_type_annotation(t);
            }
        });
    }

    fn visit_ts_this_parameter(&mut self, x: &TSThisParameter<'a>) {
        self.node("required_parameter", x.span, |l| {
            l.at(F::Pattern).leaf("this", x.this_span);
            if let Some(t) = &x.type_annotation {
                l.visit_ts_type_annotation(t);
            }
        });
    }

    fn visit_class(&mut self, x: &Class<'a>) {
        let kind = match x.r#type {
            ClassType::ClassExpression => "class",
            ClassType::ClassDeclaration if x.r#abstract => "abstract_class_declaration",
            ClassType::ClassDeclaration => "class_declaration",
        };
        self.node(kind, x.span, |l| {
            l.visit_decorators(&x.decorators);
            if let Some(name) = &x.id {
                l.at(F::Name).leaf("type_identifier", name.span);
            }
            if let Some(t) = &x.type_parameters {
                l.visit_ts_type_parameter_declaration(t);
            }
            if let Some(h) = &x.heritage {
                l.visit_class_heritage(h);
            }
            l.visit_ts_class_implements_list(&x.implements);
            l.at(F::Body).visit_class_body(&x.body);
        });
    }

    fn visit_method_definition(&mut self, x: &MethodDefinition<'a>) {
        if x.value.body.is_none() {
            self.leaf("type", x.span);
            return;
        }
        // A shape gives a method by its key alone, so its decorators stand before it.
        self.visit_decorators(&x.decorators);
        let decorated = x
            .decorators
            .last()
            .and_then(|d| self.token_from(d.span.end));
        let start = decorated.map_or(x.span.start, |t| t.start);
        self.node("method_definition", Span::new(start, x.span.end), |l| {
            l.key(F::Name, &x.key);
            l.function(&x.value);
        });
    }

    fn visit_static_block(&mut self, x: &StaticBlock<'a>) {
        self.node("class_static_block", x.span, |l| {
            let open = l.token("{", x.span.start, x.span.end);
            let block = Span::new(open.map_or(x.span.start, |t| t.start), x.span.end);
            l.node("statement_block", block, |l| l.visit_statements(&x.body));
        });
    }

    fn visit_property_definition(&mut self, x: &PropertyDefinition<'a>) {
        self.class_field(
            x.span,
            &x.decorators,
            &x.key,
            x.type_annotation.as_deref(),
            x.value.as_ref(),
        );
    }

    fn visit_accessor_property(&mut self, x: &AccessorProperty<'a>) {
        self.class_field(
            x.span,
            &x.decorators,
            &x.key,
            x.type_annotation.as_deref(),
            x.value.as_ref(),
        );
    }

    // ---- statements ---------------------------------------------------------------------------

    fn visit_statement(&mut self, x: &Statement<'a>) {
        match x.as_declaration() {
            Some(d) => self.visit_declaration(d),
            None => walk::walk_statement(self, x),
        }
    }

    fn visit_declaration(&mut self, x: &Declaration<'a>) {
        if is_declare(x) {
            self.node("ambient_declaration", x.span(), |l| {
                walk::walk_declaration(l, x)
            });
        } else {
            walk::walk_declaration(self, x);
        }
    }

    fn visit_variable_declaration(&mut self, x: &VariableDeclaration<'a>) {
        let var = x.kind == VariableDeclarationKind::Var;
        let kind = if var {
            "variable_declaration"
        } else {
            "lexical_declaration"
        };
        self.node(kind, x.span, |l| {
            l.visit_variable_declarators(&x.declarations)
        });
    }

    fn visit_variable_declarator(&mut self, x: &VariableDeclarator<'a>) {
        self.node("variable_declarator", x.span, |l| {
            l.at(F::Name).visit_binding_pattern(&x.id);
            if let Some(t) = &x.type_annotation {
                l.visit_ts_type_annotation(t);
            }
            if let Some(v) = &x.init {
                l.at(F::Value).visit_expression(v);
            }
        });
    }

    fn visit_for_statement(&mut self, x: &ForStatement<'a>) {
        self.node("for_statement", x.span, |l| {
            if let Some(i) = &x.init {
                l.at(F::Initializer).visit_for_statement_init(i);
            }
            for e in x.test.iter().chain(&x.update) {
                l.visit_expression(e);
            }
            l.visit_statement(&x.body);
        });
    }

    fn visit_for_in_statement(&mut self, x: &ForInStatement<'a>) {
        self.for_each(x.span, &x.left, &x.right, &x.body);
    }

    fn visit_for_of_statement(&mut self, x: &ForOfStatement<'a>) {
        self.for_each(x.span, &x.left, &x.right, &x.body);
    }

    fn visit_switch_statement(&mut self, x: &SwitchStatement<'a>) {
        self.node("switch_statement", x.span, |l| {
            l.at(F::Value).visit_expression(&x.discriminant);
            let open = l.token("{", x.discriminant.span().end, x.span.end);
            let body = Span::new(open.map_or(x.span.end, |s| s.start), x.span.end);
            l.at(F::Body)
                .node("switch_body", body, |l| l.visit_switch_cases(&x.cases));
        });
    }

    fn visit_switch_case(&mut self, x: &SwitchCase<'a>) {
        let kind = if x.test.is_some() {
            "switch_case"
        } else {
            "switch_default"
        };
        self.node(kind, x.span, |l| {
            if let Some(t) = &x.test {
                l.at(F::Value).visit_expression(t);
            }
            l.visit_statements(&x.consequent);
        });
    }

    fn visit_catch_clause(&mut self, x: &CatchClause<'a>) {
        self.node("catch_clause", x.span, |l| {
            if let Some(p) = &x.param {
                l.at(F::Parameter).visit_binding_pattern(&p.pattern);
                if let Some(t) = &p.type_annotation {
                    l.visit_ts_type_annotation(t);
                }
            }
            l.at(F::Body).visit_block_statement(&x.body);
        });
    }

    fn visit_ts_enum_declaration(&mut self, x: &TSEnumDeclaration<'a>) {
        self.node("enum_declaration", x.span, |l| {
            l.at(F::Name).leaf("identifier", x.id.span);
            l.visit_ts_enum_body(&x.body);
        });
    }

    fn visit_ts_namespace_declaration(&mut self, x: &TSNamespaceDeclaration<'a>) {
        self.node("internal_module", x.span, |l| {
            l.at(F::Name).leaf("identifier", x.id.span);
            // `namespace a.b` declares `a` alone in the scope around it.
            let mut body = &x.body;
            while let TSNamespaceDeclarationBody::TSNamespaceDeclaration(n) = body {
                body = &n.body;
            }
            if let TSNamespaceDeclarationBody::TSModuleBlock(b) = body {
                l.visit_ts_module_block(b);
            }
        });
    }

    fn visit_ts_external_module_declaration(&mut self, x: &TSExternalModuleDeclaration<'a>) {
        self.node("module", x.span, |l| {
            l.at(F::Name).visit_string_literal(&x.id);
            if let Some(b) = &x.body {
                l.visit_ts_module_block(b);
            }
        });
    }

    fn visit_ts_global_declaration(&mut self, x: &TSGlobalDeclaration<'a>) {
        self.node("module", x.span, |l| l.visit_ts_module_block(&x.body));
    }

    // ---- imports and exports ------------------------------------------------------------------

    fn visit_import_declaration(&mut self, x: &ImportDeclaration<'a>) {
        self.node("import_statement", x.span, |l| {
            if let Some(specifiers) = &x.specifiers {
                l.import_clause(specifiers, x.span.start, x.source.span.start);
            }
            l.at(F::Source).visit_string_literal(&x.source);
            if let Some(w) = &x.with_clause {
                l.visit_with_clause(w);
            }
        });
    }

    fn visit_ts_import_equals_declaration(&mut self, x: &TSImportEqualsDeclaration<'a>) {
        match &x.module_reference {
            TSModuleReference::ExternalModuleReference(r) => {
                self.node("import_statement", x.span, |l| {
                    let clause = Span::new(x.id.span.start, r.span.end);
                    l.node("import_require_clause", clause, |l| {
                        l.leaf("identifier", x.id.span);
                        l.at(F::Source).visit_string_literal(&r.expression);
                    });
                });
            }
            TSModuleReference::IdentifierReference(r) => {
                self.node("import_alias", x.span, |l| {
                    l.leaf("identifier", x.id.span);
                    l.leaf("identifier", r.span);
                });
            }
            TSModuleReference::QualifiedName(q) => {
                self.node("import_alias", x.span, |l| {
                    l.leaf("identifier", x.id.span);
                    // `ns.a.b` uses `ns` as a value.
                    let mut left = &q.left;
                    while let TSTypeName::QualifiedName(q) = left {
                        left = &q.left;
                    }
                    l.node("nested_identifier", q.span, |l| {
                        l.leaf("identifier", left.span())
                    });
                });
            }
        }
    }

    fn visit_export_declaration(&mut self, x: &ExportDeclaration<'a>) {
        self.node("export_statement", x.span, |l| {
            l.at(F::Declaration).visit_declaration(&x.declaration);
        });
    }

    fn visit_export_default_declaration(&mut self, x: &ExportDefaultDeclaration<'a>) {
        self.node("export_statement", x.span, |l| {
            let value = x.declaration.is_expression();
            l.at(if value { F::Value } else { F::Declaration })
                .visit_export_default_declaration_kind(&x.declaration);
        });
    }

    fn visit_export_named_declaration(&mut self, x: &ExportNamedDeclaration<'a>) {
        self.node("export_statement", x.span, |l| {
            l.export_clause(&x.specifiers, x.span.start, x.span.end);
        });
    }

    fn visit_export_from_declaration(&mut self, x: &ExportFromDeclaration<'a>) {
        self.node("export_statement", x.span, |l| {
            l.export_clause(&x.specifiers, x.span.start, x.source.span.start);
            l.at(F::Source).visit_string_literal(&x.source);
            if let Some(w) = &x.with_clause {
                l.visit_with_clause(w);
            }
        });
    }

    fn visit_export_all_declaration(&mut self, x: &ExportAllDeclaration<'a>) {
        self.node("export_statement", x.span, |l| {
            if let Some(name) = &x.exported
                && let Some(star) = l.token("*", x.span.start, x.source.span.start)
            {
                let span = Span::new(star.start, name.span().end);
                l.node("namespace_export", span, |l| l.module_name(name));
            }
            l.at(F::Source).visit_string_literal(&x.source);
            if let Some(w) = &x.with_clause {
                l.visit_with_clause(w);
            }
        });
    }
}

/// Parts several nodes share.
impl<'a> Lowering<'_> {
    /// A substitution, whose `${` and `}` Oxc's tokens join with the text around them.
    fn push_substitution(&mut self, span: Span, inner: impl FnOnce(&mut Self)) {
        let i = self.push("template_substitution", true, span);
        self.open.push(i);
        inner(self);
        self.tokens_before(span.end - 1);
        self.skip_tokens(span.end);
        self.close();
    }

    /// The argument list of a call or `new` that ends at `to`, if it has one.
    fn arguments(&mut self, arguments: &[Argument<'a>], from: u32, to: u32) {
        if let Some(open) = self.token("(", from, to) {
            self.at(F::Arguments)
                .node("arguments", Span::new(open.start, to), |l| {
                    for a in arguments {
                        l.visit_argument(a);
                    }
                });
        }
    }

    /// The key of a property or method, in the field `f`.
    fn key(&mut self, f: F, key: &PropertyKey<'a>) {
        if key.is_expression() {
            // The brackets are the tokens around it.
            let end = self.token_from(key.span().end);
            let span = Span::new(
                self.token_before(key.span().start),
                end.map_or(key.span().end, |t| t.end),
            );
            self.at(f).node("computed_property_name", span, |l| {
                l.visit_property_key(key)
            });
        } else {
            self.at(f).visit_property_key(key);
        }
    }

    /// A name an object pattern binds as it is, with its default.
    fn shorthand_pattern(&mut self, span: Span, name: Span, default: Option<&Expression<'a>>) {
        let kind = "shorthand_property_identifier_pattern";
        match default {
            None => self.leaf(kind, span),
            Some(v) => self.node("object_assignment_pattern", span, |l| {
                l.at(F::Left).leaf(kind, name);
                l.at(F::Right).visit_expression(v);
            }),
        }
    }

    /// What follows the name of a function that has a body.
    fn function(&mut self, x: &Function<'a>) {
        if let Some(t) = &x.type_parameters {
            self.visit_ts_type_parameter_declaration(t);
        }
        self.parameters(&x.params, x.this_param.as_deref());
        if let Some(t) = &x.return_type {
            self.visit_ts_type_annotation(t);
        }
        if let Some(b) = &x.body {
            self.at(F::Body).visit_function_body(b);
        }
    }

    fn parameters(&mut self, x: &FormalParameters<'a>, this: Option<&TSThisParameter<'a>>) {
        self.at(F::Parameters)
            .node("formal_parameters", x.span, |l| {
                if let Some(this) = this {
                    l.visit_ts_this_parameter(this);
                }
                l.visit_formal_parameter_list(&x.items);
                if let Some(rest) = &x.rest {
                    l.visit_formal_parameter_rest(rest);
                }
            });
    }

    fn class_field(
        &mut self,
        span: Span,
        decorators: &oxc_allocator::Vec<'a, Decorator<'a>>,
        key: &PropertyKey<'a>,
        ty: Option<&TSTypeAnnotation<'a>>,
        value: Option<&Expression<'a>>,
    ) {
        self.node("public_field_definition", span, |l| {
            l.visit_decorators(decorators);
            l.key(F::Name, key);
            if let Some(t) = ty {
                l.visit_ts_type_annotation(t);
            }
            if let Some(v) = value {
                l.at(F::Value).visit_expression(v);
            }
        });
    }

    /// `for (left of right) body`, where `left` keeps its `const`, `let`, `var` or `using` as a
    /// token of the statement.
    fn for_each(
        &mut self,
        span: Span,
        left: &ForStatementLeft<'a>,
        right: &Expression<'a>,
        body: &Statement<'a>,
    ) {
        self.node("for_in_statement", span, |l| {
            if let ForStatementLeft::VariableDeclaration(d) = left {
                for v in &d.declarations {
                    l.at(F::Left).visit_binding_pattern(&v.id);
                }
            } else {
                l.at(F::Left).visit_for_statement_left(left);
            }
            l.at(F::Right).visit_expression(right);
            l.at(F::Body).visit_statement(body);
        });
    }

    /// What an import statement binds, written between `from` and `to`.
    fn import_clause(&mut self, specifiers: &[ImportDeclarationSpecifier<'a>], from: u32, to: u32) {
        let braces = self.braces(from, to);
        let first = specifiers.first().map(GetSpan::span);
        let last = specifiers.last().map(GetSpan::span);
        let start = first.into_iter().chain(braces).map(|s| s.start).min();
        let end = last.into_iter().chain(braces).map(|s| s.end).max();
        let (Some(start), Some(end)) = (start, end) else {
            return;
        };
        self.node("import_clause", Span::new(start, end), |l| {
            // Only the first may stand before the braces.
            let mut named = specifiers;
            if let Some((ImportDeclarationSpecifier::ImportDefaultSpecifier(s), rest)) =
                named.split_first()
            {
                l.leaf("identifier", s.span);
                named = rest;
            }
            if let [ImportDeclarationSpecifier::ImportNamespaceSpecifier(s)] = named {
                l.node("namespace_import", s.span, |l| {
                    l.leaf("identifier", s.local.span)
                });
                return;
            }
            let Some(braces) = braces else { return };
            l.node("named_imports", braces, |l| {
                for s in named {
                    let ImportDeclarationSpecifier::ImportSpecifier(s) = s else {
                        continue;
                    };
                    l.node("import_specifier", s.span, |l| {
                        l.at(F::Name).module_name(&s.imported);
                        if s.imported.span() != s.local.span {
                            l.at(F::Alias).leaf("identifier", s.local.span);
                        }
                    });
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Statements that together hold every kind of syntax [`kind`] names, the JSX aside.
    const SAMPLE: &str = r#"'use strict'
import a, { b as c, type d } from './a' with { type: 'json' }
import * as e from './e'
import f = require('./f')
import g = e.g
export { a, c as h }
export * as i from './i'
export default class A<T> extends e.B<T> implements C, D {
  static #a = 1
  accessor b
  @dec() c: string
  static { a() }
  constructor(private x: string, @dec y) { super(x) }
  get z() { return this.#a }
  static async *w() { yield* new.target }
}
abstract class B { abstract a(): void; [key: string]: any }
enum E { A = 1, 'b' }
namespace N.M { export const a = 1 }
declare module 'x' { const a: string }
declare global { interface Window { a: 1 } }
declare function k(): void
type U = typeof a | { b: string }
l: for (let i = 0, j; i < 1; i++) { if (i) continue l; else break }
for (const k in {}) ;
for await (const { k, ...r } of [, 1, ...x]) debugger
do { using y = null } while (true)
while (a) try { throw new Error(`a${b}c`) } catch ({ e }) {} finally { }
switch (a) { case 1: break; default: (a, b) }
[a, b.c, ...d] = [1n, 0x1];
({ a, b: c = 1, ...d } = { a, 'b': 1, [c]: 2, d() {}, ...e })
a ||= b ?? c ? !d : typeof e
a?.b?.[c]?.(d!, f as g, h satisfies I, k<string>)
import.meta.url; import('./m'); tag<string>`a`; /a/g; delete a.b
function* o(this: any, a = 1) { return }
"#;
    const JSX: &str = "const n = async <T,>(x?: T, ...y) => await (<e.F {...a} b='c' d={<></>} g:h>i {/* j */} {k} <l /></e.F>)";

    #[test]
    fn every_node_has_a_kind_and_covers_its_text() {
        for (src, jsx) in [
            (SAMPLE, false),
            ("<any>e", false),
            (SAMPLE, true),
            (JSX, true),
        ] {
            let tree = parse(src, jsx);
            assert!(!tree.is_broken(), "{src}");
            for n in tree.nodes.iter().enumerate().map(|(i, _)| tree.node(i)) {
                let text = &src[n.byte_range()];
                assert_ne!(n.kind(), "other", "{text}");
                // Children follow each other within their parent.
                let mut at = n.start_byte();
                for k in n.children() {
                    assert!(at <= k.start_byte(), "{text}");
                    at = k.end_byte();
                }
                assert!(at <= n.end_byte(), "{text}");
            }
        }
    }

    #[test]
    fn offsets_count_bytes_and_lines_whatever_stands_before() {
        let src = "\u{feff}// é\r\nconst ä = '😀'\r\nsend('é')\r\n";
        let tree = parse(src, false);
        assert_eq!(&src[tree.comments()[0].clone()], "// é");
        let call = tree.root().all_of(&["call_expression"]).next().unwrap();
        assert_eq!(&src[call.byte_range()], "send('é')");
        assert_eq!(call.lines(), (3, 3));
        assert_eq!(tree.at(call.start_byte()).kind(), "identifier");
    }

    #[test]
    fn deep_nesting_does_not_run_out_of_stack() {
        let n = 20_000;
        let list = format!("{}{}", "[".repeat(n), "]".repeat(n));
        let tree = parse(&list, false);
        assert!(!tree.is_broken());
        assert_eq!(tree.root().all_of(&["array"]).count(), n);
        assert!(parse(&list[..n], false).is_broken());
    }
}
