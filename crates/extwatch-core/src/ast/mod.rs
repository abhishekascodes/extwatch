use crate::model::{Finding, Severity};
use oxc_allocator::Allocator;
use oxc_ast::ast::{
    Argument, ArrayExpressionElement, CallExpression, ChainElement, Expression, MemberExpression,
    NewExpression, ObjectPropertyKind, PropertyKey, Statement, VariableDeclaration,
};
use oxc_parser::Parser;
use oxc_span::SourceType;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::OnceLock;

#[derive(Debug, Default)]
pub struct AstAnalysis {
    pub outbound_domains: BTreeSet<String>,
    pub ast_sinks: BTreeSet<String>,
    pub findings: Vec<Finding>,
    pub parse_errors: usize,
}

fn domain_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^(?:https?|wss?)://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:[:/?#]|$)")
            .expect("valid domain regex")
    })
}

/// Statically analyzes a JavaScript/TypeScript file using `oxc_parser`.
/// Never executes untrusted code and never matches inside JS comments.
pub fn analyze_js(source: &str, file_path: &str) -> AstAnalysis {
    let mut out = AstAnalysis::default();
    let allocator = Allocator::default();
    let source_type = SourceType::from_path(file_path).unwrap_or_else(|_| SourceType::mjs());
    let ret = Parser::new(&allocator, source, source_type).parse();
    out.parse_errors = ret.errors.len();

    let mut ctx = Walker {
        source,
        file_path,
        out: &mut out,
        has_cookie_or_storage_read: false,
        has_outbound_sink: false,
        dynamic_sink_count: 0,
        hex_escape_strings: 0,
    };

    for stmt in &ret.program.body {
        ctx.visit_statement(stmt);
    }

    // Correlated exfiltration risk: reading cookies/storage AND calling an outbound sink.
    if ctx.has_cookie_or_storage_read && ctx.has_outbound_sink {
        ctx.out.findings.push(Finding {
            rule_id: "EW220".into(),
            severity: Severity::High,
            title: "Potential data exfiltration pattern".into(),
            detail: "Script reads browser cookies/storage and also invokes outbound network APIs (fetch/WebSocket/sendBeacon/XMLHttpRequest).".into(),
            file: file_path.to_string(),
            line: None,
        });
    }

    // Heuristic AST signal for heavily obfuscated string arrays.
    if ctx.hex_escape_strings >= 15 {
        ctx.out.findings.push(Finding {
            rule_id: "EW230".into(),
            severity: Severity::Medium,
            title: "Possible string obfuscation detected".into(),
            detail: format!(
                "Found {} string literals with heavy hex/unicode escape sequences.",
                ctx.hex_escape_strings
            ),
            file: file_path.to_string(),
            line: None,
        });
    }

    out
}

struct Walker<'a, 'b> {
    source: &'a str,
    file_path: &'a str,
    out: &'b mut AstAnalysis,
    has_cookie_or_storage_read: bool,
    has_outbound_sink: bool,
    dynamic_sink_count: usize,
    hex_escape_strings: usize,
}

impl<'a, 'b> Walker<'a, 'b> {
    fn line_of(&self, offset: u32) -> usize {
        let idx = (offset as usize).min(self.source.len());
        self.source[..idx].bytes().filter(|&b| b == b'\n').count() + 1
    }

    fn record_url(&mut self, value: &str) {
        if let Some(cap) = domain_regex().captures(value) {
            let domain = cap[1].to_ascii_lowercase();
            // Skip documentation/schema boilerplate namespaces
            if !matches!(
                domain.as_str(),
                "www.w3.org" | "schemas.openxmlformats.org" | "example.com" | "localhost"
            ) {
                self.out.outbound_domains.insert(domain);
            }
        }
    }

    fn push_sink(
        &mut self,
        rule_id: &str,
        severity: Severity,
        sink: &str,
        detail: &str,
        offset: u32,
    ) {
        self.out.ast_sinks.insert(sink.to_string());
        self.out.findings.push(Finding {
            rule_id: rule_id.to_string(),
            severity,
            title: format!("AST sink: {sink}"),
            detail: detail.to_string(),
            file: self.file_path.to_string(),
            line: Some(self.line_of(offset)),
        });
    }

    fn inspect_callee_name(expr: &Expression<'_>) -> Option<String> {
        match expr {
            Expression::Identifier(id) => Some(id.name.to_string()),
            Expression::StaticMemberExpression(m) => {
                let obj = Self::inspect_callee_name(&m.object)?;
                Some(format!("{obj}.{}", m.property.name))
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => {
                    let obj = Self::inspect_callee_name(&m.object)?;
                    Some(format!("{obj}.{}", m.property.name))
                }
                _ => None,
            },
            _ => None,
        }
    }

    fn check_call(&mut self, call: &CallExpression<'_>) {
        if let Some(name) = Self::inspect_callee_name(&call.callee) {
            let offset = call.span.start;
            match name.as_str() {
                "eval" | "window.eval" | "globalThis.eval" => {
                    self.dynamic_sink_count += 1;
                    self.push_sink(
                        "EW201",
                        Severity::Critical,
                        "eval",
                        "Dynamic code execution via eval() enables remote payload execution.",
                        offset,
                    );
                }
                "Function" | "window.Function" | "globalThis.Function" => {
                    self.dynamic_sink_count += 1;
                    self.push_sink(
                        "EW202",
                        Severity::Critical,
                        "Function",
                        "Dynamic code construction via Function().",
                        offset,
                    );
                }
                "importScripts" => {
                    self.push_sink(
                        "EW203",
                        Severity::High,
                        "importScripts",
                        "Service worker imports external script at runtime.",
                        offset,
                    );
                }
                "fetch" | "window.fetch" | "globalThis.fetch" => {
                    self.has_outbound_sink = true;
                    self.out.ast_sinks.insert("fetch".into());
                }
                "navigator.sendBeacon" => {
                    self.has_outbound_sink = true;
                    self.out.ast_sinks.insert("sendBeacon".into());
                }
                "chrome.cookies.get"
                | "chrome.cookies.getAll"
                | "browser.cookies.get"
                | "browser.cookies.getAll" => {
                    self.has_cookie_or_storage_read = true;
                    self.push_sink(
                        "EW210",
                        Severity::Medium,
                        &name,
                        "Reads browser cookies.",
                        offset,
                    );
                }
                "chrome.storage.local.get"
                | "chrome.storage.sync.get"
                | "browser.storage.local.get"
                | "browser.storage.sync.get"
                | "localStorage.getItem" => {
                    self.has_cookie_or_storage_read = true;
                }
                "chrome.scripting.executeScript" | "chrome.tabs.executeScript" => {
                    self.push_sink(
                        "EW211",
                        Severity::Medium,
                        &name,
                        "Injects script dynamically into web pages.",
                        offset,
                    );
                }
                "setTimeout" | "setInterval" => {
                    if let Some(Argument::StringLiteral(_)) = call.arguments.first() {
                        self.push_sink(
                            "EW204",
                            Severity::High,
                            &format!("{name}(string)"),
                            "String argument passed to timer acts like eval().",
                            offset,
                        );
                    }
                }
                "postMessage" | "window.postMessage" => {
                    if let Some(Argument::StringLiteral(s)) = call.arguments.get(1) {
                        if s.value.as_str() == "*" {
                            self.push_sink(
                                "EW212",
                                Severity::Medium,
                                "postMessage(*)",
                                "postMessage uses wildcard '*' targetOrigin.",
                                offset,
                            );
                        }
                    }
                }
                "document.write" | "document.writeln" => {
                    self.push_sink(
                        "EW213",
                        Severity::Medium,
                        &name,
                        "Legacy DOM write API can introduce XSS if passed untrusted data.",
                        offset,
                    );
                }
                "chrome.management.setEnabled"
                | "chrome.management.uninstall"
                | "chrome.proxy.settings.set"
                | "browser.proxy.settings.set" => {
                    self.push_sink(
                        "EW215",
                        Severity::High,
                        &name,
                        "High-privilege API can disable extensions or alter browser proxy settings.",
                        offset,
                    );
                }
                _ => {}
            }
        }

        // Capture literal URL arguments in call expressions (comments ignored automatically)
        for arg in &call.arguments {
            if let Some(expr) = arg.as_expression() {
                self.visit_expression(expr);
            }
        }
        self.visit_expression(&call.callee);
    }

    fn check_new(&mut self, ne: &NewExpression<'_>) {
        if let Some(name) = Self::inspect_callee_name(&ne.callee) {
            let offset = ne.span.start;
            match name.as_str() {
                "Function" | "window.Function" => {
                    self.push_sink(
                        "EW202",
                        Severity::Critical,
                        "new Function",
                        "Dynamic code execution via new Function().",
                        offset,
                    );
                }
                "WebSocket" | "window.WebSocket" => {
                    self.has_outbound_sink = true;
                    self.out.ast_sinks.insert("WebSocket".into());
                }
                "XMLHttpRequest" => {
                    self.has_outbound_sink = true;
                    self.out.ast_sinks.insert("XMLHttpRequest".into());
                }
                _ => {}
            }
        }
        for arg in &ne.arguments {
            if let Some(expr) = arg.as_expression() {
                self.visit_expression(expr);
            }
        }
        self.visit_expression(&ne.callee);
    }

    fn visit_statement(&mut self, stmt: &Statement<'_>) {
        match stmt {
            Statement::BlockStatement(b) => {
                for s in &b.body {
                    self.visit_statement(s);
                }
            }
            Statement::ExpressionStatement(e) => self.visit_expression(&e.expression),
            Statement::ReturnStatement(r) => {
                if let Some(arg) = &r.argument {
                    self.visit_expression(arg);
                }
            }
            Statement::IfStatement(i) => {
                self.visit_expression(&i.test);
                self.visit_statement(&i.consequent);
                if let Some(alt) = &i.alternate {
                    self.visit_statement(alt);
                }
            }
            Statement::VariableDeclaration(v) => self.visit_var_decl(v),
            Statement::FunctionDeclaration(f) => {
                if let Some(body) = &f.body {
                    for s in &body.statements {
                        self.visit_statement(s);
                    }
                }
            }
            Statement::ClassDeclaration(c) => {
                for el in &c.body.body {
                    if let oxc_ast::ast::ClassElement::MethodDefinition(m) = el {
                        if let Some(body) = &m.value.body {
                            for s in &body.statements {
                                self.visit_statement(s);
                            }
                        }
                    }
                }
            }
            Statement::ForStatement(f) => {
                if let Some(oxc_ast::ast::ForStatementInit::VariableDeclaration(v)) = &f.init {
                    self.visit_var_decl(v);
                }
                if let Some(test) = &f.test {
                    self.visit_expression(test);
                }
                if let Some(upd) = &f.update {
                    self.visit_expression(upd);
                }
                self.visit_statement(&f.body);
            }
            Statement::ForInStatement(f) => {
                self.visit_expression(&f.right);
                self.visit_statement(&f.body);
            }
            Statement::ForOfStatement(f) => {
                self.visit_expression(&f.right);
                self.visit_statement(&f.body);
            }
            Statement::WhileStatement(w) => {
                self.visit_expression(&w.test);
                self.visit_statement(&w.body);
            }
            Statement::DoWhileStatement(w) => {
                self.visit_expression(&w.test);
                self.visit_statement(&w.body);
            }
            Statement::SwitchStatement(sw) => {
                self.visit_expression(&sw.discriminant);
                for case in &sw.cases {
                    if let Some(t) = &case.test {
                        self.visit_expression(t);
                    }
                    for s in &case.consequent {
                        self.visit_statement(s);
                    }
                }
            }
            Statement::TryStatement(t) => {
                for s in &t.block.body {
                    self.visit_statement(s);
                }
                if let Some(h) = &t.handler {
                    for s in &h.body.body {
                        self.visit_statement(s);
                    }
                }
                if let Some(f) = &t.finalizer {
                    for s in &f.body {
                        self.visit_statement(s);
                    }
                }
            }
            Statement::ExportDefaultDeclaration(e) => match &e.declaration {
                oxc_ast::ast::ExportDefaultDeclarationKind::FunctionDeclaration(f) => {
                    if let Some(body) = &f.body {
                        for s in &body.statements {
                            self.visit_statement(s);
                        }
                    }
                }
                _ => {
                    if let Some(expr) = e.declaration.as_expression() {
                        self.visit_expression(expr);
                    }
                }
            },
            Statement::ExportNamedDeclaration(e) => {
                if let Some(decl) = &e.declaration {
                    match decl {
                        oxc_ast::ast::Declaration::VariableDeclaration(v) => self.visit_var_decl(v),
                        oxc_ast::ast::Declaration::FunctionDeclaration(f) => {
                            if let Some(body) = &f.body {
                                for s in &body.statements {
                                    self.visit_statement(s);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Statement::ThrowStatement(t) => self.visit_expression(&t.argument),
            _ => {}
        }
    }

    fn visit_var_decl(&mut self, v: &VariableDeclaration<'_>) {
        for decl in &v.declarations {
            if let Some(init) = &decl.init {
                self.visit_expression(init);
            }
        }
    }

    fn visit_expression(&mut self, expr: &Expression<'_>) {
        match expr {
            Expression::StringLiteral(s) => {
                let val = s.value.as_str();
                self.record_url(val);
                let raw = s.span.source_text(self.source);
                if raw.contains("\\x") && raw.matches("\\x").count() >= 4 {
                    self.hex_escape_strings += 1;
                }
            }
            Expression::TemplateLiteral(t) => {
                for q in &t.quasis {
                    self.record_url(q.value.raw.as_str());
                }
                for e in &t.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::CallExpression(c) => self.check_call(c),
            Expression::NewExpression(n) => self.check_new(n),
            Expression::ArrowFunctionExpression(a) => {
                for s in &a.body.statements {
                    self.visit_statement(s);
                }
            }
            Expression::FunctionExpression(f) => {
                if let Some(body) = &f.body {
                    for s in &body.statements {
                        self.visit_statement(s);
                    }
                }
            }
            Expression::ArrayExpression(arr) => {
                for el in &arr.elements {
                    match el {
                        ArrayExpressionElement::SpreadElement(sp) => {
                            self.visit_expression(&sp.argument)
                        }
                        ArrayExpressionElement::Elision(_) => {}
                        _ => {
                            if let Some(e) = el.as_expression() {
                                self.visit_expression(e);
                            }
                        }
                    }
                }
            }
            Expression::ObjectExpression(obj) => {
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop {
                        if let PropertyKey::StringLiteral(s) = &p.key {
                            self.record_url(s.value.as_str());
                        }
                        self.visit_expression(&p.value);
                    }
                }
            }
            Expression::AssignmentExpression(a) => {
                if let oxc_ast::ast::AssignmentTarget::StaticMemberExpression(m) = &a.left {
                    let prop = m.property.name.as_str();
                    if prop == "innerHTML" || prop == "outerHTML" {
                        self.push_sink(
                            "EW214",
                            Severity::Low,
                            prop,
                            "Raw HTML assignment sink; ensure input is sanitized or use textContent.",
                            a.span.start,
                        );
                    }
                }
                self.visit_expression(&a.right);
            }
            Expression::ConditionalExpression(c) => {
                self.visit_expression(&c.test);
                self.visit_expression(&c.consequent);
                self.visit_expression(&c.alternate);
            }
            Expression::LogicalExpression(l) => {
                self.visit_expression(&l.left);
                self.visit_expression(&l.right);
            }
            Expression::BinaryExpression(b) => {
                self.visit_expression(&b.left);
                self.visit_expression(&b.right);
            }
            Expression::UnaryExpression(u) => self.visit_expression(&u.argument),
            Expression::AwaitExpression(a) => self.visit_expression(&a.argument),
            Expression::ParenthesizedExpression(p) => self.visit_expression(&p.expression),
            Expression::SequenceExpression(s) => {
                for e in &s.expressions {
                    self.visit_expression(e);
                }
            }
            Expression::ChainExpression(c) => match &c.expression {
                ChainElement::CallExpression(call) => self.check_call(call),
                ChainElement::StaticMemberExpression(m) => self.visit_expression(&m.object),
                ChainElement::ComputedMemberExpression(m) => {
                    self.visit_expression(&m.object);
                    self.visit_expression(&m.expression);
                }
                ChainElement::PrivateFieldExpression(p) => self.visit_expression(&p.object),
                ChainElement::TSNonNullExpression(t) => self.visit_expression(&t.expression),
            },
            Expression::StaticMemberExpression(m) => self.visit_expression(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.visit_expression(&m.object);
                self.visit_expression(&m.expression);
            }
            Expression::YieldExpression(y) => {
                if let Some(arg) = &y.argument {
                    self.visit_expression(arg);
                }
            }
            _ => {
                let _ = MemberExpression::StaticMemberExpression;
            }
        }
    }
}
