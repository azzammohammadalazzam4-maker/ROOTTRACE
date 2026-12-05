use crate::model::*;
use crate::util::{now_rfc3339, redact_text, redact_url, rt_id, truncate};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::BTreeSet;

static TODO_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)\b(TODO|FIXME|HACK|XXX)\b[: ]*(.*)").expect("todo")
});
static SECRET_ASSIGN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(api[_-]?key|apikey|secret|token|password|passwd|pwd|client[_-]?secret|access[_-]?key|private[_-]?key)\b\s*[:=]\s*["']([^"'\r\n]{6,})["']"#)
        .expect("secret assign")
});
static TOKEN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)")
        .expect("token")
});
static HTTP_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(http://[^\s"'`<>)]+)"#).expect("http")
});
static WEAKHASH_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(createHash\s*\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|(?:md5|sha1)\s*\(|\b(?:MD5|SHA1)\.Create\s*\()"#)
        .expect("weak hash")
});
static EVAL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\beval\s*\(|(?:^|[^\w])exec\s*\(").expect("eval"));
static NEW_FUNCTION_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bnew\s+Function\s*\(").expect("new function"));
static DANGEROUS_HTML_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"dangerouslySetInnerHTML").expect("dangerous html"));
static SHELL_TRUE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)shell\s*=\s*True").expect("shell true"));
static TLS_OFF_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0)"#)
        .expect("tls off")
});
static SQLI_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:execute|query)\s*\(\s*(?:["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*["']\s*\+|f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)[^"']*\{)"#)
        .expect("sqli")
});
static DEBUG_MODE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)(debug\s*=\s*True|\bDEBUG\s*=\s*True)").expect("debug"));
static PICKLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\bpickle\.loads?\s*\(").expect("pickle"));
static EMPTY_CATCH_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"catch\s*(?:\([^)]*\))?\s*\{\s*\}").expect("empty catch"));
static DEBUGGER_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*debugger\s*;?\s*$").expect("debugger"));
static URL_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b((?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql)://[^\s"'`<>)]+)"#)
        .expect("url")
});
static ENV_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:process\.env\.|process\.env\[["']|os\.environ(?:\.get)?\s*\(\s*["']|os\.getenv\s*\(\s*["']|env\s*\(\s*["'])([A-Z][A-Z0-9_]{2,})"#)
        .expect("env")
});
static IDENT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"[A-Za-z_$][A-Za-z0-9_$]*").expect("ident"));
static PY_INDENT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^(?P<indent>[ \t]+)\S").expect("indent"));

static JS_FROM_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)^\s*(?:import|export)\s+(?P<clause>[^;\n]*?)\s+from\s+["'](?P<spec>[^"']+)["']"#)
        .expect("js from")
});
static JS_SIDE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)^\s*import\s+["'](?P<spec>[^"']+)["']"#).expect("js side")
});
static JS_REQUIRE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["'](?P<spec>[^"']+)["']\s*\)"#)
        .expect("js require")
});
static JS_DYNAMIC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"import\s*\(\s*["'](?P<spec>[^"']+)["']\s*\)"#).expect("js dynamic")
});

static JS_FUNC_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)")
        .expect("js func")
});
static JS_CLASS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)")
        .expect("js class")
});
static JS_VAR_FN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)")
        .expect("js var fn")
});
static JS_INTERFACE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:declare\s+)?interface\s+([A-Za-z_$][\w$]*)")
        .expect("js interface")
});
static JS_TYPE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:export\s+)?type\s+([A-Za-z_$][\w$]*)").expect("js type")
});
static JS_ENUM_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:const\s+)?enum\s+([A-Za-z_$][\w$]*)").expect("js enum")
});
static JS_METHOD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s+(?:(?:public|private|protected|static|async|get|set|override|readonly)\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::[^={]+)?\{")
        .expect("js method")
});
static JS_ROUTE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(?:app|router|server)\.(get|post|put|patch|delete|all)\s*\(\s*["']([^"']+)["']"#)
        .expect("js route")
});

static PY_DEF_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?P<indent>[ \t]*)(?:async\s+)?def\s+(?P<name>\w+)\s*\((?P<params>[^)]*)")
        .expect("py def")
});
static PY_CLASS_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?P<indent>[ \t]*)class\s+(?P<name>\w+)").expect("py class")
});
static PY_IMPORT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*import\s+(?P<mods>.+)$").expect("py import"));
static PY_FROM_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*from\s+(?P<mod>\S+)\s+import\s+(?P<names>.+)$").expect("py from")
});
static PY_ROUTE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"@\w+(?:\.\w+)*\.(get|post|put|patch|delete|route)\s*\(\s*["']([^"']+)["']"#)
        .expect("py route")
});
static PY_BARE_EXCEPT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*except\s*:\s*$").expect("bare except"));
static PY_PASS_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\s*pass\s*$").expect("pass"));

static RS_USE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*(?:pub\s+)?use\s+([^;]+);").expect("use"));
static RS_MOD_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*(?:pub\s+)?mod\s+(\w+)\s*;").expect("mod"));
static RS_FN_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)")
        .expect("rs fn")
});
static RS_TYPE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(pub(?:\([^)]*\))?\s+)?(struct|enum|trait|type|union)\s+(\w+)")
        .expect("rs type")
});
static RS_IMPL_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^\s*impl(?:<[^>]*>)?\s+(.+?)\s*\{").expect("impl"));

static JAVA_IMPORT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*import\s+(?:static\s+)?([\w.]+)\s*;").expect("java import"));
static JAVA_TYPE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:public\s+|private\s+|protected\s+)?(?:abstract\s+|final\s+|sealed\s+)?(?:class|interface|enum|record)\s+(\w+)")
        .expect("java type")
});
static JAVA_METHOD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:public|private|protected|static|final|synchronized|native|abstract|\s)+([A-Za-z_]\w*)\s*\([^;]*\)\s*(?:throws[^\{]+)?\{")
        .expect("java method")
});
static JAVA_ROUTE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']"#)
        .expect("java route")
});

static CS_USING_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*using\s+([\w.]+)\s*;").expect("cs using"));
static CS_TYPE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:public\s+|internal\s+|private\s+|protected\s+)?(?:abstract\s+|sealed\s+|static\s+|partial\s+)*(?:class|interface|record|struct|enum)\s+(\w+)")
        .expect("cs type")
});
static CS_METHOD_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^\s*(?:public|private|protected|internal|static|async|virtual|override|sealed|partial|\s)+\s*([A-Za-z_]\w*)\s*\([^;]*\)\s*\{")
        .expect("cs method")
});
static CS_ROUTE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"\[(HttpGet|HttpPost|HttpPut|HttpPatch|HttpDelete|Route)\s*\(\s*["']([^"']+)["']"#)
        .expect("cs route")
});

static GO_FUNC_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^func\s+(?:\([^)]*\)\s*)?(\w+)").expect("go func"));
static GO_TYPE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^type\s+(\w+)\s+(struct|interface|func|\[|map|chan|\w+)").expect("go type")
});
static GO_ROUTE_RE: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:HandleFunc|Handle)\s*\(\s*"([^"]+)"|\.(GET|POST|PUT|PATCH|DELETE)\s*\(\s*"([^"]+)""#)
        .expect("go route")
});
static GO_IMPORT_SINGLE_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*import\s+(?:(\w+|\.|_)\s+)?["']([^"']+)["']"#).expect("go import"));
static GO_IMPORT_BLOCK_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*import\s*\(\s*$"#).expect("go import block"));
static GO_IMPORT_ITEM_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^\s*(?:(\w+|\.|_)\s+)?["']([^"']+)["']"#).expect("go import item"));

fn line_col_at(content: &str, idx: usize) -> (u32, u32) {
    let idx = idx.min(content.len());
    let before = &content[..idx];
    let line = before.bytes().filter(|b| *b == b'\n').count() as u32 + 1;
    let col = before
        .rsplit_once('\n')
        .map(|(_, s)| s)
        .unwrap_or(before)
        .chars()
        .count() as u32
        + 1;
    (line, col)
}

fn make_finding(
    project_id: &str,
    rel: &str,
    rule: &str,
    severity: Severity,
    category: Category,
    title: &str,
    description: &str,
    evidence: &str,
    suggestion: &str,
    engine: &str,
    confidence: f64,
    line: u32,
    column: u32,
) -> Finding {
    Finding {
        id: rt_id(&[project_id, rule, rel, &line.to_string(), &column.to_string()]),
        project_id: project_id.to_string(),
        file_path: rel.to_string(),
        line,
        column,
        end_line: None,
        severity,
        category,
        rule_id: rule.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        evidence: truncate(&redact_text(evidence.trim()), 400),
        suggestion: suggestion.to_string(),
        engine: engine.to_string(),
        confidence,
        related: Vec::new(),
        created_at: now_rfc3339(),
    }
}

#[derive(Default)]
struct Ctx<'a> {
    project_id: &'a str,
    rel: &'a str,
    content: &'a str,
    facts: FileFacts,
    seen: BTreeSet<String>,
    refs: BTreeSet<String>,
}

impl<'a> Ctx<'a> {
    fn push(&mut self, f: Finding) {
        let key = format!("{}:{}:{}:{}", f.rule_id, f.line, f.column, f.title);
        if self.seen.insert(key) {
            self.facts.local_findings.push(f);
        }
    }
    fn symbol(&mut self, name: &str, kind: SymbolKind, line: u32, col: u32, exported: bool, container: Option<String>, params: Option<u32>) {
        if name.is_empty() {
            return;
        }
        if self
            .facts
            .symbols
            .iter()
            .any(|s| s.name == name && s.kind == kind && s.line == line)
        {
            return;
        }
        self.facts.symbols.push(Symbol {
            name: name.to_string(),
            kind,
            line,
            column: col,
            exported,
            container,
            params,
            extends: Vec::new(),
            implements: Vec::new(),
        });
    }
    fn relation(&mut self, name: &str, parent: &str, implements: bool) {
        if let Some(sym) = self.facts.symbols.iter_mut().rev().find(|s| s.name == name) {
            if implements {
                if !sym.implements.iter().any(|p| p == parent) {
                    sym.implements.push(parent.to_string());
                }
            } else if !sym.extends.iter().any(|p| p == parent) {
                sym.extends.push(parent.to_string());
            }
        }
    }
    fn relations_from_line(&mut self, name: &str, line: &str) {
        if let Some(pos) = line.find(" extends ") {
            let tail = &line[pos + 9..];
            let parent = tail
                .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '.' && c != '$')
                .find(|s| !s.is_empty())
                .unwrap_or("");
            if !parent.is_empty() {
                self.relation(name, parent, false);
            }
        }
        if let Some(pos) = line.find(" implements ") {
            let tail = &line[pos + 12..];
            let head = tail.split('{').next().unwrap_or(tail);
            for parent in head.split(',') {
                let p = parent.trim().split('<').next().unwrap_or("").trim();
                if !p.is_empty() {
                    self.relation(name, p, true);
                }
            }
        }
    }
    fn import(&mut self, spec: &str, line: u32, col: u32, kind: &str, names: Vec<String>, statement: &str) {
        let is_relative = spec.starts_with('.') || spec.starts_with('/');
        let names = names.into_iter().filter(|n| !n.is_empty()).collect::<Vec<_>>();
        self.facts.imports.push(ImportRef {
            specifier: spec.to_string(),
            line,
            column: col,
            kind: kind.to_string(),
            names,
            is_relative,
            statement: truncate(statement.trim(), 240),
            resolved: None,
        });
    }
}

pub fn parse_file(
    project_id: &str,
    rel: &str,
    language: &str,
    content: &str,
    hash: &str,
    mtime_ms: i64,
    size: u64,
) -> FileFacts {
    let mut ctx = Ctx {
        project_id,
        rel,
        content,
        facts: FileFacts {
            hash: hash.to_string(),
            mtime_ms,
            size,
            language: language.to_string(),
            lines: content.lines().count() as u64,
            ..Default::default()
        },
        seen: BTreeSet::new(),
        refs: BTreeSet::new(),
    };

    for m in IDENT_RE.find_iter(content) {
        ctx.refs.insert(m.as_str().to_string());
    }

    match language {
        "JavaScript" | "TypeScript" => parse_js(&mut ctx),
        "Python" => parse_python(&mut ctx),
        "Rust" => parse_rust(&mut ctx),
        "Java" => parse_java(&mut ctx),
        "C#" => parse_csharp(&mut ctx),
        "Go" => parse_go(&mut ctx),
        _ => {}
    }

    common_findings(&mut ctx, language);
    check_unused_imports(&mut ctx);
    collect_config_refs(&mut ctx);
    check_braces(&mut ctx, language);

    ctx.facts.referenced_names = ctx.refs.into_iter().collect();
    ctx.facts
}

// ---------------------------------------------------------------- JavaScript

fn parse_js(ctx: &mut Ctx) {
    let lines: Vec<&str> = ctx.content.lines().collect();
    let mut class_stack: Vec<(String, i32, usize)> = Vec::new();
    let mut depth: i32 = 0;

    for (i, line) in lines.iter().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        while let Some((_, _, start_indent)) = class_stack.last() {
            if !trimmed.is_empty() && indent <= *start_indent && depth <= 0 {
                class_stack.pop();
            } else {
                break;
            }
        }

        if let Some(c) = JS_CLASS_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(
                name,
                SymbolKind::Class,
                ln,
                1,
                line.contains("export"),
                None,
                None,
            );
            ctx.relations_from_line(name, line);
            class_stack.push((name.to_string(), depth, indent));
        } else if let Some(c) = JS_FUNC_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            let container = class_stack.last().map(|(n, _, _)| n.clone());
            ctx.symbol(
                name,
                if container.is_some() { SymbolKind::Method } else { SymbolKind::Function },
                ln,
                line.find(name).unwrap_or(0) as u32 + 1,
                line.contains("export"),
                container,
                count_params(line),
            );
        } else if let Some(c) = JS_VAR_FN_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(
                name,
                SymbolKind::Function,
                ln,
                line.find(name).unwrap_or(0) as u32 + 1,
                line.contains("export"),
                None,
                count_params(line),
            );
        } else if let Some(c) = JS_INTERFACE_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(name, SymbolKind::Interface, ln, 1, line.contains("export"), None, None);
        } else if let Some(c) = JS_TYPE_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(name, SymbolKind::Type, ln, 1, line.contains("export"), None, None);
        } else if let Some(c) = JS_ENUM_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(name, SymbolKind::Enum, ln, 1, line.contains("export"), None, None);
        } else if !class_stack.is_empty() {
            if let Some(c) = JS_METHOD_RE.captures(line) {
                let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
                if !matches!(
                    name,
                    "if" | "for" | "while" | "switch" | "catch" | "function" | "return" | "constructor"
                ) {
                    let container = class_stack.last().map(|(n, _, _)| n.clone());
                    ctx.symbol(name, SymbolKind::Method, ln, line.find(name).unwrap_or(0) as u32 + 1, false, container, count_params(line));
                }
            }
        }

        if let Some(c) = JS_ROUTE_RE.captures(line) {
            let method = c.get(1).map(|m| m.as_str()).unwrap_or("ANY").to_ascii_uppercase();
            let path = c.get(2).map(|m| m.as_str()).unwrap_or("");
            ctx.facts.routes.push(RouteRef {
                method,
                path: path.to_string(),
                line: ln,
                handler: None,
            });
        }

        depth += brace_delta(line);
        if depth < 0 {
            depth = 0;
        }
    }

    for caps in JS_FROM_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let clause = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let spec = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let is_export = full.as_str().trim_start().starts_with("export");
        let names = parse_js_clause(clause);
        let kind = if is_export { "re-export" } else { "import" };
        ctx.import(spec, ln, col, kind, names, full.as_str());
    }
    for caps in JS_SIDE_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let spec = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        ctx.import(spec, ln, col, "side-effect", Vec::new(), full.as_str());
    }
    for caps in JS_REQUIRE_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let spec = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        ctx.import(spec, ln, col, "require", vec![name.to_string()], full.as_str());
    }
    for caps in JS_DYNAMIC_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let spec = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        ctx.import(spec, ln, col, "dynamic-import", Vec::new(), full.as_str());
    }
}

fn parse_js_clause(clause: &str) -> Vec<String> {
    let mut out = Vec::new();
    let clause = clause.trim();
    if clause.is_empty() {
        return out;
    }
    let clause = clause.strip_prefix("type ").unwrap_or(clause);
    let mut rest = clause;
    if let Some(open) = clause.find('{') {
        let before = &clause[..open];
        let close = clause.rfind('}').unwrap_or(clause.len());
        let inside = &clause[open + 1..close];
        for part in inside.split(',') {
            let part = part.trim().trim_start_matches("type ").trim();
            if part.is_empty() {
                continue;
            }
            let local = part
                .split_whitespace()
                .last()
                .unwrap_or(part)
                .trim_matches(',');
            if !local.is_empty() {
                out.push(local.to_string());
            }
        }
        rest = before;
    }
    for part in rest.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some(ns) = part.strip_prefix("* as ") {
            out.push(ns.trim().to_string());
        } else {
            let local = part.split_whitespace().last().unwrap_or(part).trim();
            if !local.is_empty() {
                out.push(local.to_string());
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

// -------------------------------------------------------------------- Python

fn leading_width(s: &str) -> usize {
    s.chars().take_while(|c| *c == ' ' || *c == '\t').count()
}

fn parse_python(ctx: &mut Ctx) {
    let mut class_indent: Option<(String, usize)> = None;
    let mut last_def_indent: Option<usize> = None;

    for (i, line) in ctx.content.lines().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_width(line);
        if let Some((_, ci)) = class_indent {
            if indent <= ci && !trimmed.starts_with('@') {
                class_indent = None;
            }
        }
        if let Some(c) = PY_CLASS_RE.captures(line) {
            let name = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let public = !name.starts_with('_');
            ctx.symbol(name, SymbolKind::Class, ln, indent as u32 + 1, public, None, None);
            if let Some(bases) = line.split('(').nth(1) {
                for base in bases.split(')').next().unwrap_or("").split(',') {
                    let b = base.trim().split('=').next().unwrap_or("").trim();
                    if !b.is_empty() && b != "object" {
                        ctx.relation(name, b, false);
                    }
                }
            }
            class_indent = Some((name.to_string(), indent));
            last_def_indent = None;
        } else if let Some(c) = PY_DEF_RE.captures(line) {
            let name = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let params = c.get(3).map(|m| m.as_str()).unwrap_or("");
            let container = class_indent.as_ref().map(|(n, _)| n.clone());
            let kind = if container.is_some() {
                SymbolKind::Method
            } else {
                SymbolKind::Function
            };
            let public = !name.starts_with('_');
            ctx.symbol(
                name,
                kind,
                ln,
                indent as u32 + 1,
                public,
                container,
                Some(params.split(',').filter(|p| !p.trim().is_empty()).count() as u32),
            );
            last_def_indent = Some(indent);
        } else if let Some(c) = PY_ROUTE_RE.captures(line) {
            let method = c.get(1).map(|m| m.as_str()).unwrap_or("ANY").to_ascii_uppercase();
            let path = c.get(2).map(|m| m.as_str()).unwrap_or("");
            ctx.facts.routes.push(RouteRef {
                method,
                path: path.to_string(),
                line: ln,
                handler: None,
            });
        }

        if let Some(c) = PY_IMPORT_RE.captures(line) {
            let mods = c.get(1).map(|m| m.as_str()).unwrap_or("");
            for part in mods.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let tokens: Vec<&str> = part.split_whitespace().collect();
                let spec = tokens.first().copied().unwrap_or(part);
                let local = if tokens.len() >= 3 && tokens[1] == "as" {
                    tokens[2]
                } else {
                    spec.split('.').next().unwrap_or(spec)
                };
                ctx.import(spec, ln, indent as u32 + 1, "import", vec![local.to_string()], line);
            }
        } else if let Some(c) = PY_FROM_RE.captures(line) {
            let spec = c.get(1).map(|m| m.as_str()).unwrap_or("");
            let names = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let mut local_names = Vec::new();
            for part in names.split(',') {
                let part = part.trim().trim_matches(|c| c == '(' || c == ')');
                if part.is_empty() {
                    continue;
                }
                let toks: Vec<&str> = part.split_whitespace().collect();
                if toks.len() >= 3 && toks[1] == "as" {
                    local_names.push(toks[2].to_string());
                } else if let Some(first) = toks.first() {
                    if *first != "*" {
                        local_names.push(first.to_string());
                    }
                }
            }
            let kind = if names.contains('*') { "star-import" } else { "from-import" };
            ctx.import(spec, ln, indent as u32 + 1, kind, local_names, line);
        }

        if PY_BARE_EXCEPT_RE.is_match(line) {
            let next_is_pass = ctx
                .content
                .lines()
                .nth(i + 1)
                .map(|l| PY_PASS_RE.is_match(l))
                .unwrap_or(false);
            ctx.push(make_finding(
                ctx.project_id,
                ctx.rel,
                "logic.bare-except",
                if next_is_pass { Severity::Medium } else { Severity::Low },
                Category::Logic,
                "Bare exception handler",
                "A bare `except:` catches every exception, including KeyboardInterrupt and SystemExit, which can hide real failures.",
                line,
                "Catch specific exception types and log or re-raise unexpected errors.",
                "roottrace-syntax",
                0.8,
                ln,
                indent as u32 + 1,
            ));
        }
        let _ = last_def_indent;
    }
}

// ---------------------------------------------------------------------- Rust

fn parse_rust(ctx: &mut Ctx) {
    let mut impl_stack: Vec<(String, i32)> = Vec::new();
    let mut depth = 0i32;
    for (i, line) in ctx.content.lines().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            depth += brace_delta(line);
            continue;
        }
        if let Some(c) = RS_IMPL_RE.captures(line) {
            let spec = c.get(1).unwrap_or(c.get(0).unwrap()).as_str();
            if let Some((trait_name, type_name)) = spec.split_once(" for ") {
                let ty = type_name.trim().split('<').next().unwrap_or("").trim();
                let tr = trait_name.trim().split('<').next().unwrap_or("").trim();
                if !ty.is_empty() && !tr.is_empty() {
                    ctx.relation(ty, tr, true);
                }
            }
            impl_stack.push((spec.to_string(), depth));
        }
        if let Some(c) = RS_FN_RE.captures(line) {
            let name = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let exported = c.get(1).is_some();
            let container = impl_stack.last().map(|(n, _)| n.clone());
            ctx.symbol(
                name,
                if container.is_some() { SymbolKind::Method } else { SymbolKind::Function },
                ln,
                line.find(name).unwrap_or(0) as u32 + 1,
                exported,
                container,
                count_params(line),
            );
        } else if let Some(c) = RS_TYPE_RE.captures(line) {
            let kind = c.get(2).map(|m| m.as_str()).unwrap_or("struct");
            let name = c.get(3).map(|m| m.as_str()).unwrap_or("");
            let sk = match kind {
                "struct" => SymbolKind::Struct,
                "enum" => SymbolKind::Enum,
                "trait" => SymbolKind::Trait,
                "type" => SymbolKind::Type,
                _ => SymbolKind::Other,
            };
            ctx.symbol(name, sk, ln, line.find(name).unwrap_or(0) as u32 + 1, c.get(1).is_some(), None, None);
        }

        depth += brace_delta(line);
        if depth < 0 {
            depth = 0;
        }
        while let Some((_, d)) = impl_stack.last() {
            if depth <= *d {
                impl_stack.pop();
            } else {
                break;
            }
        }
    }

    for caps in RS_USE_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let path = caps.get(1).map(|m| m.as_str()).unwrap_or("").trim();
        let names = parse_rust_use_names(path);
        ctx.import(path, ln, col, "use", names, full.as_str());
    }
    for caps in RS_MOD_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let name = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        ctx.import(name, ln, col, "mod", vec![name.to_string()], full.as_str());
    }
}

fn parse_rust_use_names(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let core = path.split(" as ").next().unwrap_or(path);
    if let Some(open) = core.find('{') {
        let close = core.rfind('}').unwrap_or(core.len());
        for part in core[open + 1..close].split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let name = part
                .split_whitespace()
                .last()
                .unwrap_or(part)
                .trim_matches(|c| c == '*' || c == ',');
            if name != "self" && !name.is_empty() {
                out.push(name.to_string());
            }
        }
    } else if let Some(name) = core.rsplit("::").next() {
        if name != "self" && name != "*" {
            out.push(name.to_string());
        }
    }
    out
}

// ---------------------------------------------------------------------- Java

fn parse_java(ctx: &mut Ctx) {
    for (i, line) in ctx.content.lines().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if let Some(c) = JAVA_TYPE_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(name, SymbolKind::Class, ln, 1, line.contains("public"), None, None);
            ctx.relations_from_line(name, line);
        } else if let Some(c) = JAVA_METHOD_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            if !matches!(
                name,
                "if" | "for" | "while" | "switch" | "catch" | "try" | "do" | "synchronized" | "new"
            ) && !trimmed.starts_with('@')
            {
                ctx.symbol(name, SymbolKind::Method, ln, line.find(name).unwrap_or(0) as u32 + 1, line.contains("public"), None, count_params(line));
            }
        }
        if let Some(c) = JAVA_ROUTE_RE.captures(line) {
            let verb = c.get(1).map(|m| m.as_str()).unwrap_or("Request").to_ascii_uppercase();
            let path = c.get(2).map(|m| m.as_str()).unwrap_or("");
            ctx.facts.routes.push(RouteRef {
                method: if verb == "REQUEST" { "ANY".into() } else { verb },
                path: path.to_string(),
                line: ln,
                handler: None,
            });
        }
    }
    for caps in JAVA_IMPORT_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let spec = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let name = spec.rsplit('.').next().unwrap_or(spec);
        ctx.import(spec, ln, col, "import", if name == "*" { vec![] } else { vec![name.to_string()] }, full.as_str());
    }
}

// ------------------------------------------------------------------------ C#

fn parse_csharp(ctx: &mut Ctx) {
    for (i, line) in ctx.content.lines().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        if let Some(c) = CS_TYPE_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            ctx.symbol(name, SymbolKind::Class, ln, 1, line.contains("public"), None, None);
            ctx.relations_from_line(name, line);
        } else if let Some(c) = CS_METHOD_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            if !matches!(name, "if" | "for" | "foreach" | "while" | "switch" | "catch" | "using" | "lock")
            {
                ctx.symbol(name, SymbolKind::Method, ln, line.find(name).unwrap_or(0) as u32 + 1, line.contains("public"), None, count_params(line));
            }
        }
        if let Some(c) = CS_ROUTE_RE.captures(line) {
            let verb = c.get(1).map(|m| m.as_str()).unwrap_or("Route");
            let path = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let method = verb.trim_start_matches("Http").to_ascii_uppercase();
            ctx.facts.routes.push(RouteRef {
                method: if method == "ROUTE" { "ANY".into() } else { method },
                path: path.to_string(),
                line: ln,
                handler: None,
            });
        }
    }
    for caps in CS_USING_RE.captures_iter(ctx.content) {
        let full = caps.get(0).unwrap();
        let (ln, col) = line_col_at(ctx.content, full.start());
        let spec = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let name = spec.rsplit('.').next().unwrap_or(spec);
        ctx.import(spec, ln, col, "using", vec![name.to_string()], full.as_str());
    }
}

// ------------------------------------------------------------------------ Go

fn parse_go(ctx: &mut Ctx) {
    let mut in_import_block = false;
    for (i, line) in ctx.content.lines().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(c) = GO_FUNC_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            let exported = name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false);
            ctx.symbol(name, SymbolKind::Function, ln, 1, exported, None, count_params(line));
        } else if let Some(c) = GO_TYPE_RE.captures(line) {
            let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
            let kind = c.get(2).map(|m| m.as_str()).unwrap_or("type");
            let sk = match kind {
                "interface" => SymbolKind::Interface,
                "struct" => SymbolKind::Struct,
                _ => SymbolKind::Type,
            };
            let exported = name.chars().next().map(|c| c.is_uppercase()).unwrap_or(false);
            ctx.symbol(name, sk, ln, 1, exported, None, None);
        }
        if let Some(c) = GO_ROUTE_RE.captures(line) {
            let path = c.get(1).or_else(|| c.get(3)).map(|m| m.as_str()).unwrap_or("");
            let method = c
                .get(2)
                .map(|m| m.as_str().to_ascii_uppercase())
                .unwrap_or_else(|| "ANY".into());
            ctx.facts.routes.push(RouteRef { method, path: path.to_string(), line: ln, handler: None });
        }

        if GO_IMPORT_BLOCK_RE.is_match(line) {
            in_import_block = true;
            continue;
        }
        if in_import_block {
            if trimmed.starts_with(')') {
                in_import_block = false;
                continue;
            }
            if let Some(c) = GO_IMPORT_ITEM_RE.captures(line) {
                let alias = c.get(1).map(|m| m.as_str()).unwrap_or("");
                let spec = c.get(2).map(|m| m.as_str()).unwrap_or("");
                let local = if alias.is_empty() || alias == "_" || alias == "." {
                    spec.rsplit('/').next().unwrap_or(spec)
                } else {
                    alias
                };
                ctx.import(spec, ln, 1, "import", if alias == "_" { vec![] } else { vec![local.to_string()] }, line);
            }
            continue;
        }
        if let Some(c) = GO_IMPORT_SINGLE_RE.captures(line) {
            let alias = c.get(1).map(|m| m.as_str()).unwrap_or("");
            let spec = c.get(2).map(|m| m.as_str()).unwrap_or("");
            let local = if alias.is_empty() || alias == "_" || alias == "." {
                spec.rsplit('/').next().unwrap_or(spec)
            } else {
                alias
            };
            ctx.import(spec, ln, 1, "import", if alias == "_" { vec![] } else { vec![local.to_string()] }, line);
        }
    }
}

// ------------------------------------------------------------ common checks

fn common_findings(ctx: &mut Ctx, language: &str) {
    let code_lang = matches!(
        language,
        "JavaScript" | "TypeScript" | "Python" | "Rust" | "Java" | "C#" | "Go" | "PHP" | "Ruby"
    );
    for (i, line) in ctx.content.lines().enumerate() {
        let ln = i as u32 + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(c) = TODO_RE.captures(line) {
            let tag = c.get(1).map(|m| m.as_str()).unwrap_or("TODO").to_ascii_uppercase();
            let text = c.get(2).map(|m| m.as_str()).unwrap_or("").trim();
            ctx.push(make_finding(
                ctx.project_id,
                ctx.rel,
                "maintainability.todo",
                Severity::Info,
                Category::Maintainability,
                &format!("{tag} marker"),
                "An unresolved engineering marker was found in source code. It is not necessarily a defect, but it is a known unfinished area.",
                line,
                "Review the marker and either resolve it or track it in the issue tracker.",
                "roottrace-syntax",
                0.95,
                ln,
                line.find("TODO").or_else(|| line.find("FIXME")).or_else(|| line.find("HACK")).or_else(|| line.find("XXX")).unwrap_or(0) as u32 + 1,
            ));
            let _ = text;
        }
        if let Some(c) = SECRET_ASSIGN_RE.captures(line) {
            let key = c.get(1).map(|m| m.as_str()).unwrap_or("secret");
            let value = c.get(2).map(|m| m.as_str()).unwrap_or("");
            if !value.contains("${")
                && !value.starts_with("process.env")
                && !value.starts_with("os.environ")
                && !value.to_ascii_lowercase().contains("example")
                && !value.to_ascii_lowercase().contains("changeme")
            {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.hardcoded-secret",
                    Severity::High,
                    Category::Security,
                    "Possible hardcoded credential",
                    "A credential-like value is assigned directly in source code. The value is redacted in this finding.",
                    line,
                    "Move secrets to environment variables or a secret manager and rotate the exposed value.",
                    "roottrace-secret-scan",
                    0.8,
                    ln,
                    c.get(0).unwrap().start() as u32 + 1,
                ));
                let _ = key;
            }
        }
        if let Some(c) = TOKEN_RE.captures(line) {
            let kind = c.get(1).map(|m| m.as_str()).unwrap_or("token");
            let kind_label = if kind.contains("PRIVATE KEY") { "private key block" } else { "access token" };
            ctx.push(make_finding(
                ctx.project_id,
                ctx.rel,
                "security.exposed-token",
                Severity::Critical,
                Category::Security,
                &format!("Exposed {kind_label}"),
                "A credential-shaped token or private key marker was found in a scanned file. The content is redacted.",
                line,
                "Remove and rotate this credential immediately. Store it outside the repository.",
                "roottrace-secret-scan",
                0.85,
                ln,
                c.get(0).unwrap().start() as u32 + 1,
            ));
        }
        if code_lang {
            if let Some(c) = HTTP_RE.captures(line) {
                let value = c.get(1).map(|m| m.as_str()).unwrap_or("");
                let lower = value.to_ascii_lowercase();
                if !lower.contains("localhost")
                    && !lower.contains("127.0.0.1")
                    && !lower.contains("0.0.0.0")
                    && !lower.contains("w3.org")
                    && !lower.contains("schemas.")
                    && !lower.contains("example.com")
                {
                    ctx.push(make_finding(
                        ctx.project_id,
                        ctx.rel,
                        "security.insecure-http",
                        Severity::Low,
                        Category::Security,
                        "Unencrypted HTTP URL",
                        "A non-local HTTP URL is referenced. Traffic may be intercepted or modified.",
                        line,
                        "Use HTTPS where the remote endpoint supports it.",
                        "roottrace-syntax",
                        0.65,
                        ln,
                        c.get(1).unwrap().start() as u32 + 1,
                    ));
                }
            }
            if let Some(c) = WEAKHASH_RE.captures(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.weak-hash",
                    Severity::Medium,
                    Category::Security,
                    "Weak hash algorithm",
                    "MD5 or SHA-1 is used. These algorithms are not collision resistant and are unsuitable for security-sensitive hashing.",
                    line,
                    "Use SHA-256 or a password-specific KDF such as Argon2/bcrypt for passwords.",
                    "roottrace-syntax",
                    0.75,
                    ln,
                    c.get(0).unwrap().start() as u32 + 1,
                ));
            }
            if let Some(c) = EVAL_RE.captures(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.dynamic-eval",
                    Severity::High,
                    Category::Security,
                    "Dynamic code evaluation",
                    "Dynamic evaluation executes strings as code. If any input can reach it, this is a code-injection risk.",
                    line,
                    "Replace dynamic evaluation with explicit parsing or dispatch.",
                    "roottrace-syntax",
                    0.8,
                    ln,
                    c.get(0).unwrap().start() as u32 + 1,
                ));
            }
            if NEW_FUNCTION_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.dynamic-function",
                    Severity::High,
                    Category::Security,
                    "Runtime function construction",
                    "`new Function` compiles a string as code and can become a code-injection point.",
                    line,
                    "Avoid constructing functions from strings.",
                    "roottrace-syntax",
                    0.8,
                    ln,
                    line.find("new Function").unwrap_or(0) as u32 + 1,
                ));
            }
            if let Some(c) = DANGEROUS_HTML_RE.captures(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.dangerous-html",
                    Severity::Medium,
                    Category::Security,
                    "Unsafe HTML injection point",
                    "`dangerouslySetInnerHTML` bypasses React's escaping. Untrusted content can lead to cross-site scripting.",
                    line,
                    "Sanitize the HTML with a maintained sanitizer or render structured content.",
                    "roottrace-syntax",
                    0.8,
                    ln,
                    c.get(0).unwrap().start() as u32 + 1,
                ));
            }
            if SHELL_TRUE_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.subprocess-shell",
                    Severity::High,
                    Category::Security,
                    "Subprocess invoked through a shell",
                    "`shell=True` interprets shell metacharacters. Untrusted input can execute arbitrary commands.",
                    line,
                    "Pass an argument array with `shell=False` and validate each argument.",
                    "roottrace-syntax",
                    0.85,
                    ln,
                    1,
                ));
            }
            if TLS_OFF_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.tls-verification-disabled",
                    Severity::High,
                    Category::Security,
                    "TLS certificate verification disabled",
                    "Certificate verification is turned off, which allows man-in-the-middle attacks.",
                    line,
                    "Re-enable certificate verification and fix the trust chain instead.",
                    "roottrace-syntax",
                    0.85,
                    ln,
                    1,
                ));
            }
            if SQLI_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.sql-injection",
                    Severity::High,
                    Category::Security,
                    "SQL query built from string interpolation",
                    "A SQL statement is assembled from concatenation or an f-string. Untrusted values can alter the query.",
                    line,
                    "Use parameterized queries or an ORM.",
                    "roottrace-syntax",
                    0.6,
                    ln,
                    1,
                ));
            }
            if DEBUG_MODE_RE.is_match(line)
                && (ctx.rel.ends_with(".py") || ctx.rel.ends_with(".pyw"))
            {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "config.debug-mode",
                    Severity::Medium,
                    Category::Configuration,
                    "Debug mode enabled in application code",
                    "Debug mode can expose stack traces, interactive consoles and internal configuration.",
                    line,
                    "Disable debug mode outside local development.",
                    "roottrace-syntax",
                    0.8,
                    ln,
                    1,
                ));
            }
            if PICKLE_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "security.unsafe-deserialization",
                    Severity::High,
                    Category::Security,
                    "Unsafe pickle deserialization",
                    "Unpickling untrusted data can execute arbitrary code.",
                    line,
                    "Use JSON or a signed, integrity-protected format.",
                    "roottrace-syntax",
                    0.8,
                    ln,
                    1,
                ));
            }
            if EMPTY_CATCH_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "logic.empty-catch",
                    Severity::Medium,
                    Category::Logic,
                    "Silently swallowed exception",
                    "An empty catch block hides failures and makes root-cause analysis harder.",
                    line,
                    "Handle or log the exception, or re-throw it with context.",
                    "roottrace-syntax",
                    0.85,
                    ln,
                    1,
                ));
            }
            if DEBUGGER_RE.is_match(line) {
                ctx.push(make_finding(
                    ctx.project_id,
                    ctx.rel,
                    "maintainability.debugger",
                    Severity::Low,
                    Category::Maintainability,
                    "Debugger statement left in code",
                    "A `debugger` statement can pause execution when developer tools are open.",
                    line,
                    "Remove the debugger statement before shipping.",
                    "roottrace-syntax",
                    0.9,
                    ln,
                    1,
                ));
            }
        }
    }
}

fn collect_config_refs(ctx: &mut Ctx) {
    for c in URL_RE.captures_iter(ctx.content) {
        let full = c.get(0).unwrap();
        let (ln, _) = line_col_at(ctx.content, full.start());
        let url = c.get(1).map(|m| m.as_str()).unwrap_or("");
        let kind = if url.to_ascii_lowercase().starts_with("http") { "url" } else { "database" };
        ctx.facts.config_refs.push(ConfigRef {
            kind: kind.into(),
            value: redact_url(&truncate(url, 300)),
            line: ln,
        });
    }
    for c in ENV_RE.captures_iter(ctx.content) {
        let full = c.get(0).unwrap();
        let (ln, _) = line_col_at(ctx.content, full.start());
        let name = c.get(1).map(|m| m.as_str()).unwrap_or("");
        ctx.facts.config_refs.push(ConfigRef {
            kind: "env".into(),
            value: name.to_string(),
            line: ln,
        });
    }
}

fn check_unused_imports(ctx: &mut Ctx) {
    if ctx.rel.ends_with("__init__.py")
        || ctx.rel.ends_with("index.ts")
        || ctx.rel.ends_with("index.tsx")
        || ctx.rel.ends_with("index.js")
        || ctx.rel.ends_with("index.jsx")
        || ctx.rel.ends_with(".d.ts")
        || ctx.content.contains("__all__")
    {
        return;
    }
    let mut results = Vec::new();
    for imp in &ctx.facts.imports {
        if matches!(imp.kind.as_str(), "side-effect" | "star-import" | "re-export" | "dynamic-import" | "mod")
        {
            continue;
        }
        for name in &imp.names {
            if name.len() < 2 || name == "_" || name == "self" {
                continue;
            }
            let total = count_word(ctx.content, name);
            let in_import = count_word(&imp.statement, name);
            if total <= in_import.max(1) {
                results.push((name.clone(), imp.line, imp.column, imp.statement.clone(), imp.specifier.clone()));
            }
        }
    }
    for (name, line, col, statement, spec) in results {
        ctx.push(make_finding(
            ctx.project_id,
            ctx.rel,
            "maintainability.unused-import",
            Severity::Low,
            Category::Maintainability,
            &format!("Unused import: {name}"),
            &format!(
                "`{name}` is imported from `{spec}` but is not referenced elsewhere in this file. This is a syntax-level heuristic; dynamic or macro usage may not be visible."
            ),
            &statement,
            "Remove the unused import or use it.",
            "roottrace-syntax",
            0.62,
            line,
            col,
        ));
    }
}

fn check_braces(ctx: &mut Ctx, language: &str) {
    if !matches!(language, "JavaScript" | "TypeScript" | "Go") {
        return;
    }
    let stripped = strip_code(ctx.content);
    let mut stack: Vec<(char, usize)> = Vec::new();
    let pairs = |open: char| match open {
        '(' => ')',
        '{' => '}',
        '[' => ']',
        _ => open,
    };
    let mut problem: Option<(usize, String)> = None;
    for (idx, ch) in stripped.char_indices() {
        match ch {
            '(' | '{' | '[' => stack.push((ch, idx)),
            ')' | '}' | ']' => {
                if let Some((open, _)) = stack.pop() {
                    if pairs(open) != ch {
                        problem = Some((idx, "mismatched closing bracket".into()));
                        break;
                    }
                } else {
                    problem = Some((idx, "closing bracket without an opener".into()));
                    break;
                }
            }
            _ => {}
        }
    }
    if problem.is_none() {
        if let Some((open, idx)) = stack.last() {
            problem = Some((*idx, format!("unclosed `{open}` bracket")));
        }
    }
    if let Some((idx, detail)) = problem {
        let (line, col) = line_col_at(ctx.content, idx);
        ctx.push(make_finding(
            ctx.project_id,
            ctx.rel,
            "syntax.bracket-balance",
            Severity::Medium,
            Category::Syntax,
            "Bracket balance check failed",
            &format!("A lightweight lexical check found {detail}. This is not a full compiler diagnostic; comments and strings are stripped before checking, but template syntax can still confuse it."),
            ctx.content.lines().nth(line.saturating_sub(1) as usize).unwrap_or(""),
            "Run the project's compiler or linter to confirm and locate the syntax error.",
            "roottrace-syntax",
            0.55,
            line,
            col,
        ));
    }
}

fn strip_code(content: &str) -> String {
    let bytes: Vec<char> = content.chars().collect();
    let mut out = String::with_capacity(content.len());
    let mut i = 0;
    #[derive(PartialEq)]
    enum S {
        Normal,
        Line,
        Block,
        Single,
        Double,
        Backtick,
    }
    let mut state = S::Normal;
    while i < bytes.len() {
        let c = bytes[i];
        let next = bytes.get(i + 1).copied();
        match state {
            S::Normal => {
                if c == '/' && next == Some('/') {
                    state = S::Line;
                    out.push(' ');
                    i += 2;
                    continue;
                }
                if c == '/' && next == Some('*') {
                    state = S::Block;
                    out.push(' ');
                    i += 2;
                    continue;
                }
                match c {
                    '\'' => {
                        state = S::Single;
                        out.push(' ');
                    }
                    '"' => {
                        state = S::Double;
                        out.push(' ');
                    }
                    '`' => {
                        state = S::Backtick;
                        out.push(' ');
                    }
                    _ => out.push(c),
                }
            }
            S::Line => {
                if c == '\n' {
                    state = S::Normal;
                    out.push('\n');
                }
            }
            S::Block => {
                if c == '*' && next == Some('/') {
                    state = S::Normal;
                    i += 1;
                }
            }
            S::Single | S::Double | S::Backtick => {
                let quote = match state {
                    S::Single => '\'',
                    S::Double => '"',
                    _ => '`',
                };
                if c == '\\' {
                    i += 1;
                } else if c == quote {
                    state = S::Normal;
                }
                if c == '\n' {
                    out.push('\n');
                }
            }
        }
        i += 1;
    }
    out
}

fn count_word(text: &str, word: &str) -> usize {
    let pattern = format!(r"(?i)(?:^|[^A-Za-z0-9_$]){}(?:[^A-Za-z0-9_$]|$)", regex::escape(word));
    Regex::new(&pattern)
        .map(|r| r.find_iter(text).count())
        .unwrap_or(0)
}

fn count_params(line: &str) -> Option<u32> {
    let open = line.find('(')?;
    let close = line[open..].find(')')? + open;
    let inside = &line[open + 1..close];
    if inside.trim().is_empty() {
        Some(0)
    } else {
        Some(inside.split(',').count() as u32)
    }
}

fn brace_delta(line: &str) -> i32 {
    let stripped = strip_code(line);
    let mut d = 0;
    for c in stripped.chars() {
        if c == '{' {
            d += 1;
        } else if c == '}' {
            d -= 1;
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_imports_and_symbols() {
        let src = r#"
import React, { useState } from "react";
import "./side-effect";
const fs = require("fs");
export function hello(name) { return name; }
export class Widget { render() { return null; } }
"#;
        let facts = parse_file("p1", "src/app.jsx", "JavaScript", src, "h", 0, 10);
        assert!(facts.imports.iter().any(|i| i.specifier == "react"));
        assert!(facts.imports.iter().any(|i| i.specifier == "./side-effect"));
        assert!(facts.symbols.iter().any(|s| s.name == "hello"));
        assert!(facts.symbols.iter().any(|s| s.name == "Widget"));
        assert!(facts.symbols.iter().any(|s| s.name == "render"));
    }

    #[test]
    fn detects_secret_and_weak_hash() {
        let src = r#"
const api_key = "abcdef1234567890";
const h = crypto.createHash("md5");
eval("2+2");
"#;
        let facts = parse_file("p1", "src/x.js", "JavaScript", src, "h", 0, 10);
        assert!(facts.local_findings.iter().any(|f| f.rule_id == "security.hardcoded-secret"));
        assert!(facts.local_findings.iter().any(|f| f.rule_id == "security.weak-hash"));
        assert!(facts.local_findings.iter().any(|f| f.rule_id == "security.dynamic-eval"));
        let secret = facts.local_findings.iter().find(|f| f.rule_id == "security.hardcoded-secret").unwrap();
        assert!(!secret.evidence.contains("abcdef1234567890"));
    }

    #[test]
    fn python_imports() {
        let src = "import os\nfrom .utils import helper as h\n\ndef run():\n    return h(os.getcwd())\n";
        let facts = parse_file("p1", "pkg/app.py", "Python", src, "h", 0, 10);
        assert!(facts.imports.iter().any(|i| i.specifier == ".utils"));
        assert!(facts.symbols.iter().any(|s| s.name == "run"));
        assert!(!facts.local_findings.iter().any(|f| f.rule_id == "maintainability.unused-import"));
    }

    #[test]
    fn rust_use_and_fn() {
        let src = "use crate::core::{A, B as C};\nmod util;\npub fn run() {}\n";
        let facts = parse_file("p1", "src/lib.rs", "Rust", src, "h", 0, 10);
        assert!(facts.imports.iter().any(|i| i.kind == "use"));
        assert!(facts.imports.iter().any(|i| i.kind == "mod"));
        assert!(facts.symbols.iter().any(|s| s.name == "run" && s.exported));
    }
}
