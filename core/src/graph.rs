use crate::lang::{is_go_stdlib, is_js_builtin, is_python_stdlib, is_rust_builtin, js_package_name, go_package_root, ManifestInfo, ProjectMetadata};
use crate::model::*;
use crate::util::{redact_url, rt_id, truncate};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct UnresolvedImport {
    pub file: String,
    pub specifier: String,
    pub line: u32,
    pub column: u32,
    pub language: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct GraphBuild {
    pub graph: GraphData,
    pub unresolved: Vec<UnresolvedImport>,
    pub notes: Vec<String>,
}

const MAX_NODES: usize = 12_000;
const MAX_EDGES: usize = 40_000;
const MAX_SYMBOLS: usize = 4_000;
const MAX_CALL_EDGES: usize = 6_000;

pub fn file_node_id(rel: &str) -> String {
    format!("file:{rel}")
}

pub fn build_graph(
    project_id: &str,
    files: &[FileEntry],
    facts: &HashMap<String, FileFacts>,
    meta: &ProjectMetadata,
) -> GraphBuild {
    let mut out = GraphBuild::default();
    let mut nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: BTreeMap<String, GraphEdge> = BTreeMap::new();
    let mut truncated = false;

    let add_node = |nodes: &mut BTreeMap<String, GraphNode>, node: GraphNode| -> bool {
        if nodes.contains_key(&node.id) {
            return true;
        }
        if nodes.len() >= MAX_NODES {
            return false;
        }
        nodes.insert(node.id.clone(), node);
        true
    };
    let add_edge = |edges: &mut BTreeMap<String, GraphEdge>, edge: GraphEdge| -> bool {
        if edges.contains_key(&edge.id) {
            return true;
        }
        if edges.len() >= MAX_EDGES {
            return false;
        }
        edges.insert(edge.id.clone(), edge);
        true
    };

    let included: BTreeSet<String> = files
        .iter()
        .filter(|f| include_file(f))
        .map(|f| f.path.clone())
        .collect();
    let all_files: BTreeSet<String> = files.iter().map(|f| f.path.clone()).collect();

    for f in files.iter().filter(|f| include_file(f)) {
        let kind = match f.kind {
            FileKind::Manifest | FileKind::Config => NodeKind::Config,
            FileKind::Test => NodeKind::File,
            _ => NodeKind::File,
        };
        let label = f
            .path
            .rsplit('/')
            .next()
            .unwrap_or(&f.path)
            .to_string();
        if !add_node(
            &mut nodes,
            GraphNode {
                id: file_node_id(&f.path),
                kind,
                label,
                path: Some(f.path.clone()),
                meta: serde_json::json!({
                    "language": f.language,
                    "size": f.size,
                    "lines": f.lines,
                    "file_kind": f.kind.as_str(),
                    "is_test": f.is_test,
                }),
            },
        ) {
            truncated = true;
        }
    }

    // Declaration edges from manifests and files.
    for m in &meta.manifests {
        let eco = ecosystem_for_manifest(&m.kind);
        if let Some(name) = &m.package_name {
            let id = format!("pkg:{eco}:{name}");
            if add_node(
                &mut nodes,
                GraphNode {
                    id: id.clone(),
                    kind: NodeKind::Package,
                    label: name.clone(),
                    path: if m.rel_path.is_empty() { None } else { Some(m.rel_path.clone()) },
                    meta: serde_json::json!({"ecosystem": eco, "internal": true, "manifest": m.rel_path}),
                },
            ) {
                let prefix = if m.dir.is_empty() {
                    String::new()
                } else {
                    format!("{}/", m.dir.trim_end_matches('/'))
                };
                for rel in &included {
                    if prefix.is_empty() || rel.starts_with(&prefix) {
                        let eid = rt_id(&[project_id, &id, &file_node_id(rel), "contains"]);
                        if !add_edge(
                            &mut edges,
                            GraphEdge {
                                id: eid,
                                from: id.clone(),
                                to: file_node_id(rel),
                                kind: EdgeKind::Contains,
                                provenance: "manifest directory containment".into(),
                                meta: serde_json::json!({}),
                            },
                        ) {
                            truncated = true;
                        }
                    }
                }
            }
        }
        for (dep, range, eco) in &m.dependencies {
            if dep.is_empty() {
                continue;
            }
            let id = format!("pkg:{eco}:{dep}");
            add_node(
                &mut nodes,
                GraphNode {
                    id: id.clone(),
                    kind: NodeKind::Package,
                    label: dep.clone(),
                    path: None,
                    meta: serde_json::json!({"ecosystem": eco, "internal": false, "declared_range": range}),
                },
            );
            let from = file_node_id(&m.rel_path);
            if included.contains(&m.rel_path) {
                add_edge(
                    &mut edges,
                    GraphEdge {
                        id: rt_id(&[project_id, &from, &id, "depends_on"]),
                        from,
                        to: id,
                        kind: EdgeKind::DependsOn,
                        provenance: format!("declared in {}", m.rel_path),
                        meta: serde_json::json!({"range": range}),
                    },
                );
            }
        }
    }

    // Services are created for packages that declare routes or an entry point.
    let mut service_dirs: BTreeSet<String> = BTreeSet::new();
    for (rel, f) in facts {
        if !f.routes.is_empty() {
            if let Some((dir, _name)) = package_for_dir(rel, meta) {
                service_dirs.insert(dir);
            } else {
                service_dirs.insert(String::new());
            }
        }
    }
    for dir in &service_dirs {
        let label = if dir.is_empty() {
            files
                .iter()
                .find(|f| f.path == "package.json")
                .and_then(|_| Some("root service".to_string()))
                .unwrap_or_else(|| "application".to_string())
        } else {
            meta.package_dirs
                .iter()
                .find(|(d, _)| d == dir)
                .map(|(_, n)| n.clone())
                .unwrap_or_else(|| dir.rsplit('/').next().unwrap_or(dir).to_string())
        };
        let service_id = format!("service:{}", if dir.is_empty() { "root" } else { dir });
        add_node(
            &mut nodes,
            GraphNode {
                id: service_id.clone(),
                kind: NodeKind::Service,
                label,
                path: if dir.is_empty() { None } else { Some(dir.clone()) },
                meta: serde_json::json!({"routes": true}),
            },
        );
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{}/", dir.trim_end_matches('/'))
        };
        for (rel, f) in facts {
            if !f.routes.is_empty() && (prefix.is_empty() || rel.starts_with(&prefix)) {
                add_edge(
                    &mut edges,
                    GraphEdge {
                        id: rt_id(&[project_id, &service_id, &file_node_id(rel), "contains"]),
                        from: service_id.clone(),
                        to: file_node_id(rel),
                        kind: EdgeKind::Contains,
                        provenance: "service route containment".into(),
                        meta: serde_json::json!({}),
                    },
                );
            }
        }
    }

    // Symbols.
    let mut symbol_map: HashMap<String, Vec<(String, String)>> = HashMap::new();
    let mut symbol_count = 0usize;
    for (rel, f) in facts {
        for sym in &f.symbols {
            if symbol_map
                .get(&sym.name)
                .map(|v| v.iter().any(|(r, _)| r == rel))
                .unwrap_or(false)
            {
                continue;
            }
            if symbol_count >= MAX_SYMBOLS {
                truncated = true;
                break;
            }
            let sid = format!("sym:{rel}::{}::{}", sym.kind.as_str(), sym.name);
            let label = if let Some(c) = &sym.container {
                format!("{c}.{}", sym.name)
            } else {
                sym.name.clone()
            };
            add_node(
                &mut nodes,
                GraphNode {
                    id: sid.clone(),
                    kind: sym.kind.node_kind(),
                    label,
                    path: Some(rel.clone()),
                    meta: serde_json::json!({
                        "symbol_kind": sym.kind.as_str(),
                        "line": sym.line,
                        "exported": sym.exported,
                        "params": sym.params,
                    }),
                },
            );
            add_edge(
                &mut edges,
                GraphEdge {
                    id: rt_id(&[project_id, &file_node_id(rel), &sid, "contains"]),
                    from: file_node_id(rel),
                    to: sid.clone(),
                    kind: EdgeKind::Contains,
                    provenance: "syntax declaration".into(),
                    meta: serde_json::json!({"line": sym.line}),
                },
            );
            symbol_map
                .entry(sym.name.clone())
                .or_default()
                .push((rel.clone(), sid.clone()));
            symbol_count += 1;

            for parent in &sym.extends {
                let target = relationship_target(parent, rel, &symbol_map, &mut nodes, project_id);
                add_edge(
                    &mut edges,
                    GraphEdge {
                        id: rt_id(&[project_id, &sid, &target, "inherits"]),
                        from: sid.clone(),
                        to: target,
                        kind: EdgeKind::Inherits,
                        provenance: "class declaration (syntax-level)".into(),
                        meta: serde_json::json!({"parent": parent}),
                    },
                );
            }
            for parent in &sym.implements {
                let target = relationship_target(parent, rel, &symbol_map, &mut nodes, project_id);
                add_edge(
                    &mut edges,
                    GraphEdge {
                        id: rt_id(&[project_id, &sid, &target, "implements"]),
                        from: sid.clone(),
                        to: target,
                        kind: EdgeKind::Implements,
                        provenance: "class declaration (syntax-level)".into(),
                        meta: serde_json::json!({"interface": parent}),
                    },
                );
            }
        }
    }

    // Import resolution.
    let mut unresolved = Vec::new();
    let mut class_map: HashMap<String, Vec<String>> = HashMap::new();
    for (rel, f) in facts {
        for s in &f.symbols {
            if matches!(
                s.kind,
                SymbolKind::Class | SymbolKind::Interface | SymbolKind::Struct | SymbolKind::Enum
            ) {
                class_map.entry(s.name.clone()).or_default().push(rel.clone());
            }
        }
    }

    for (rel, f) in facts {
        let lang = f.language.as_str();
        for imp in &f.imports {
            let resolution = resolve_import(rel, imp, lang, &all_files, meta, &class_map);
            match resolution {
                Resolved::File(target) => {
                    add_edge(
                        &mut edges,
                        GraphEdge {
                            id: rt_id(&[project_id, &file_node_id(rel), &file_node_id(&target), "imports"]),
                            from: file_node_id(rel),
                            to: file_node_id(&target),
                            kind: EdgeKind::Imports,
                            provenance: format!("{} import at line {}", imp.kind, imp.line),
                            meta: serde_json::json!({"specifier": imp.specifier, "line": imp.line}),
                        },
                    );
                }
                Resolved::Package(eco, name) => {
                    let pid = format!("pkg:{eco}:{name}");
                    add_node(
                        &mut nodes,
                        GraphNode {
                            id: pid.clone(),
                            kind: NodeKind::Package,
                            label: name.clone(),
                            path: None,
                            meta: serde_json::json!({"ecosystem": eco, "internal": false}),
                        },
                    );
                    add_edge(
                        &mut edges,
                        GraphEdge {
                            id: rt_id(&[project_id, &file_node_id(rel), &pid, "depends_on"]),
                            from: file_node_id(rel),
                            to: pid,
                            kind: EdgeKind::DependsOn,
                            provenance: format!("{} import at line {}", imp.kind, imp.line),
                            meta: serde_json::json!({"specifier": imp.specifier, "line": imp.line}),
                        },
                    );
                }
                Resolved::Builtin => {}
                Resolved::Unresolved(reason) => {
                    unresolved.push(UnresolvedImport {
                        file: rel.clone(),
                        specifier: imp.specifier.clone(),
                        line: imp.line,
                        column: imp.column,
                        language: lang.to_string(),
                        reason,
                    });
                }
            }
        }
    }

    // Identifier-level call edges. Only globally unique symbol names are used,
    // and they are explicitly marked as syntax-level references.
    let unique_symbols: HashMap<String, (String, String)> = symbol_map
        .iter()
        .filter(|(name, list)| {
            list.len() == 1
                && name.len() >= 3
                && !matches!(
                    name.to_ascii_lowercase().as_str(),
                    "main" | "new" | "get" | "set" | "run" | "init" | "test" | "render" | "renderer"
                )
        })
        .map(|(name, list)| (name.clone(), list[0].clone()))
        .collect();
    let mut call_pairs: BTreeMap<(String, String), u32> = BTreeMap::new();
    let mut call_edges = 0usize;
    let refs_by_file: HashMap<&str, &Vec<String>> = facts
        .iter()
        .map(|(rel, f)| (rel.as_str(), &f.referenced_names))
        .collect();
    for (rel, refs) in refs_by_file {
        for name in refs {
            if let Some((target_rel, target_sid)) = unique_symbols.get(name) {
                if target_rel != rel {
                    if call_edges < MAX_CALL_EDGES {
                        add_edge(
                            &mut edges,
                            GraphEdge {
                                id: rt_id(&[project_id, &file_node_id(rel), target_sid, "calls"]),
                                from: file_node_id(rel),
                                to: target_sid.clone(),
                                kind: EdgeKind::Calls,
                                provenance: "identifier reference (syntax-level)".into(),
                                meta: serde_json::json!({"symbol": name}),
                            },
                        );
                        call_edges += 1;
                    } else {
                        truncated = true;
                    }
                    *call_pairs
                        .entry((rel.to_string(), target_rel.clone()))
                        .or_insert(0) += 1;
                }
            }
        }
    }
    for ((from, to), count) in call_pairs {
        add_edge(
            &mut edges,
            GraphEdge {
                id: rt_id(&[project_id, &file_node_id(&from), &file_node_id(&to), "file-calls"]),
                from: file_node_id(&from),
                to: file_node_id(&to),
                kind: EdgeKind::Calls,
                provenance: "aggregated identifier references (syntax-level)".into(),
                meta: serde_json::json!({"references": count}),
            },
        );
    }

    // Configuration, database, endpoint and external resources.
    let mut db_nodes: BTreeSet<String> = BTreeSet::new();
    let mut env_nodes: BTreeSet<String> = BTreeSet::new();
    let mut url_nodes: BTreeSet<String> = BTreeSet::new();
    for (rel, f) in facts {
        for cfg in &f.config_refs {
            match cfg.kind.as_str() {
                "database" => {
                    let value = redact_url(&cfg.value);
                    let label = compact_connection_label(&value);
                    let id = format!("db:{}", rt_id(&[&label]));
                    if db_nodes.insert(id.clone()) {
                        add_node(
                            &mut nodes,
                            GraphNode {
                                id: id.clone(),
                                kind: NodeKind::Database,
                                label: label.clone(),
                                path: None,
                                meta: serde_json::json!({"redacted": true}),
                            },
                        );
                    }
                    add_edge(
                        &mut edges,
                        GraphEdge {
                            id: rt_id(&[project_id, &file_node_id(rel), &id, "connects_to"]),
                            from: file_node_id(rel),
                            to: id,
                            kind: EdgeKind::ConnectsTo,
                            provenance: "connection string reference (credentials redacted)".into(),
                            meta: serde_json::json!({"line": cfg.line}),
                        },
                    );
                }
                "env" => {
                    let id = format!("env:{}", cfg.value);
                    if env_nodes.insert(id.clone()) {
                        add_node(
                            &mut nodes,
                            GraphNode {
                                id: id.clone(),
                                kind: NodeKind::Config,
                                label: format!("ENV:{}", cfg.value),
                                path: None,
                                meta: serde_json::json!({"environment_variable": cfg.value}),
                            },
                        );
                    }
                    add_edge(
                        &mut edges,
                        GraphEdge {
                            id: rt_id(&[project_id, &file_node_id(rel), &id, "configured_by"]),
                            from: file_node_id(rel),
                            to: id,
                            kind: EdgeKind::ConfiguredBy,
                            provenance: "environment variable reference".into(),
                            meta: serde_json::json!({"line": cfg.line}),
                        },
                    );
                }
                "url" => {
                    if url_nodes.len() >= 200 {
                        truncated = true;
                        continue;
                    }
                    let host = url_host(&cfg.value);
                    let id = format!("url:{}", rt_id(&[&host]));
                    if url_nodes.insert(id.clone()) {
                        add_node(
                            &mut nodes,
                            GraphNode {
                                id: id.clone(),
                                kind: NodeKind::ExternalResource,
                                label: host.clone(),
                                path: None,
                                meta: serde_json::json!({"redacted_url": redact_url(&cfg.value)}),
                            },
                        );
                    }
                    add_edge(
                        &mut edges,
                        GraphEdge {
                            id: rt_id(&[project_id, &file_node_id(rel), &id, "communicates_with"]),
                            from: file_node_id(rel),
                            to: id,
                            kind: EdgeKind::CommunicatesWith,
                            provenance: "URL reference".into(),
                            meta: serde_json::json!({"line": cfg.line}),
                        },
                    );
                }
                _ => {}
            }
        }
        for route in &f.routes {
            let id = format!(
                "api:{}:{}:{}",
                rt_id(&[rel, &route.method, &route.path]),
                route.method,
                route.path
            );
            add_node(
                &mut nodes,
                GraphNode {
                    id: id.clone(),
                    kind: NodeKind::ApiEndpoint,
                    label: format!("{} {}", route.method, route.path),
                    path: Some(rel.clone()),
                    meta: serde_json::json!({"method": route.method, "route": route.path, "line": route.line}),
                },
            );
            add_edge(
                &mut edges,
                GraphEdge {
                    id: rt_id(&[project_id, &file_node_id(rel), &id, "route"]),
                    from: file_node_id(rel),
                    to: id.clone(),
                    kind: EdgeKind::ConnectsTo,
                    provenance: "route declaration".into(),
                    meta: serde_json::json!({"line": route.line}),
                },
            );
            if let Some(service_id) = service_for_file(rel, meta, &service_dirs) {
                add_edge(
                    &mut edges,
                    GraphEdge {
                        id: rt_id(&[project_id, &service_id, &id, "communicates"]),
                        from: service_id,
                        to: id,
                        kind: EdgeKind::CommunicatesWith,
                        provenance: "service exposes endpoint".into(),
                        meta: serde_json::json!({}),
                    },
                );
            }
        }
    }

    let cycles = find_file_cycles(&edges);
    for (node_id, node) in &nodes {
        if node.kind == NodeKind::File || node.kind == NodeKind::Config {
            // no-op: kept for future provenance checks
            let _ = node_id;
        }
    }

    out.graph = GraphData {
        stats: GraphStats {
            nodes: nodes.len(),
            edges: edges.len(),
            files: nodes
                .values()
                .filter(|n| matches!(n.kind, NodeKind::File | NodeKind::Config))
                .count(),
            packages: nodes.values().filter(|n| n.kind == NodeKind::Package).count(),
            symbols: nodes
                .values()
                .filter(|n| matches!(n.kind, NodeKind::Function | NodeKind::Class))
                .count(),
            cycles: cycles.len(),
            truncated,
        },
        nodes: nodes.into_values().collect(),
        edges: edges.into_values().collect(),
        cycles,
    };
    out.unresolved = unresolved;
    if out.graph.stats.truncated {
        out.notes.push(format!(
            "The graph exceeded the configured safety cap ({} nodes / {} edges / {} symbols). The displayed graph is truncated; diagnostics still use the complete file inventory.",
            MAX_NODES, MAX_EDGES, MAX_SYMBOLS
        ));
    }
    out
}

fn include_file(f: &FileEntry) -> bool {
    !f.is_secret
        && !matches!(f.kind, FileKind::Secret | FileKind::Asset | FileKind::Documentation)
        && (crate::lang::is_code_language(&f.language)
            || matches!(f.kind, FileKind::Manifest | FileKind::Config))
}

fn ecosystem_for_manifest(kind: &str) -> &'static str {
    match kind {
        "package.json" => "npm",
        "Cargo.toml" => "cargo",
        "pyproject.toml" | "requirements.txt" => "pip",
        "pom.xml" => "maven",
        "build.gradle" | "build.gradle.kts" => "gradle",
        "go.mod" => "go",
        k if k.ends_with(".csproj") => "nuget",
        _ => "unknown",
    }
}

fn package_for_dir(rel: &str, meta: &ProjectMetadata) -> Option<(String, String)> {
    let dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut best: Option<&ManifestInfo> = None;
    for m in &meta.manifests {
        if m.package_name.is_none() {
            continue;
        }
        if m.dir == dir {
            best = Some(m);
            break;
        }
        if (m.dir.is_empty() || dir.starts_with(&format!("{}/", m.dir)))
            && best.map(|b| b.dir.len() < m.dir.len()).unwrap_or(true)
        {
            best = Some(m);
        }
    }
    best.and_then(|m| Some((m.dir.clone(), m.package_name.clone().unwrap_or_default())))
}

fn service_for_file(rel: &str, meta: &ProjectMetadata, dirs: &BTreeSet<String>) -> Option<String> {
    let mut best: Option<&String> = None;
    for d in dirs {
        let prefix = if d.is_empty() {
            String::new()
        } else {
            format!("{}/", d.trim_end_matches('/'))
        };
        if prefix.is_empty() || rel.starts_with(&prefix) {
            if best.map(|b| b.len() < d.len()).unwrap_or(true) {
                best = Some(d);
            }
        }
    }
    let _ = meta;
    best.map(|d| format!("service:{}", if d.is_empty() { "root" } else { d }))
}

fn relationship_target(
    parent: &str,
    rel: &str,
    symbol_map: &HashMap<String, Vec<(String, String)>>,
    nodes: &mut BTreeMap<String, GraphNode>,
    project_id: &str,
) -> String {
    let _ = project_id;
    if let Some(list) = symbol_map.get(parent) {
        if list.len() == 1 {
            return list[0].1.clone();
        }
    }
    let id = format!("type:{}", parent);
    nodes.entry(id.clone()).or_insert_with(|| GraphNode {
        id: id.clone(),
        kind: NodeKind::Class,
        label: parent.to_string(),
        path: None,
        meta: serde_json::json!({"external": true, "referenced_from": rel}),
    });
    id
}

enum Resolved {
    File(String),
    Package(&'static str, String),
    Builtin,
    Unresolved(String),
}

fn resolve_import(
    rel: &str,
    imp: &ImportRef,
    lang: &str,
    all_files: &BTreeSet<String>,
    meta: &ProjectMetadata,
    class_map: &HashMap<String, Vec<String>>,
) -> Resolved {
    match lang {
        "JavaScript" | "TypeScript" => resolve_js(rel, &imp.specifier, all_files, meta),
        "Python" => resolve_python(rel, imp, all_files, meta),
        "Rust" => resolve_rust(rel, &imp.specifier, all_files, meta),
        "Go" => resolve_go(rel, &imp.specifier, all_files, meta),
        "Java" | "C#" => resolve_typed(rel, &imp.specifier, class_map),
        _ => Resolved::Unresolved("language adapter has no import resolver".into()),
    }
}

fn resolve_js(rel: &str, spec: &str, all_files: &BTreeSet<String>, meta: &ProjectMetadata) -> Resolved {
    let clean = spec.split(['?', '#']).next().unwrap_or(spec);
    let base_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let candidate = if clean.starts_with('.') {
        join_rel(base_dir, clean)
    } else if clean.starts_with('/') {
        join_rel("", clean.trim_start_matches('/'))
    } else if let Some(rest) = clean.strip_prefix("@/") {
        join_rel("src", rest).or_else(|| join_rel("", rest))
    } else if let Some(rest) = clean.strip_prefix("~/") {
        join_rel("src", rest).or_else(|| join_rel("", rest))
    } else {
        None
    };

    if let Some(c) = candidate {
        if let Some(found) = find_js_file(&c, all_files) {
            return Resolved::File(found);
        }
        if clean.starts_with('.') || clean.starts_with('/') {
            return Resolved::Unresolved(format!(
                "relative import `{spec}` does not resolve to a file in the project (checked .ts/.tsx/.js/.jsx/.json/index variants)"
            ));
        }
    }

    if is_js_builtin(clean) {
        return Resolved::Builtin;
    }
    let pkg = js_package_name(clean);
    if meta.js_deps.contains(&pkg) {
        return Resolved::Package("npm", pkg);
    }
    let has_manifest = meta.manifests.iter().any(|m| m.kind == "package.json");
    if has_manifest {
        Resolved::Unresolved(format!(
            "package `{pkg}` is imported but not declared in package.json dependencies"
        ))
    } else {
        Resolved::Unresolved(format!(
            "package `{pkg}` is imported but no package.json manifest was found"
        ))
    }
}

fn find_js_file(base: &str, all_files: &BTreeSet<String>) -> Option<String> {
    let exts = [
        "", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".json", ".vue",
        ".svelte",
    ];
    if all_files.contains(base) && !base.is_empty() {
        return Some(base.to_string());
    }
    for ext in exts.iter().skip(1) {
        let candidate = format!("{base}{ext}");
        if all_files.contains(&candidate) {
            return Some(candidate);
        }
    }
    for ext in exts.iter().skip(1) {
        let candidate = format!("{}/index{ext}", base.trim_end_matches('/'));
        if all_files.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn resolve_python(
    rel: &str,
    imp: &ImportRef,
    all_files: &BTreeSet<String>,
    meta: &ProjectMetadata,
) -> Resolved {
    let spec = imp.specifier.as_str();
    if spec.chars().all(|c| c == '.') {
        let dir = python_base_dir(rel, spec.len());
        let init = format!("{dir}/__init__.py");
        if all_files.contains(&init) {
            return Resolved::File(init);
        }
        for name in &imp.names {
            let candidate = format!("{dir}/{name}.py");
            if all_files.contains(&candidate) {
                return Resolved::File(candidate);
            }
        }
        return Resolved::Unresolved(format!("relative package import `{spec}` not found"));
    }
    if spec.starts_with('.') {
        let dots = spec.chars().take_while(|c| *c == '.').count();
        let rest = spec[dots..].replace('.', "/");
        let dir = python_base_dir(rel, dots);
        let base = if rest.is_empty() {
            dir
        } else if dir.is_empty() {
            rest
        } else {
            format!("{dir}/{rest}")
        };
        if let Some(found) = find_python_file(&base, all_files) {
            return Resolved::File(found);
        }
        return Resolved::Unresolved(format!("relative import `{spec}` does not resolve"));
    }

    let base = spec.replace('.', "/");
    for prefix in ["", "src/"] {
        let p = format!("{prefix}{base}");
        if let Some(found) = find_python_file(&p, all_files) {
            return Resolved::File(found);
        }
    }
    let top = spec.split('.').next().unwrap_or(spec);
    if is_python_stdlib(top) {
        return Resolved::Builtin;
    }
    if meta.py_deps.contains(&top.to_ascii_lowercase()) {
        return Resolved::Package("pip", top.to_string());
    }
    let has_manifest = meta
        .manifests
        .iter()
        .any(|m| matches!(m.kind.as_str(), "pyproject.toml" | "requirements.txt"));
    if meta.py_deps.is_empty() && !has_manifest {
        Resolved::Unresolved(format!(
            "module `{spec}` is not found in the project and no Python dependency manifest was found"
        ))
    } else {
        Resolved::Unresolved(format!(
            "module `{spec}` is not found in the project and is not declared as a dependency"
        ))
    }
}

fn python_base_dir(rel: &str, dots: usize) -> String {
    let mut dir = rel
        .rsplit_once('/')
        .map(|(d, _)| d.to_string())
        .unwrap_or_default();
    for _ in 1..dots {
        if let Some((parent, _)) = dir.rsplit_once('/') {
            dir = parent.to_string();
        } else {
            dir = String::new();
        }
    }
    dir
}

fn find_python_file(base: &str, all_files: &BTreeSet<String>) -> Option<String> {
    for candidate in [
        format!("{base}.py"),
        format!("{base}/__init__.py"),
        format!("{base}.pyi"),
    ] {
        if all_files.contains(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn module_path_for_rust(rel: &str) -> String {
    let mut p = rel.trim_end_matches(".rs").to_string();
    if let Some(rest) = p.strip_prefix("src/") {
        p = rest.to_string();
    }
    if p == "lib" || p == "main" {
        return String::new();
    }
    if let Some(rest) = p.strip_suffix("/mod") {
        return rest.replace('/', "::");
    }
    p.replace('/', "::")
}

fn resolve_rust(rel: &str, spec: &str, all_files: &BTreeSet<String>, meta: &ProjectMetadata) -> Resolved {
    let clean = spec.trim().trim_start_matches("::");
    let current = module_path_for_rust(rel);
    let absolute = if let Some(rest) = clean.strip_prefix("crate::") {
        rest.to_string()
    } else if let Some(rest) = clean.strip_prefix("self::") {
        if current.is_empty() {
            rest.to_string()
        } else {
            format!("{current}::{rest}")
        }
    } else if let Some(rest) = clean.strip_prefix("super::") {
        let parent = current.rsplit_once("::").map(|(p, _)| p).unwrap_or("");
        if parent.is_empty() {
            rest.to_string()
        } else {
            format!("{parent}::{rest}")
        }
    } else {
        clean.to_string()
    };

    if spec.trim_start().starts_with("mod ") {
        return Resolved::Unresolved("mod declaration is parsed separately".into());
    }

    // Try the full path and progressively shorter module prefixes, because the
    // final segments may name a type or function rather than a module.
    let mut parts: Vec<&str> = absolute.split("::").filter(|s| !s.is_empty()).collect();
    while !parts.is_empty() {
        let path = parts.join("/");
        for candidate in [
            format!("src/{path}.rs"),
            format!("src/{path}/mod.rs"),
            format!("{path}.rs"),
            format!("{path}/mod.rs"),
        ] {
            if all_files.contains(&candidate) {
                return Resolved::File(candidate);
            }
        }
        parts.pop();
    }

    // `mod foo;` import refs have kind "mod" and specifier "foo".
    if !clean.contains("::") {
        let dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        for candidate in [
            format!("{dir}/{clean}.rs"),
            format!("{dir}/{clean}/mod.rs"),
        ] {
            if all_files.contains(&candidate) {
                return Resolved::File(candidate);
            }
        }
    }

    let first = absolute.split("::").next().unwrap_or("");
    if is_rust_builtin(first) {
        return Resolved::Builtin;
    }
    if meta.rust_deps.contains(first) {
        return Resolved::Package("cargo", first.to_string());
    }
    Resolved::Unresolved(format!(
        "Rust path `{spec}` does not resolve to a project module and `{first}` is not declared in Cargo.toml"
    ))
}

fn resolve_go(rel: &str, spec: &str, all_files: &BTreeSet<String>, meta: &ProjectMetadata) -> Resolved {
    let first = spec.split('/').next().unwrap_or(spec);
    if is_go_stdlib(first) {
        return Resolved::Builtin;
    }
    if let Some(module) = &meta.go_module {
        if spec == module || spec.starts_with(&format!("{module}/")) {
            let dir = spec[module.len()..].trim_start_matches('/');
            let prefix = if dir.is_empty() {
                String::new()
            } else {
                format!("{dir}/")
            };
            let candidate = all_files
                .iter()
                .find(|f| f.ends_with(".go") && (prefix.is_empty() || f.starts_with(&prefix)))
                .cloned();
            if let Some(c) = candidate {
                return Resolved::File(c);
            }
            return Resolved::Unresolved(format!(
                "internal Go package `{spec}` has no .go file in directory `{dir}`"
            ));
        }
    }
    let root = go_package_root(spec, meta.go_module.as_deref());
    if meta.go_deps.contains(&root) {
        return Resolved::Package("go", root);
    }
    let _ = rel;
    Resolved::Unresolved(format!(
        "Go package `{spec}` is neither in the module nor in go.mod requirements"
    ))
}

fn resolve_typed(rel: &str, spec: &str, class_map: &HashMap<String, Vec<String>>) -> Resolved {
    let last = spec.rsplit(['.', ':']).next().unwrap_or(spec);
    if let Some(files) = class_map.get(last) {
        if files.len() == 1 {
            return Resolved::File(files[0].clone());
        }
    }
    let _ = rel;
    // Java package names and .NET namespaces cannot be mapped to files without
    // compiler-level semantic analysis. Record them as external resources
    // instead of inventing an internal edge.
    Resolved::Package("namespace", spec.to_string())
}

fn join_rel(base_dir: &str, spec: &str) -> Option<String> {
    let mut parts: Vec<&str> = base_dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

fn compact_connection_label(value: &str) -> String {
    let scheme = value.split("://").next().unwrap_or("database");
    let rest = value.split("://").nth(1).unwrap_or("");
    let host = rest.rsplit('@').next().unwrap_or(rest);
    truncate(&format!("{scheme}://{host}"), 90)
}

fn url_host(value: &str) -> String {
    let rest = value.split("://").nth(1).unwrap_or(value);
    let host = rest.split('/').next().unwrap_or(rest);
    truncate(host, 90)
}

fn find_file_cycles(edges: &BTreeMap<String, GraphEdge>) -> Vec<Vec<String>> {
    let mut adj: HashMap<String, Vec<String>> = HashMap::new();
    let mut self_loops: BTreeSet<String> = BTreeSet::new();
    for e in edges.values() {
        if e.kind != EdgeKind::Imports {
            continue;
        }
        if !e.from.starts_with("file:") || !e.to.starts_with("file:") {
            continue;
        }
        if e.from == e.to {
            self_loops.insert(e.from.clone());
            continue;
        }
        adj.entry(e.from.clone()).or_default().push(e.to.clone());
    }
    let mut nodes: BTreeSet<String> = BTreeSet::new();
    for (a, bs) in &adj {
        nodes.insert(a.clone());
        for b in bs {
            nodes.insert(b.clone());
        }
    }
    // Iterative Kosaraju.
    let mut visited: HashSet<String> = HashSet::new();
    let mut order: Vec<String> = Vec::new();
    for start in &nodes {
        if visited.contains(start) {
            continue;
        }
        let mut stack: Vec<(String, usize)> = vec![(start.clone(), 0)];
        visited.insert(start.clone());
        while let Some((node, idx)) = stack.pop() {
            let neighbors = adj.get(&node).cloned().unwrap_or_default();
            if idx < neighbors.len() {
                stack.push((node.clone(), idx + 1));
                let next = neighbors[idx].clone();
                if visited.insert(next.clone()) {
                    stack.push((next, 0));
                }
            } else {
                order.push(node);
            }
        }
    }
    let mut radj: HashMap<String, Vec<String>> = HashMap::new();
    for (a, bs) in &adj {
        for b in bs {
            radj.entry(b.clone()).or_default().push(a.clone());
        }
    }
    let mut comps: Vec<Vec<String>> = Vec::new();
    let mut assigned: HashSet<String> = HashSet::new();
    for start in order.into_iter().rev() {
        if !assigned.insert(start.clone()) {
            continue;
        }
        let mut comp = vec![start.clone()];
        let mut stack = vec![start];
        while let Some(node) = stack.pop() {
            for prev in radj.get(&node).cloned().unwrap_or_default() {
                if assigned.insert(prev.clone()) {
                    comp.push(prev.clone());
                    stack.push(prev);
                }
            }
        }
        if comp.len() > 1 {
            comp.sort();
            comps.push(comp);
        }
    }
    for s in self_loops {
        comps.push(vec![s]);
    }
    comps.sort();
    comps
}

fn adjacency(graph: &GraphData, reverse: bool) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for e in &graph.edges {
        let (a, b) = if reverse {
            (&e.to, &e.from)
        } else {
            (&e.from, &e.to)
        };
        map.entry(a.clone()).or_default().push(b.clone());
    }
    map
}

pub fn reachable(graph: &GraphData, start: &str, reverse: bool, max_nodes: usize) -> Vec<String> {
    let map = adjacency(graph, reverse);
    let mut seen: HashSet<String> = HashSet::new();
    let mut queue = VecDeque::new();
    let mut out = Vec::new();
    queue.push_back(start.to_string());
    seen.insert(start.to_string());
    while let Some(node) = queue.pop_front() {
        if let Some(neigh) = map.get(&node) {
            for n in neigh {
                if seen.insert(n.clone()) {
                    out.push(n.clone());
                    if out.len() >= max_nodes {
                        return out;
                    }
                    queue.push_back(n.clone());
                }
            }
        }
    }
    out
}

pub fn impact(graph: &GraphData, node_id: &str) -> ImpactReport {
    let downstream = reachable(graph, node_id, false, 2_000);
    let upstream = reachable(graph, node_id, true, 2_000);
    let mut affected: BTreeSet<String> = BTreeSet::new();
    for n in downstream.iter().chain(upstream.iter()) {
        if let Some(rel) = n.strip_prefix("file:") {
            affected.insert(rel.to_string());
        }
    }
    ImpactReport {
        root: node_id.to_string(),
        downstream,
        upstream,
        affected_files: affected.into_iter().collect(),
        cycles: graph.cycles.clone(),
    }
}

pub fn dependency_path(
    graph: &GraphData,
    from: &str,
    to: &str,
    edge_kinds: &[EdgeKind],
) -> Option<DependencyPath> {
    let mut adj: HashMap<&str, Vec<(&str, &str)>> = HashMap::new();
    for e in &graph.edges {
        if edge_kinds.is_empty() || edge_kinds.contains(&e.kind) {
            adj.entry(e.from.as_str()).or_default().push((e.to.as_str(), e.id.as_str()));
        }
    }
    let mut prev: HashMap<&str, (&str, &str)> = HashMap::new();
    let mut queue = VecDeque::new();
    queue.push_back(from);
    let mut seen: HashSet<&str> = HashSet::new();
    seen.insert(from);
    while let Some(node) = queue.pop_front() {
        if node == to {
            let mut path = vec![to.to_string()];
            let mut edges = Vec::new();
            let mut cur = to;
            while let Some((p, eid)) = prev.get(cur) {
                edges.push(eid.to_string());
                path.push(p.to_string());
                cur = p;
                if cur == from {
                    break;
                }
            }
            path.reverse();
            edges.reverse();
            return Some(DependencyPath {
                from: from.to_string(),
                to: to.to_string(),
                path,
                edges,
            });
        }
        if let Some(neigh) = adj.get(node) {
            for (n, eid) in neigh {
                if seen.insert(n) {
                    prev.insert(n, (node, eid));
                    queue.push_back(n);
                }
            }
        }
    }
    None
}

/// In-degree ranking for file nodes. Used by RCCA to reason about propagation
/// risk, never as proof of causation.
pub fn file_centrality(graph: &GraphData) -> Vec<(String, usize)> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for e in &graph.edges {
        if e.kind == EdgeKind::Imports && e.to.starts_with("file:") {
            *counts.entry(e.to.clone()).or_insert(0) += 1;
        }
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1));
    out
}

pub fn file_modules_for_rel(rel: &str, files: &[FileEntry]) -> Vec<String> {
    let _ = (rel, files);
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lang::ProjectMetadata;
    use crate::model::{FileEntry, FileKind};
    use crate::parser::parse_file;
    use std::collections::HashMap;

    fn entry(path: &str, lang: &str, kind: FileKind) -> FileEntry {
        FileEntry {
            path: path.into(),
            language: lang.into(),
            size: 1,
            lines: 1,
            hash: "h".into(),
            mtime_ms: 0,
            kind,
            is_test: false,
            is_secret: false,
            is_ignored: false,
        }
    }

    #[test]
    fn builds_relative_import_edges_and_cycles() {
        let files = vec![
            entry("src/a.js", "JavaScript", FileKind::Source),
            entry("src/b.js", "JavaScript", FileKind::Source),
        ];
        let mut facts = HashMap::new();
        facts.insert(
            "src/a.js".into(),
            parse_file("p", "src/a.js", "JavaScript", "import './b';\n", "h", 0, 1),
        );
        facts.insert(
            "src/b.js".into(),
            parse_file("p", "src/b.js", "JavaScript", "import './a';\n", "h", 0, 1),
        );
        let build = build_graph("p", &files, &facts, &ProjectMetadata::default());
        assert!(build
            .graph
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::Imports));
        assert_eq!(build.graph.cycles.len(), 1);
    }

    #[test]
    fn unresolved_relative_import_is_reported() {
        let files = vec![entry("src/a.js", "JavaScript", FileKind::Source)];
        let mut facts = HashMap::new();
        facts.insert(
            "src/a.js".into(),
            parse_file("p", "src/a.js", "JavaScript", "import './missing';\n", "h", 0, 1),
        );
        let build = build_graph("p", &files, &facts, &ProjectMetadata::default());
        assert!(build.unresolved.iter().any(|u| u.specifier == "./missing"));
    }
}
