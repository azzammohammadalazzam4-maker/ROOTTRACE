use crate::error::{Result, RtError};
use crate::model::*;
use crate::util::{now_rfc3339, rt_id};
use rusqlite::{params, Connection, OptionalExtension};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub struct Storage {
    conn: Connection,
    path: PathBuf,
}

fn to_json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|_| "[]".into())
}

fn from_json<T: DeserializeOwned + Default>(s: &str) -> T {
    serde_json::from_str(s).unwrap_or_default()
}

pub fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("ROOTTRACE_HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home);
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            if dir.join("portable.txt").exists() {
                return dir.join("ROOTTRACE-data");
            }
        }
    }
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("ROOTTRACE")
}

pub fn default_db_path() -> PathBuf {
    default_data_dir().join("roottrace.db")
}

impl Storage {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(&path)?;
        let mut storage = Self { conn, path };
        storage.configure()?;
        storage.migrate()?;
        Ok(storage)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let mut storage = Self {
            conn,
            path: PathBuf::from(":memory:"),
        };
        storage.configure()?;
        storage.migrate()?;
        Ok(storage)
    }

    fn configure(&mut self) -> Result<()> {
        self.conn.busy_timeout(Duration::from_secs(10))?;
        // DELETE journaling is intentionally used for portability (including
        // FAT32 flash drives where WAL locking is unreliable).
        self.conn.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=NORMAL;
             PRAGMA foreign_keys=ON;
             PRAGMA temp_store=MEMORY;",
        )?;
        Ok(())
    }

    fn migrate(&mut self) -> Result<()> {
        self.conn.execute_batch(
            r#"
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_scan_at TEXT,
  status TEXT NOT NULL,
  file_count INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  languages TEXT NOT NULL DEFAULT '[]',
  frameworks TEXT NOT NULL DEFAULT '[]',
  package_managers TEXT NOT NULL DEFAULT '[]',
  entry_points TEXT NOT NULL DEFAULT '[]',
  health TEXT,
  settings TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS files (
  project_id TEXT NOT NULL,
  path TEXT NOT NULL,
  language TEXT NOT NULL,
  size INTEGER NOT NULL,
  lines INTEGER NOT NULL,
  hash TEXT NOT NULL,
  mtime_ms INTEGER NOT NULL,
  kind TEXT NOT NULL,
  is_test INTEGER NOT NULL,
  is_secret INTEGER NOT NULL,
  is_ignored INTEGER NOT NULL,
  facts TEXT,
  PRIMARY KEY(project_id, path)
);
CREATE INDEX IF NOT EXISTS idx_files_project ON files(project_id);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line INTEGER NOT NULL,
  col INTEGER NOT NULL,
  end_line INTEGER,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  evidence TEXT NOT NULL,
  suggestion TEXT NOT NULL,
  engine TEXT NOT NULL,
  confidence REAL NOT NULL,
  related TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(project_id, severity);
CREATE TABLE IF NOT EXISTS nodes (
  project_id TEXT NOT NULL,
  id TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  path TEXT,
  meta TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(project_id, id)
);
CREATE TABLE IF NOT EXISTS edges (
  project_id TEXT NOT NULL,
  id TEXT NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  kind TEXT NOT NULL,
  provenance TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(project_id, id)
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(project_id, src);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(project_id, dst);
CREATE TABLE IF NOT EXISTS graph_meta (
  project_id TEXT PRIMARY KEY,
  cycles TEXT NOT NULL,
  stats TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  file_count INTEGER NOT NULL,
  finding_count INTEGER NOT NULL,
  status TEXT NOT NULL,
  summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id, finished_at);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  command TEXT NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  duration_ms INTEGER NOT NULL,
  stdout TEXT NOT NULL,
  stderr TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  timed_out INTEGER NOT NULL,
  cancelled INTEGER NOT NULL,
  isolation TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project_id, started_at);
CREATE TABLE IF NOT EXISTS logs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  timestamp TEXT,
  level TEXT NOT NULL,
  message TEXT NOT NULL,
  source TEXT NOT NULL,
  trace_id TEXT,
  request_id TEXT,
  service TEXT,
  file_ref TEXT,
  line_ref INTEGER,
  stack TEXT,
  raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_project ON logs(project_id, timestamp);
CREATE TABLE IF NOT EXISTS spans (
  project_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  span_id TEXT NOT NULL,
  parent_span_id TEXT,
  service TEXT NOT NULL,
  name TEXT NOT NULL,
  start_ns INTEGER NOT NULL,
  end_ns INTEGER NOT NULL,
  duration_ms REAL NOT NULL,
  status TEXT NOT NULL,
  attrs TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(project_id, trace_id, span_id)
);
CREATE TABLE IF NOT EXISTS commits (
  project_id TEXT NOT NULL,
  hash TEXT NOT NULL,
  author TEXT NOT NULL,
  date TEXT NOT NULL,
  message TEXT NOT NULL,
  files TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY(project_id, hash)
);
CREATE TABLE IF NOT EXISTS hypotheses (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  confidence REAL NOT NULL,
  confidence_label TEXT NOT NULL,
  candidate_node TEXT,
  file_path TEXT,
  evidence TEXT NOT NULL,
  contradictions TEXT NOT NULL,
  propagation TEXT NOT NULL,
  next_action TEXT NOT NULL,
  score_breakdown TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_project ON hypotheses(project_id, confidence);
CREATE TABLE IF NOT EXISTS rcca_meta (
  project_id TEXT PRIMARY KEY,
  generated_at TEXT NOT NULL,
  notes TEXT NOT NULL,
  data_sources TEXT NOT NULL,
  method TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS repairs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  title TEXT NOT NULL,
  rationale TEXT NOT NULL,
  risk TEXT NOT NULL,
  patch TEXT NOT NULL,
  edits TEXT NOT NULL,
  files TEXT NOT NULL,
  side_effects TEXT NOT NULL,
  status TEXT NOT NULL,
  verification TEXT,
  backup_paths TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  applied_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_repairs_project ON repairs(project_id, created_at);
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  format TEXT NOT NULL,
  path TEXT NOT NULL,
  created_at TEXT NOT NULL,
  generated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  project_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
"#,
        )?;
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // ------------------------------------------------------------- projects

    pub fn save_project(&self, project: &Project) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO projects (id,name,path,created_at,last_scan_at,status,file_count,total_bytes,languages,frameworks,package_managers,entry_points,health,settings)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
               ON CONFLICT(id) DO UPDATE SET
                 name=excluded.name, path=excluded.path, last_scan_at=excluded.last_scan_at,
                 status=excluded.status, file_count=excluded.file_count, total_bytes=excluded.total_bytes,
                 languages=excluded.languages, frameworks=excluded.frameworks,
                 package_managers=excluded.package_managers, entry_points=excluded.entry_points,
                 health=excluded.health, settings=excluded.settings"#,
            params![
                project.id,
                project.name,
                project.path,
                project.created_at,
                project.last_scan_at,
                project.status,
                project.file_count as i64,
                project.total_bytes as i64,
                to_json(&project.languages),
                to_json(&project.frameworks),
                to_json(&project.package_managers),
                to_json(&project.entry_points),
                project.health.as_ref().map(to_json),
                to_json(&project.settings),
            ],
        )?;
        Ok(())
    }

    pub fn get_project(&self, id: &str) -> Result<Option<Project>> {
        self.conn
            .query_row(
                "SELECT id,name,path,created_at,last_scan_at,status,file_count,total_bytes,languages,frameworks,package_managers,entry_points,health,settings FROM projects WHERE id=?1",
                params![id],
                map_project,
            )
            .optional()
            .map_err(RtError::from)
    }

    pub fn get_project_by_path(&self, path: &str) -> Result<Option<Project>> {
        self.conn
            .query_row(
                "SELECT id,name,path,created_at,last_scan_at,status,file_count,total_bytes,languages,frameworks,package_managers,entry_points,health,settings FROM projects WHERE path=?1",
                params![path],
                map_project,
            )
            .optional()
            .map_err(RtError::from)
    }

    pub fn list_projects(&self) -> Result<Vec<Project>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,name,path,created_at,last_scan_at,status,file_count,total_bytes,languages,frameworks,package_managers,entry_points,health,settings FROM projects ORDER BY COALESCE(last_scan_at, created_at) DESC",
        )?;
        let rows = stmt.query_map([], map_project)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn delete_project(&self, id: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        for table in [
            "files",
            "findings",
            "nodes",
            "edges",
            "graph_meta",
            "scans",
            "sessions",
            "logs",
            "spans",
            "commits",
            "hypotheses",
            "rcca_meta",
            "repairs",
            "reports",
        ] {
            tx.execute(&format!("DELETE FROM {table} WHERE project_id=?1"), params![id])?;
        }
        tx.execute("DELETE FROM projects WHERE id=?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    // ---------------------------------------------------------------- scans

    pub fn save_scan(
        &self,
        project: &Project,
        scan: &ScanRecord,
        files: &[FileEntry],
        facts: &HashMap<String, FileFacts>,
        findings: &[Finding],
        graph: &GraphData,
        rcca: &RccaResult,
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            r#"INSERT INTO projects (id,name,path,created_at,last_scan_at,status,file_count,total_bytes,languages,frameworks,package_managers,entry_points,health,settings)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
               ON CONFLICT(id) DO UPDATE SET
                 name=excluded.name, path=excluded.path, last_scan_at=excluded.last_scan_at,
                 status=excluded.status, file_count=excluded.file_count, total_bytes=excluded.total_bytes,
                 languages=excluded.languages, frameworks=excluded.frameworks,
                 package_managers=excluded.package_managers, entry_points=excluded.entry_points,
                 health=excluded.health, settings=excluded.settings"#,
            params![
                project.id,
                project.name,
                project.path,
                project.created_at,
                project.last_scan_at,
                project.status,
                project.file_count as i64,
                project.total_bytes as i64,
                to_json(&project.languages),
                to_json(&project.frameworks),
                to_json(&project.package_managers),
                to_json(&project.entry_points),
                project.health.as_ref().map(to_json),
                to_json(&project.settings),
            ],
        )?;
        tx.execute("DELETE FROM files WHERE project_id=?1", params![project.id])?;
        tx.execute("DELETE FROM findings WHERE project_id=?1", params![project.id])?;
        tx.execute("DELETE FROM nodes WHERE project_id=?1", params![project.id])?;
        tx.execute("DELETE FROM edges WHERE project_id=?1", params![project.id])?;
        tx.execute("DELETE FROM graph_meta WHERE project_id=?1", params![project.id])?;

        {
            let mut stmt = tx.prepare(
                "INSERT INTO files (project_id,path,language,size,lines,hash,mtime_ms,kind,is_test,is_secret,is_ignored,facts) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            )?;
            for f in files {
                let facts_json = facts.get(&f.path).map(to_json);
                stmt.execute(params![
                    project.id,
                    f.path,
                    f.language,
                    f.size as i64,
                    f.lines as i64,
                    f.hash,
                    f.mtime_ms,
                    f.kind.as_str(),
                    f.is_test as i32,
                    f.is_secret as i32,
                    f.is_ignored as i32,
                    facts_json,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO findings (id,project_id,file_path,line,col,end_line,severity,category,rule_id,title,description,evidence,suggestion,engine,confidence,related,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            )?;
            for f in findings {
                stmt.execute(params![
                    f.id,
                    f.project_id,
                    f.file_path,
                    f.line as i64,
                    f.column as i64,
                    f.end_line.map(|v| v as i64),
                    f.severity.as_str(),
                    f.category.as_str(),
                    f.rule_id,
                    f.title,
                    f.description,
                    f.evidence,
                    f.suggestion,
                    f.engine,
                    f.confidence,
                    to_json(&f.related),
                    f.created_at,
                ])?;
            }
        }
        {
            let mut stmt = tx.prepare(
                "INSERT INTO nodes (project_id,id,kind,label,path,meta) VALUES (?1,?2,?3,?4,?5,?6)",
            )?;
            for n in &graph.nodes {
                stmt.execute(params![
                    project.id,
                    n.id,
                    n.kind.as_str(),
                    n.label,
                    n.path,
                    to_json(&n.meta)
                ])?;
            }
            let mut stmt = tx.prepare(
                "INSERT INTO edges (project_id,id,src,dst,kind,provenance,meta) VALUES (?1,?2,?3,?4,?5,?6,?7)",
            )?;
            for e in &graph.edges {
                stmt.execute(params![
                    project.id,
                    e.id,
                    e.from,
                    e.to,
                    e.kind.as_str(),
                    e.provenance,
                    to_json(&e.meta)
                ])?;
            }
            tx.execute(
                "INSERT INTO graph_meta (project_id,cycles,stats) VALUES (?1,?2,?3)",
                params![project.id, to_json(&graph.cycles), to_json(&graph.stats)],
            )?;
        }
        tx.execute(
            "INSERT INTO scans (id,project_id,started_at,finished_at,duration_ms,file_count,finding_count,status,summary) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                scan.id,
                scan.project_id,
                scan.started_at,
                scan.finished_at,
                scan.duration_ms as i64,
                scan.file_count as i64,
                scan.finding_count as i64,
                scan.status,
                scan.summary
            ],
        )?;
        self.save_rcca_tx(&tx, project.id.as_str(), rcca)?;
        tx.commit()?;
        Ok(())
    }

    pub fn load_file_entries(&self, project_id: &str) -> Result<Vec<FileEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT path,language,size,lines,hash,mtime_ms,kind,is_test,is_secret,is_ignored FROM files WHERE project_id=?1 ORDER BY path",
        )?;
        let rows = stmt.query_map(params![project_id], |row| {
            let kind: String = row.get(6)?;
            Ok(FileEntry {
                path: row.get(0)?,
                language: row.get(1)?,
                size: row.get::<_, i64>(2)? as u64,
                lines: row.get::<_, i64>(3)? as u64,
                hash: row.get(4)?,
                mtime_ms: row.get(5)?,
                kind: file_kind_from(&kind),
                is_test: row.get::<_, i32>(7)? != 0,
                is_secret: row.get::<_, i32>(8)? != 0,
                is_ignored: row.get::<_, i32>(9)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_facts(&self, project_id: &str) -> Result<HashMap<String, FileFacts>> {
        let mut stmt = self.conn.prepare(
            "SELECT path,facts FROM files WHERE project_id=?1 AND facts IS NOT NULL",
        )?;
        let rows = stmt.query_map(params![project_id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })?;
        let mut out = HashMap::new();
        for r in rows {
            let (path, facts) = r?;
            if let Some(f) = facts {
                if let Ok(parsed) = serde_json::from_str::<FileFacts>(&f) {
                    out.insert(path, parsed);
                }
            }
        }
        Ok(out)
    }

    pub fn get_file_facts(&self, project_id: &str, path: &str) -> Result<Option<FileFacts>> {
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT facts FROM files WHERE project_id=?1 AND path=?2",
                params![project_id, path],
                |row| row.get(0),
            )
            .optional()?;
        Ok(raw.and_then(|s| serde_json::from_str(&s).ok()))
    }

    pub fn load_findings(&self, project_id: &str, query: &FindingQuery) -> Result<Vec<Finding>> {
        let sev = query.severity.clone().filter(|s| !s.is_empty());
        let cat = query.category.clone().filter(|s| !s.is_empty());
        let text = query.text.clone().filter(|s| !s.trim().is_empty()).map(|s| format!("%{}%", s.to_ascii_lowercase()));
        let file = query.file.clone().filter(|s| !s.is_empty());
        let mut stmt = self.conn.prepare(
            r#"SELECT id,file_path,line,col,end_line,severity,category,rule_id,title,description,evidence,suggestion,engine,confidence,related,created_at
               FROM findings WHERE project_id=?1
               AND (?2 IS NULL OR severity=?2)
               AND (?3 IS NULL OR category=?3)
               AND (?4 IS NULL OR LOWER(title || ' ' || description || ' ' || rule_id || ' ' || file_path) LIKE ?4)
               AND (?5 IS NULL OR file_path=?5)
               ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, file_path, line"#,
        )?;
        let rows = stmt.query_map(
            params![project_id, sev, cat, text, file],
            |row| map_finding(row, project_id),
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_graph(&self, project_id: &str) -> Result<GraphData> {
        let mut nodes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id,kind,label,path,meta FROM nodes WHERE project_id=?1",
            )?;
            let rows = stmt.query_map(params![project_id], |row| {
                let kind: String = row.get(1)?;
                let meta: String = row.get(4)?;
                Ok(GraphNode {
                    id: row.get(0)?,
                    kind: NodeKind::from_str_loose(&kind),
                    label: row.get(2)?,
                    path: row.get(3)?,
                    meta: serde_json::from_str(&meta).unwrap_or(serde_json::Value::Null),
                })
            })?;
            for r in rows {
                nodes.push(r?);
            }
        }
        let mut edges = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT id,src,dst,kind,provenance,meta FROM edges WHERE project_id=?1",
            )?;
            let rows = stmt.query_map(params![project_id], |row| {
                let kind: String = row.get(3)?;
                let meta: String = row.get(5)?;
                Ok(GraphEdge {
                    id: row.get(0)?,
                    from: row.get(1)?,
                    to: row.get(2)?,
                    kind: EdgeKind::from_str_loose(&kind),
                    provenance: row.get(4)?,
                    meta: serde_json::from_str(&meta).unwrap_or(serde_json::Value::Null),
                })
            })?;
            for r in rows {
                edges.push(r?);
            }
        }
        let meta: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT cycles,stats FROM graph_meta WHERE project_id=?1",
                params![project_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (cycles, stats) = meta
            .map(|(c, s)| {
                (
                    serde_json::from_str::<Vec<Vec<String>>>(&c).unwrap_or_default(),
                    serde_json::from_str::<GraphStats>(&s).unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        Ok(GraphData {
            nodes,
            edges,
            cycles,
            stats,
        })
    }

    pub fn load_scans(&self, project_id: &str, limit: usize) -> Result<Vec<ScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,project_id,started_at,finished_at,duration_ms,file_count,finding_count,status,summary FROM scans WHERE project_id=?1 ORDER BY finished_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![project_id, limit as i64], |row| {
            Ok(ScanRecord {
                id: row.get(0)?,
                project_id: row.get(1)?,
                started_at: row.get(2)?,
                finished_at: row.get(3)?,
                duration_ms: row.get::<_, i64>(4)? as u64,
                file_count: row.get::<_, i64>(5)? as u64,
                finding_count: row.get::<_, i64>(6)? as u64,
                status: row.get(7)?,
                summary: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn load_all_scans(&self, limit: usize) -> Result<Vec<ScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,project_id,started_at,finished_at,duration_ms,file_count,finding_count,status,summary FROM scans ORDER BY finished_at DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(ScanRecord {
                id: row.get(0)?,
                project_id: row.get(1)?,
                started_at: row.get(2)?,
                finished_at: row.get(3)?,
                duration_ms: row.get::<_, i64>(4)? as u64,
                file_count: row.get::<_, i64>(5)? as u64,
                finding_count: row.get::<_, i64>(6)? as u64,
                status: row.get(7)?,
                summary: row.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // -------------------------------------------------------------- sessions

    pub fn save_session(&self, s: &RunSession) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO sessions (id,project_id,command,status,exit_code,duration_ms,stdout,stderr,started_at,ended_at,timed_out,cancelled,isolation,notes)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)
               ON CONFLICT(id) DO UPDATE SET status=excluded.status, exit_code=excluded.exit_code,
                 duration_ms=excluded.duration_ms, stdout=excluded.stdout, stderr=excluded.stderr,
                 ended_at=excluded.ended_at, timed_out=excluded.timed_out, cancelled=excluded.cancelled,
                 notes=excluded.notes"#,
            params![
                s.id,
                s.project_id,
                s.command,
                s.status.as_str(),
                s.exit_code,
                s.duration_ms as i64,
                s.stdout,
                s.stderr,
                s.started_at,
                s.ended_at,
                s.timed_out as i32,
                s.cancelled as i32,
                s.isolation,
                to_json(&s.notes)
            ],
        )?;
        Ok(())
    }

    pub fn list_sessions(&self, project_id: &str, limit: usize) -> Result<Vec<RunSession>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,project_id,command,status,exit_code,duration_ms,stdout,stderr,started_at,ended_at,timed_out,cancelled,isolation,notes FROM sessions WHERE project_id=?1 ORDER BY started_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![project_id, limit as i64], map_session)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_session(&self, id: &str) -> Result<Option<RunSession>> {
        self.conn
            .query_row(
                "SELECT id,project_id,command,status,exit_code,duration_ms,stdout,stderr,started_at,ended_at,timed_out,cancelled,isolation,notes FROM sessions WHERE id=?1",
                params![id],
                map_session,
            )
            .optional()
            .map_err(RtError::from)
    }

    // ------------------------------------------------------------------ logs

    pub fn insert_logs(&self, events: &[LogEvent]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO logs (id,project_id,timestamp,level,message,source,trace_id,request_id,service,file_ref,line_ref,stack,raw) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            )?;
            for e in events {
                stmt.execute(params![
                    e.id,
                    e.project_id,
                    e.timestamp,
                    e.level.as_str(),
                    e.message,
                    e.source,
                    e.trace_id,
                    e.request_id,
                    e.service,
                    e.file_ref,
                    e.line_ref.map(|v| v as i64),
                    e.stack,
                    e.raw,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_logs(&self, project_id: &str, limit: usize) -> Result<Vec<LogEvent>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,project_id,timestamp,level,message,source,trace_id,request_id,service,file_ref,line_ref,stack,raw FROM logs WHERE project_id=?1 ORDER BY COALESCE(timestamp, '') DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![project_id, limit as i64], |row| {
            let level: String = row.get(3)?;
            Ok(LogEvent {
                id: row.get(0)?,
                project_id: row.get(1)?,
                timestamp: row.get(2)?,
                level: Severity::from_str_loose(&level),
                message: row.get(4)?,
                source: row.get(5)?,
                trace_id: row.get(6)?,
                request_id: row.get(7)?,
                service: row.get(8)?,
                file_ref: row.get(9)?,
                line_ref: row.get::<_, Option<i64>>(10)?.map(|v| v as u32),
                stack: row.get(11)?,
                raw: row.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ----------------------------------------------------------------- spans

    pub fn insert_spans(&self, spans: &[Span]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO spans (project_id,trace_id,span_id,parent_span_id,service,name,start_ns,end_ns,duration_ms,status,attrs) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            )?;
            for s in spans {
                let project_id = "local";
                stmt.execute(params![
                    project_id,
                    s.trace_id,
                    s.span_id,
                    s.parent_span_id,
                    s.service,
                    s.name,
                    s.start_ns,
                    s.end_ns,
                    s.duration_ms,
                    s.status,
                    to_json(&s.attrs),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn insert_spans_for(&self, project_id: &str, spans: &[Span]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR REPLACE INTO spans (project_id,trace_id,span_id,parent_span_id,service,name,start_ns,end_ns,duration_ms,status,attrs) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            )?;
            for s in spans {
                stmt.execute(params![
                    project_id,
                    s.trace_id,
                    s.span_id,
                    s.parent_span_id,
                    s.service,
                    s.name,
                    s.start_ns,
                    s.end_ns,
                    s.duration_ms,
                    s.status,
                    to_json(&s.attrs),
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_spans(&self, project_id: &str) -> Result<Vec<Span>> {
        let mut stmt = self.conn.prepare(
            "SELECT trace_id,span_id,parent_span_id,service,name,start_ns,end_ns,duration_ms,status,attrs FROM spans WHERE project_id=?1",
        )?;
        let rows = stmt.query_map(params![project_id], |row| {
            let attrs: String = row.get(9)?;
            Ok(Span {
                trace_id: row.get(0)?,
                span_id: row.get(1)?,
                parent_span_id: row.get(2)?,
                service: row.get(3)?,
                name: row.get(4)?,
                start_ns: row.get(5)?,
                end_ns: row.get(6)?,
                duration_ms: row.get(7)?,
                status: row.get(8)?,
                attrs: serde_json::from_str(&attrs).unwrap_or(serde_json::Value::Null),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // --------------------------------------------------------------- commits

    pub fn replace_commits(&self, project_id: &str, commits: &[Commit]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM commits WHERE project_id=?1", params![project_id])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO commits (project_id,hash,author,date,message,files) VALUES (?1,?2,?3,?4,?5,?6)",
            )?;
            for c in commits {
                stmt.execute(params![
                    project_id,
                    c.hash,
                    c.author,
                    c.date,
                    c.message,
                    to_json(&c.files)
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_commits(&self, project_id: &str, limit: usize) -> Result<Vec<Commit>> {
        let mut stmt = self.conn.prepare(
            "SELECT hash,author,date,message,files FROM commits WHERE project_id=?1 ORDER BY date DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![project_id, limit as i64], |row| {
            let files: String = row.get(4)?;
            Ok(Commit {
                hash: row.get(0)?,
                author: row.get(1)?,
                date: row.get(2)?,
                message: row.get(3)?,
                files: serde_json::from_str(&files).unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------ hypotheses

    pub fn save_rcca(&self, rcca: &RccaResult, project_id: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        self.save_rcca_tx(&tx, project_id, rcca)?;
        tx.commit()?;
        Ok(())
    }

    fn save_rcca_tx(&self, tx: &rusqlite::Transaction, project_id: &str, rcca: &RccaResult) -> Result<()> {
        tx.execute("DELETE FROM hypotheses WHERE project_id=?1", params![project_id])?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO hypotheses (id,project_id,title,summary,confidence,confidence_label,candidate_node,file_path,evidence,contradictions,propagation,next_action,score_breakdown,created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            )?;
            for h in &rcca.hypotheses {
                stmt.execute(params![
                    h.id,
                    project_id,
                    h.title,
                    h.summary,
                    h.confidence,
                    h.confidence_label,
                    h.candidate_node,
                    h.file_path,
                    to_json(&h.evidence),
                    to_json(&h.contradictions),
                    to_json(&h.propagation),
                    h.next_action,
                    to_json(&h.score_breakdown),
                    h.created_at,
                ])?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO rcca_meta (project_id,generated_at,notes,data_sources,method) VALUES (?1,?2,?3,?4,?5)",
            params![
                project_id,
                rcca.generated_at,
                to_json(&rcca.notes),
                to_json(&rcca.data_sources),
                rcca.method
            ],
        )?;
        Ok(())
    }

    pub fn load_rcca(&self, project_id: &str) -> Result<Option<RccaResult>> {
        let meta: Option<(String, String, String, String)> = self
            .conn
            .query_row(
                "SELECT generated_at,notes,data_sources,method FROM rcca_meta WHERE project_id=?1",
                params![project_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((generated_at, notes, ds, method)) = meta else {
            return Ok(None);
        };
        let mut stmt = self.conn.prepare(
            "SELECT id,title,summary,confidence,confidence_label,candidate_node,file_path,evidence,contradictions,propagation,next_action,score_breakdown,created_at FROM hypotheses WHERE project_id=?1 ORDER BY confidence DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |row| {
            Ok(Hypothesis {
                id: row.get(0)?,
                project_id: project_id.to_string(),
                title: row.get(1)?,
                summary: row.get(2)?,
                confidence: row.get(3)?,
                confidence_label: row.get(4)?,
                candidate_node: row.get(5)?,
                file_path: row.get(6)?,
                evidence: serde_json::from_str(&row.get::<_, String>(7)?).unwrap_or_default(),
                contradictions: serde_json::from_str(&row.get::<_, String>(8)?).unwrap_or_default(),
                propagation: serde_json::from_str(&row.get::<_, String>(9)?).unwrap_or_default(),
                next_action: row.get(10)?,
                score_breakdown: serde_json::from_str(&row.get::<_, String>(11)?).unwrap_or_default(),
                created_at: row.get(12)?,
            })
        })?;
        let mut hypotheses = Vec::new();
        for r in rows {
            hypotheses.push(r?);
        }
        Ok(Some(RccaResult {
            generated_at,
            hypotheses,
            notes: serde_json::from_str(&notes).unwrap_or_default(),
            data_sources: serde_json::from_str(&ds).unwrap_or_default(),
            method,
        }))
    }

    // ---------------------------------------------------------------- repairs

    pub fn save_repair(&self, r: &RepairProposal) -> Result<()> {
        self.conn.execute(
            r#"INSERT INTO repairs (id,project_id,finding_id,title,rationale,risk,patch,edits,files,side_effects,status,verification,backup_paths,created_at,applied_at)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
               ON CONFLICT(id) DO UPDATE SET title=excluded.title, rationale=excluded.rationale, risk=excluded.risk,
                 patch=excluded.patch, edits=excluded.edits, files=excluded.files, side_effects=excluded.side_effects,
                 status=excluded.status, verification=excluded.verification, backup_paths=excluded.backup_paths,
                 applied_at=excluded.applied_at"#,
            params![
                r.id,
                r.project_id,
                r.finding_id,
                r.title,
                r.rationale,
                r.risk.as_str(),
                r.patch,
                to_json(&r.edits),
                to_json(&r.files),
                to_json(&r.side_effects),
                r.status.as_str(),
                r.verification.as_ref().map(to_json),
                to_json(&r.backup_paths),
                r.created_at,
                r.applied_at,
            ],
        )?;
        Ok(())
    }

    pub fn list_repairs(&self, project_id: &str) -> Result<Vec<RepairProposal>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,project_id,finding_id,title,rationale,risk,patch,edits,files,side_effects,status,verification,backup_paths,created_at,applied_at FROM repairs WHERE project_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![project_id], map_repair)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_repair(&self, id: &str) -> Result<Option<RepairProposal>> {
        self.conn
            .query_row(
                "SELECT id,project_id,finding_id,title,rationale,risk,patch,edits,files,side_effects,status,verification,backup_paths,created_at,applied_at FROM repairs WHERE id=?1",
                params![id],
                map_repair,
            )
            .optional()
            .map_err(RtError::from)
    }

    // ---------------------------------------------------------------- reports

    pub fn save_report(&self, r: &ReportRecord) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO reports (id,project_id,format,path,created_at,generated) VALUES (?1,?2,?3,?4,?5,?6)",
            params![r.id, r.project_id, r.format, r.path, r.created_at, r.generated as i32],
        )?;
        Ok(())
    }

    pub fn list_reports(&self, project_id: &str) -> Result<Vec<ReportRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id,project_id,format,path,created_at,generated FROM reports WHERE project_id=?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![project_id], |row| {
            Ok(ReportRecord {
                id: row.get(0)?,
                project_id: row.get(1)?,
                format: row.get(2)?,
                path: row.get(3)?,
                created_at: row.get(4)?,
                generated: row.get::<_, i32>(5)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ audit

    pub fn add_audit(&self, action: &str, detail: &str, project_id: Option<&str>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit (id,at,action,detail,project_id) VALUES (?1,?2,?3,?4,?5)",
            params![
                rt_id(&[&now_rfc3339(), action, detail, &uuid::Uuid::new_v4().to_string()]),
                now_rfc3339(),
                action,
                detail,
                project_id
            ],
        )?;
        Ok(())
    }

    pub fn list_audit(&self, limit: usize) -> Result<Vec<AuditEntry>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id,at,action,detail,project_id FROM audit ORDER BY at DESC LIMIT ?1")?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditEntry {
                id: row.get(0)?,
                at: row.get(1)?,
                action: row.get(2)?,
                detail: row.get(3)?,
                project_id: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    // --------------------------------------------------------------- settings

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO settings (key,value) VALUES (?1,?2)",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        self.conn
            .query_row("SELECT value FROM settings WHERE key=?1", params![key], |row| {
                row.get(0)
            })
            .optional()
            .map_err(RtError::from)
    }

    pub fn get_settings(&self) -> Result<Settings> {
        let raw = self.get_setting("app")?;
        Ok(raw
            .and_then(|s| serde_json::from_str::<Settings>(&s).ok())
            .unwrap_or_default())
    }

    pub fn set_settings(&self, s: &Settings) -> Result<()> {
        self.set_setting("app", &to_json(s))
    }

    pub fn set_project_settings(&self, project_id: &str, settings: &ProjectSettings) -> Result<()> {
        self.conn.execute(
            "UPDATE projects SET settings=?1 WHERE id=?2",
            params![to_json(settings), project_id],
        )?;
        Ok(())
    }

    // ----------------------------------------------------------------- stats

    pub fn overview_counts(&self) -> Result<OverviewCounts> {
        let projects: i64 = self.conn.query_row("SELECT COUNT(*) FROM projects", [], |r| r.get(0))?;
        let files: i64 = self.conn.query_row("SELECT COUNT(*) FROM files", [], |r| r.get(0))?;
        let findings: i64 = self.conn.query_row("SELECT COUNT(*) FROM findings", [], |r| r.get(0))?;
        let critical: i64 = self.conn.query_row("SELECT COUNT(*) FROM findings WHERE severity='critical'", [], |r| r.get(0))?;
        let high: i64 = self.conn.query_row("SELECT COUNT(*) FROM findings WHERE severity='high'", [], |r| r.get(0))?;
        let medium: i64 = self.conn.query_row("SELECT COUNT(*) FROM findings WHERE severity='medium'", [], |r| r.get(0))?;
        let low: i64 = self.conn.query_row("SELECT COUNT(*) FROM findings WHERE severity='low'", [], |r| r.get(0))?;
        let sessions: i64 = self.conn.query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?;
        let verified: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM repairs WHERE status IN ('tested_verified','applied')",
            [],
            |r| r.get(0),
        )?;
        let scans: i64 = self.conn.query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))?;
        Ok(OverviewCounts {
            projects: projects as u64,
            files: files as u64,
            findings: findings as u64,
            critical: critical as u64,
            high: high as u64,
            medium: medium as u64,
            low: low as u64,
            sessions: sessions as u64,
            verified_repairs: verified as u64,
            scans: scans as u64,
        })
    }

    pub fn severity_breakdown(&self) -> Result<HashMap<String, u64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT severity, COUNT(*) FROM findings GROUP BY severity")?;
        let rows = stmt.query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })?;
        let mut out = HashMap::new();
        for r in rows {
            let (k, v) = r?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn language_breakdown(&self) -> Result<Vec<LanguageStat>> {
        let mut stmt = self.conn.prepare(
            "SELECT language, COUNT(*), COALESCE(SUM(size),0) FROM files GROUP BY language ORDER BY COUNT(*) DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(LanguageStat {
                language: row.get(0)?,
                files: row.get::<_, i64>(1)? as u64,
                bytes: row.get::<_, i64>(2)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn top_findings(&self, limit: usize) -> Result<Vec<Finding>> {
        let mut stmt = self.conn.prepare(
            r#"SELECT id,file_path,line,col,end_line,severity,category,rule_id,title,description,evidence,suggestion,engine,confidence,related,created_at,project_id
               FROM findings ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ?1"#,
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            let pid: String = row.get(16)?;
            map_finding(row, &pid)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn recent_activity(&self, limit: usize) -> Result<Vec<ActivityItem>> {
        let scans = self.load_all_scans(limit)?;
        let audit = self.list_audit(limit)?;
        let mut items: Vec<ActivityItem> = scans
            .into_iter()
            .map(|s| ActivityItem {
                at: s.finished_at,
                kind: "scan".into(),
                title: format!("Scan completed ({} files, {} findings)", s.file_count, s.finding_count),
                detail: s.summary,
                project_id: Some(s.project_id),
            })
            .chain(audit.into_iter().map(|a| ActivityItem {
                at: a.at,
                kind: a.action,
                title: a.detail,
                detail: String::new(),
                project_id: a.project_id,
            }))
            .collect();
        items.sort_by(|a, b| b.at.cmp(&a.at));
        items.truncate(limit);
        Ok(items)
    }

    // ---------------------------------------------------------------- backup

    pub fn backup_to(&mut self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut dest = Connection::open(path)?;
        let backup = rusqlite::backup::Backup::new(&self.conn, &mut dest)?;
        backup.run_to_completion(32, Duration::from_millis(20), None)?;
        Ok(())
    }

    pub fn restore_from(&mut self, path: &Path) -> Result<()> {
        let src = Connection::open(path)?;
        let check: String = src.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if check != "ok" {
            return Err(RtError::InvalidInput(format!(
                "backup failed integrity check: {check}"
            )));
        }
        let backup = rusqlite::backup::Backup::new(&src, &mut self.conn)?;
        backup.run_to_completion(32, Duration::from_millis(20), None)?;
        self.migrate()?;
        Ok(())
    }

    pub fn integrity_check(&self) -> Result<IntegrityReport> {
        let check: String = self.conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        let fk: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |r| r.get(0))
            .unwrap_or(0);
        Ok(IntegrityReport {
            ok: check == "ok" && fk == 0,
            details: vec![format!("integrity_check: {check}"), format!("foreign_key_violations: {fk}")],
        })
    }

    pub fn file_size(&self) -> u64 {
        std::fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0)
    }

    pub fn storage_info(&self, portable: bool) -> Result<StorageInfo> {
        let projects = self.overview_counts()?;
        let repairs: i64 = self.conn.query_row("SELECT COUNT(*) FROM repairs", [], |r| r.get(0))?;
        let reports: i64 = self.conn.query_row("SELECT COUNT(*) FROM reports", [], |r| r.get(0))?;
        Ok(StorageInfo {
            db_path: self.path.display().to_string(),
            db_bytes: self.file_size(),
            projects: projects.projects,
            findings: projects.findings,
            sessions: projects.sessions,
            repairs: repairs as u64,
            reports: reports as u64,
            portable,
        })
    }

    pub fn cleanup_retention(&self, days: u32) -> Result<u64> {
        if days == 0 {
            return Ok(0);
        }
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(days as i64))
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let tx = self.conn.unchecked_transaction()?;
        let mut removed = 0u64;
        for (table, col) in [
            ("logs", "COALESCE(timestamp,'')"),
            ("sessions", "started_at"),
            ("scans", "finished_at"),
            ("audit", "at"),
            ("reports", "created_at"),
        ] {
            removed += tx.execute(
                &format!("DELETE FROM {table} WHERE {col} < ?1"),
                params![cutoff],
            )? as u64;
        }
        tx.commit()?;
        Ok(removed)
    }
}

fn map_project(row: &rusqlite::Row) -> rusqlite::Result<Project> {
    let languages: String = row.get(8)?;
    let frameworks: String = row.get(9)?;
    let pms: String = row.get(10)?;
    let eps: String = row.get(11)?;
    let health: Option<String> = row.get(12)?;
    let settings: String = row.get(13)?;
    Ok(Project {
        id: row.get(0)?,
        name: row.get(1)?,
        path: row.get(2)?,
        created_at: row.get(3)?,
        last_scan_at: row.get(4)?,
        status: row.get(5)?,
        file_count: row.get::<_, i64>(6)? as u64,
        total_bytes: row.get::<_, i64>(7)? as u64,
        languages: from_json(&languages),
        frameworks: from_json(&frameworks),
        package_managers: from_json(&pms),
        entry_points: from_json(&eps),
        health: health.and_then(|h| serde_json::from_str(&h).ok()),
        settings: serde_json::from_str(&settings).unwrap_or_default(),
    })
}

fn map_finding(row: &rusqlite::Row, project_id: &str) -> rusqlite::Result<Finding> {
    let severity: String = row.get(5)?;
    let category: String = row.get(6)?;
    let related: String = row.get(14)?;
    Ok(Finding {
        id: row.get(0)?,
        project_id: project_id.to_string(),
        file_path: row.get(1)?,
        line: row.get::<_, i64>(2)? as u32,
        column: row.get::<_, i64>(3)? as u32,
        end_line: row.get::<_, Option<i64>>(4)?.map(|v| v as u32),
        severity: Severity::from_str_loose(&severity),
        category: Category::from_str_loose(&category),
        rule_id: row.get(7)?,
        title: row.get(8)?,
        description: row.get(9)?,
        evidence: row.get(10)?,
        suggestion: row.get(11)?,
        engine: row.get(12)?,
        confidence: row.get(13)?,
        related: serde_json::from_str(&related).unwrap_or_default(),
        created_at: row.get(15)?,
    })
}

fn map_session(row: &rusqlite::Row) -> rusqlite::Result<RunSession> {
    let status: String = row.get(3)?;
    let notes: String = row.get(13)?;
    Ok(RunSession {
        id: row.get(0)?,
        project_id: row.get(1)?,
        command: row.get(2)?,
        status: match status.as_str() {
            "passed" => SessionStatus::Passed,
            "failed" => SessionStatus::Failed,
            "timed_out" => SessionStatus::TimedOut,
            "cancelled" => SessionStatus::Cancelled,
            "running" => SessionStatus::Running,
            _ => SessionStatus::Error,
        },
        exit_code: row.get(4)?,
        duration_ms: row.get::<_, i64>(5)? as u64,
        stdout: row.get(6)?,
        stderr: row.get(7)?,
        started_at: row.get(8)?,
        ended_at: row.get(9)?,
        timed_out: row.get::<_, i32>(10)? != 0,
        cancelled: row.get::<_, i32>(11)? != 0,
        isolation: row.get(12)?,
        notes: serde_json::from_str(&notes).unwrap_or_default(),
    })
}

fn map_repair(row: &rusqlite::Row) -> rusqlite::Result<RepairProposal> {
    let risk: String = row.get(5)?;
    let edits: String = row.get(7)?;
    let files: String = row.get(8)?;
    let side_effects: String = row.get(9)?;
    let status: String = row.get(10)?;
    let verification: Option<String> = row.get(11)?;
    let backups: String = row.get(12)?;
    Ok(RepairProposal {
        id: row.get(0)?,
        project_id: row.get(1)?,
        finding_id: row.get(2)?,
        title: row.get(3)?,
        rationale: row.get(4)?,
        risk: Severity::from_str_loose(&risk),
        patch: row.get(6)?,
        edits: serde_json::from_str(&edits).unwrap_or_default(),
        files: serde_json::from_str(&files).unwrap_or_default(),
        side_effects: serde_json::from_str(&side_effects).unwrap_or_default(),
        status: RepairStatus::from_str_loose(&status),
        verification: verification.and_then(|v| serde_json::from_str(&v).ok()),
        backup_paths: serde_json::from_str(&backups).unwrap_or_default(),
        created_at: row.get(13)?,
        applied_at: row.get(14)?,
    })
}

fn file_kind_from(s: &str) -> FileKind {
    match s {
        "source" => FileKind::Source,
        "manifest" => FileKind::Manifest,
        "config" => FileKind::Config,
        "test" => FileKind::Test,
        "documentation" => FileKind::Documentation,
        "asset" => FileKind::Asset,
        "secret" => FileKind::Secret,
        _ => FileKind::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip() {
        let s = Storage::open_in_memory().unwrap();
        let mut settings = Settings::default();
        settings.language = "ar".into();
        settings.ai.model = "test-model".into();
        s.set_settings(&settings).unwrap();
        let got = s.get_settings().unwrap();
        assert_eq!(got.language, "ar");
        assert_eq!(got.ai.model, "test-model");
    }

    #[test]
    fn project_delete_removes_data() {
        let s = Storage::open_in_memory().unwrap();
        let p = Project {
            id: "p1".into(),
            name: "demo".into(),
            path: "/tmp/demo".into(),
            created_at: now_rfc3339(),
            last_scan_at: None,
            status: "new".into(),
            file_count: 0,
            total_bytes: 0,
            languages: vec![],
            frameworks: vec![],
            package_managers: vec![],
            entry_points: vec![],
            health: None,
            settings: ProjectSettings::default(),
        };
        s.save_project(&p).unwrap();
        assert!(s.get_project("p1").unwrap().is_some());
        s.delete_project("p1").unwrap();
        assert!(s.get_project("p1").unwrap().is_none());
    }

    #[test]
    fn integrity_check_passes() {
        let s = Storage::open_in_memory().unwrap();
        assert!(s.integrity_check().unwrap().ok);
    }
}
