//! Which files belong together for the synthesizers, and what a sync must do about it.
//!
//! Every file with facts has a row in `project_metadata`: its keys, each with a digest of the
//! facts behind it, and the class names that those facts resolve. From the rows a sync derives
//!
//! - the **dirty** files: they share a key with a file whose facts, or whose symbols, changed, so
//!   their synthesized edges can change;
//! - the **context** files: they share a key with a dirty file. Their facts are needed, but their
//!   own edges stay as they are.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};

use pano_core::{FileId, NodeKind};
use pano_extract::ExtractedFile;
use pano_storage::PanoDb;
use rusqlite::params;
use xxhash_rust::xxh3::Xxh3;

use super::{Anchors, Role, SynthFact, SynthPass, add_uses};
use crate::impact::WorkspaceFiles;
use crate::passes::{is_type_node_kind, owner_name_from_qname};
use crate::source_facts::SourceFacts;
use crate::{Result, language_name};

/// A key in more files than this names a convention, not a channel. It joins facts inside one
/// file only, which also bounds what a sync has to read.
const MAX_GROUP_FILES: usize = 24;

const META_PREFIX: &str = "synth_keys:";

/// The keys of one file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KeyRow {
    defines: BTreeMap<String, u64>,
    uses: BTreeMap<String, u64>,
    classes: BTreeSet<String>,
}

impl KeyRow {
    pub(crate) fn of(facts: &[SynthFact]) -> Self {
        let mut row = Self::default();
        let mut hashers: BTreeMap<(bool, String), Xxh3> = BTreeMap::new();
        for f in facts.iter().filter(|f| f.pass != SynthPass::CjsMixins) {
            let is_define = f.role == Role::Define;
            let h = hashers.entry((is_define, f.full_key())).or_default();
            // Lines are left out: moving a listener does not change where it leads.
            (f.role, &f.receiver, &f.target, f.index, f.slot).hash(h);
            for name in [&f.receiver, &f.target] {
                let tail = name.rsplit('.').next().unwrap_or(name);
                if tail.starts_with(|c: char| c.is_ascii_uppercase()) {
                    row.classes.insert(tail.to_owned());
                }
            }
        }
        for ((is_define, key), h) in hashers {
            let side = if is_define { &mut row.defines } else { &mut row.uses };
            side.insert(key, h.finish());
        }
        row
    }

    fn is_empty(&self) -> bool {
        self.defines.is_empty() && self.uses.is_empty()
    }

    fn keys(&self) -> impl Iterator<Item = &String> {
        self.defines.keys().chain(self.uses.keys())
    }

    fn encode(&self) -> String {
        serde_json::json!([self.defines, self.uses, self.classes]).to_string()
    }

    fn decode(text: &str) -> Result<Self> {
        let (defines, uses, classes) = serde_json::from_str(text)?;
        Ok(Self { defines, uses, classes })
    }

    /// Keys whose facts differ between two versions of a file.
    fn changed_keys(&self, other: &Self) -> BTreeSet<String> {
        let differing = |a: &BTreeMap<String, u64>, b: &BTreeMap<String, u64>| {
            a.iter()
                .filter(|(k, v)| b.get(*k) != Some(v))
                .map(|(k, _)| k.clone())
                .collect::<Vec<_>>()
        };
        [
            differing(&self.defines, &other.defines),
            differing(&other.defines, &self.defines),
            differing(&self.uses, &other.uses),
            differing(&other.uses, &self.uses),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

fn count_files<'r>(rows: impl Iterator<Item = &'r KeyRow>) -> HashMap<&'r str, usize> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for row in rows {
        let keys: BTreeSet<&str> = row.keys().map(String::as_str).collect();
        for key in keys {
            *counts.entry(key).or_default() += 1;
        }
    }
    counts
}

pub(crate) fn oversized_keys<'r>(rows: impl Iterator<Item = &'r KeyRow>) -> HashSet<String> {
    count_files(rows)
        .into_iter()
        .filter(|&(_, n)| n > MAX_GROUP_FILES)
        .map(|(k, _)| k.to_owned())
        .collect()
}

/// Rows of the whole workspace.
#[derive(Debug, Clone, Default)]
pub(crate) struct KeyTable {
    rows: HashMap<FileId, KeyRow>,
}

impl KeyTable {
    pub(crate) fn load(db: &PanoDb) -> Result<Self> {
        let mut stmt = db
            .conn()
            .prepare_cached("SELECT key, value FROM project_metadata WHERE key >= ?1 AND key < ?2")?;
        let end = META_PREFIX.replace(':', ";");
        let found = stmt.query_map(params![META_PREFIX, end], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        let mut rows = HashMap::new();
        for entry in found {
            let (key, value) = entry?;
            if let Some(fid) = key.strip_prefix(META_PREFIX).and_then(|f| f.parse().ok()) {
                rows.insert(FileId(fid), KeyRow::decode(&value)?);
            }
        }
        Ok(Self { rows })
    }

    pub(crate) fn anchors(&self) -> Anchors {
        let mut anchors = Anchors::default();
        for key in self.rows.values().flat_map(|r| r.defines.keys()) {
            if let Some((pass, key)) = parse_key(key) {
                anchors.insert(pass, key);
            }
        }
        anchors
    }

    fn set(&mut self, file: FileId, row: KeyRow) {
        if row.is_empty() {
            self.rows.remove(&file);
        } else {
            self.rows.insert(file, row);
        }
    }

    /// Files that share one of `keys`, leaving out keys that never join files.
    fn sharing(&self, keys: &BTreeSet<String>, oversized: &HashSet<String>) -> BTreeSet<FileId> {
        self.rows
            .iter()
            .filter(|(_, row)| row.keys().any(|k| keys.contains(k) && !oversized.contains(k)))
            .map(|(&f, _)| f)
            .collect()
    }

    fn keys_of(&self, files: &BTreeSet<FileId>) -> BTreeSet<String> {
        files
            .iter()
            .filter_map(|f| self.rows.get(f))
            .flat_map(KeyRow::keys)
            .cloned()
            .collect()
    }
}

fn parse_key(full: &str) -> Option<(SynthPass, &str)> {
    let (tag, key) = full.split_once(':')?;
    let pass = [
        SynthPass::EventEmitter,
        SynthPass::GoFuncField,
        SynthPass::CppTemplates,
        SynthPass::ParameterFlow,
        SynthPass::SwiftObjcBridge,
        SynthPass::ObjectLiteralStores,
    ]
    .into_iter()
    .find(|p| p.tag() == tag)?;
    Some((pass, key))
}

/// Store or clear the row of each file.
pub(crate) fn persist<'r>(
    db: &PanoDb,
    rows: impl Iterator<Item = (FileId, &'r [SynthFact])>,
) -> Result<()> {
    for (file, facts) in rows {
        let row = KeyRow::of(facts);
        if row.is_empty() {
            forget(db, file)?;
        } else {
            db.set_metadata(&format!("{META_PREFIX}{}", file.raw()), &row.encode())?;
        }
    }
    Ok(())
}

pub(crate) fn forget(db: &PanoDb, file: FileId) -> Result<()> {
    db.conn()
        .prepare_cached("DELETE FROM project_metadata WHERE key = ?1")?
        .execute(params![format!("{META_PREFIX}{}", file.raw())])?;
    Ok(())
}

/// A file whose content differs from the index.
pub(crate) struct ChangedSource<'a> {
    pub(crate) file: FileId,
    pub(crate) extracted: &'a ExtractedFile,
    pub(crate) source: &'a [u8],
}

/// What a sync has to do for the synthesizers.
#[derive(Debug, Clone, Default)]
pub(crate) struct SynthPlan {
    pub(crate) dirty: BTreeSet<FileId>,
    pub(crate) context: BTreeSet<FileId>,
    pub(crate) anchors: Anchors,
    pub(crate) oversized: HashSet<String>,
}

fn facts_of(language: &str, source: &[u8], anchors: &Anchors) -> Vec<SynthFact> {
    let mut facts = SourceFacts::collect(language, source).synth;
    add_uses(language, source, anchors, &mut facts);
    facts
}

/// Plan the synthesizer work of a sync.
///
/// `re_resolve` holds the changed files and the files that the change affects through ordinary
/// references; `body_only` those changed files whose symbols did not change.
pub(crate) fn plan(
    db: &PanoDb,
    workspace: &WorkspaceFiles<'_>,
    changed: &[ChangedSource<'_>],
    deleted: &[FileId],
    re_resolve: &BTreeSet<FileId>,
    body_only: &BTreeSet<FileId>,
) -> Result<SynthPlan> {
    let mut table = KeyTable::load(db)?;
    let known = table.anchors();
    let mut anchors = known.clone();
    let mut grown: BTreeSet<(SynthPass, String)> = BTreeSet::new();
    for c in changed {
        for f in SourceFacts::collect(&c.extracted.language, c.source).synth {
            if f.role == Role::Define && !anchors.has(f.pass, &f.key) {
                anchors.insert(f.pass, &f.key);
                grown.insert((f.pass, f.key));
            }
        }
    }
    if table.rows.is_empty() && grown.is_empty() && changed.iter().all(|c| no_facts(c)) {
        return Ok(SynthPlan::default());
    }

    let before = oversized_keys(table.rows.values());
    let mut touched_keys: BTreeSet<String> = BTreeSet::new();
    let mut dirty: BTreeSet<FileId> = BTreeSet::new();

    for &file in deleted {
        touched_keys.extend(table.rows.remove(&file).unwrap_or_default().keys().cloned());
    }
    let changed_files: HashSet<FileId> = changed.iter().map(|c| c.file).collect();
    for c in changed {
        let new = KeyRow::of(&facts_of(&c.extracted.language, c.source, &anchors));
        let old = table.rows.get(&c.file).cloned().unwrap_or_default();
        if body_only.contains(&c.file) {
            touched_keys.extend(new.changed_keys(&old));
        } else {
            touched_keys.extend(new.keys().chain(old.keys()).cloned());
        }
        table.set(c.file, new);
    }

    // A key that nothing defined until now: its uses were never recorded.
    let grown_keys: HashSet<String> =
        grown.iter().map(|(pass, key)| format!("{}:{key}", pass.tag())).collect();
    for file in files_using(db, &grown)? {
        let Some(&(path, _, lang)) = workspace.files.get(&file) else {
            continue;
        };
        if changed_files.contains(&file) {
            continue;
        }
        if let Ok(source) = std::fs::read(workspace.repo_root.join(path)) {
            let row = KeyRow::of(&facts_of(language_name(lang), &source, &anchors));
            // Most files that mention the name do not use it in this way.
            if row.keys().any(|k| grown_keys.contains(k)) {
                table.set(file, row);
                dirty.insert(file);
            }
        }
    }

    // Files that the change reaches through references or through a class they pass around.
    let affected: BTreeSet<FileId> = re_resolve.difference(body_only).copied().collect();
    let classes = class_names(db, changed, deleted, &affected)?;
    let through_class = table
        .rows
        .iter()
        .filter(|(_, row)| !row.classes.is_disjoint(&classes))
        .map(|(&f, _)| f);
    let mut touched_files = affected;
    touched_files.extend(through_class);
    touched_keys.extend(table.keys_of(&touched_files));
    dirty.extend(touched_files.iter().filter(|f| table.rows.contains_key(f)));

    let oversized = oversized_keys(table.rows.values());
    // A key that is too widespread before and after the change joined nothing and still does.
    let always_oversized: HashSet<String> = before.intersection(&oversized).cloned().collect();
    dirty.extend(table.sharing(&touched_keys, &always_oversized));

    let mut linked = dirty.clone();
    linked.extend(re_resolve.iter().copied());
    let mut context = table.sharing(&table.keys_of(&linked), &oversized);
    context.retain(|f| !linked.contains(f));
    dirty.retain(|f| !re_resolve.contains(f));
    Ok(SynthPlan { dirty, context, anchors, oversized })
}

fn no_facts(c: &ChangedSource<'_>) -> bool {
    SourceFacts::collect(&c.extracted.language, c.source).synth.is_empty()
}

/// Files of the main checkout that a worktree overlay needs to link its changed files.
pub(crate) fn overlay_context(
    main_db: &PanoDb,
    changed: &[ChangedSource<'_>],
    hidden: &HashSet<FileId>,
) -> Result<SynthPlan> {
    let mut table = KeyTable::load(main_db)?;
    table.rows.retain(|f, _| !hidden.contains(f));
    let mut anchors = table.anchors();
    for c in changed {
        anchors.add_definitions(&SourceFacts::collect(&c.extracted.language, c.source).synth);
    }
    let files: BTreeSet<FileId> = changed.iter().map(|c| c.file).collect();
    for c in changed {
        table.set(c.file, KeyRow::of(&facts_of(&c.extracted.language, c.source, &anchors)));
    }
    let oversized = oversized_keys(table.rows.values());
    let mut context = table.sharing(&table.keys_of(&files), &oversized);
    context.retain(|f| !files.contains(f));
    Ok(SynthPlan { dirty: BTreeSet::new(), context, anchors, oversized })
}

/// Types declared in the affected files, old and new, and the owners of their members.
fn class_names(
    db: &PanoDb,
    changed: &[ChangedSource<'_>],
    deleted: &[FileId],
    affected: &BTreeSet<FileId>,
) -> Result<BTreeSet<String>> {
    let mut out = BTreeSet::new();
    let mut add = |kind: NodeKind, name: &str, qname: &str| {
        if is_type_node_kind(kind) {
            out.insert(name.to_owned());
        } else if let Some(owner) = owner_name_from_qname(qname, name) {
            out.insert(owner.to_owned());
        }
    };
    for c in changed.iter().filter(|c| affected.contains(&c.file)) {
        for n in &c.extracted.nodes {
            add(n.kind, &n.name, &n.qualified_name);
        }
    }
    let mut stmt = db.conn().prepare_cached(
        "SELECT kind, name, qualified_name FROM nodes WHERE file_id = ?1 AND kind != 0",
    )?;
    for file in affected.iter().chain(deleted) {
        let rows = stmt.query_map(params![i64::from(file.raw())], |r| {
            Ok((r.get::<_, u8>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        for row in rows {
            let (kind, name, qname) = row?;
            add(NodeKind::from_u8(kind).unwrap_or(NodeKind::Function), &name, &qname);
        }
    }
    Ok(out)
}

/// Files whose stored references mention the names behind new keys.
fn files_using(db: &PanoDb, keys: &BTreeSet<(SynthPass, String)>) -> Result<BTreeSet<FileId>> {
    let mut out = BTreeSet::new();
    let mut names: BTreeSet<&str> = BTreeSet::new();
    let mut templates: HashSet<&str> = HashSet::new();
    let mut run = |sql: &str, arg: &str| -> Result<()> {
        let mut stmt = db.conn().prepare_cached(sql)?;
        for row in stmt.query_map(params![arg], |r| r.get::<_, u32>(0))? {
            out.insert(FileId(row?));
        }
        Ok(())
    };
    for (pass, key) in keys {
        match pass {
            // Objective-C references keep the whole message, so only a text search finds them.
            SynthPass::SwiftObjcBridge => {
                let selector = key.split_once('/').map_or(key.as_str(), |(_, s)| s);
                let base = selector.split(':').next().unwrap_or(selector);
                // A Swift call uses a prefix of the Objective-C name.
                let stem = base.find("With").filter(|&i| i > 0).map_or(base, |i| &base[..i]);
                let stem = stem
                    .find(|c: char| c.is_ascii_uppercase())
                    .filter(|&i| i > 0 && key.starts_with("objc/"))
                    .map_or(stem, |i| &stem[..i]);
                let pattern = format!("%{stem}%");
                run(
                    "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1
                     AND reference_name LIKE ?1",
                    &pattern,
                )?;
                run(
                    "SELECT DISTINCT s.file_id FROM nodes d JOIN edges e ON e.dst = d.nid
                     JOIN nodes s ON s.nid = e.src WHERE d.name LIKE ?1 AND e.kind != 0",
                    &pattern,
                )?;
            }
            SynthPass::CppTemplates => {
                names.insert(key);
                templates.insert(key);
            }
            // `Server.Handler` and `dispatch/login` consist of two names.
            _ => names.extend(key.split(['.', '/'])),
        }
    }
    for name in names {
        run(
            "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1 AND name_tail = ?1",
            name,
        )?;
        run(
            "SELECT DISTINCT s.file_id FROM nodes d JOIN edges e ON e.dst = d.nid AND e.kind != 0
             JOIN nodes s ON s.nid = e.src WHERE lower(d.name) = lower(?1) AND d.name = ?1",
            name,
        )?;
    }
    if !templates.is_empty() {
        // `Box<Foo> b` is stored as the constructor `ns::Box::Box/0`; a typed test suite only as
        // the macro that registers it.
        let mut stmt = db.conn().prepare_cached(
            "SELECT DISTINCT file_id, name_tail FROM unresolved_refs WHERE status = 1
             AND (name_tail LIKE '%::%/%' OR name_tail IN ('TYPED_TEST_SUITE',
                  'TYPED_TEST_CASE', 'INSTANTIATE_TYPED_TEST_SUITE_P'))",
        )?;
        let rows = stmt.query_map([], |r| Ok((FileId(r.get(0)?), r.get::<_, String>(1)?)))?;
        for row in rows {
            let (file, tail) = row?;
            let constructed = tail.rsplit_once('/').and_then(|(path, _)| path.rsplit("::").next());
            if constructed.is_none_or(|c| templates.contains(c)) {
                out.insert(file);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fact(role: Role, key: &str, target: &str, line: u32) -> SynthFact {
        SynthFact {
            pass: SynthPass::EventEmitter,
            role,
            key: key.to_owned(),
            line,
            col: 0,
            receiver: "bus".to_owned(),
            target: target.to_owned(),
            index: 0,
            slot: 0,
        }
    }

    #[test]
    fn rows_ignore_lines_and_survive_a_round_trip() {
        let a = KeyRow::of(&[fact(Role::Bind, "saved", "Store.save", 1)]);
        let moved = KeyRow::of(&[fact(Role::Bind, "saved", "Store.save", 9)]);
        let other = KeyRow::of(&[fact(Role::Bind, "saved", "drop", 1)]);
        assert_eq!(a, moved);
        assert_eq!(a.changed_keys(&other), BTreeSet::from(["ev:saved".to_owned()]));
        assert_eq!(KeyRow::decode(&a.encode()).unwrap(), a);
        assert_eq!(parse_key("ev:a:b"), Some((SynthPass::EventEmitter, "a:b")));
    }

    #[test]
    fn a_key_in_too_many_files_is_oversized() {
        let row = KeyRow::of(&[fact(Role::Call, "error", "", 1)]);
        let rows = vec![row; MAX_GROUP_FILES + 1];
        assert!(oversized_keys(rows.iter().take(MAX_GROUP_FILES)).is_empty());
        assert!(oversized_keys(rows.iter()).contains("ev:error"));
    }
}
