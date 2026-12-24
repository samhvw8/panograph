//! Which already-resolved files can a changed symbol affect?
//!
//! The resolver picks a target in a fixed order: imports, receiver types, same file, same
//! package, then the whole workspace when exactly one candidate is left. A new or removed
//! symbol called `N` can therefore only change a reference to `N` that got past the earlier
//! steps. Re-resolving every file that mentions `N` would pull in most of the repository for
//! names like `new`, `run` or `tests`; the rules here keep the files whose outcome can differ.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use pano_core::{EdgeKind, FileId, NodeKind, PackageId};
use pano_extract::ExtractedFile;
use pano_storage::PanoDb;
use pano_storage::cg_format::{NODE_FLAG_EXPORTED, NODE_FLAG_TEST};
use pano_workspace::DiscoveredPackage;
use rusqlite::params;

use crate::passes::{
    MAX_REEXPORT_DEPTH, PathOnlyIndex, is_barrel_file, is_js_ts_family, is_test_rel_path, is_type_node_kind,
    owner_name_from_qname, parent_posix_dir, pass5_kind_matches, path_container_names,
    pick_go_package_anchor, shares_types, split_last_path_symbol,
};
use crate::receiver::{is_common_method_name, is_initials_of, is_own_type_receiver, names_type, receiver_tail};
use crate::{Result, language_name, language_to_u8};

/// Path, package and language of every file that is live after the change.
pub struct WorkspaceFiles<'a> {
    pub repo_root: &'a Path,
    pub packages: &'a [DiscoveredPackage],
    pub files: HashMap<FileId, (&'a str, PackageId, u8)>,
}

/// One symbol that a change added, removed or altered.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Changed {
    file: FileId,
    pkg: PackageId,
    lang: u8,
    kind: NodeKind,
    name: String,
    qualified_name: String,
    signature: String,
    decorators: String,
    arity: u8,
    exported: bool,
    test: bool,
}

impl Changed {
    fn owner(&self) -> Option<&str> {
        owner_name_from_qname(&self.qualified_name, &self.name)
    }
}

/// A live definition outside the changed files.
struct Other {
    pkg: PackageId,
    lang: u8,
    kind: NodeKind,
    exported: bool,
    test: bool,
}

/// The file and kind of a stored reference that mentions a changed name.
struct Mention {
    file: FileId,
    pkg: PackageId,
    lang: u8,
    test: bool,
    kind: EdgeKind,
}

struct ResolvedTo {
    file: FileId,
    pkg: PackageId,
    owner: Option<String>,
}

fn same_family(a: u8, b: u8) -> bool {
    a == b || (is_js_ts_family(a) && is_js_ts_family(b))
}

/// Files, outside the changed set, whose edges the change can alter.
pub(crate) fn affected_files(
    db: &PanoDb,
    workspace: &WorkspaceFiles<'_>,
    added: &[(FileId, &ExtractedFile)],
    modified: &[(FileId, &ExtractedFile)],
    deleted: &[FileId],
) -> Result<BTreeSet<FileId>> {
    let mut out = BTreeSet::new();
    let changed_files: HashSet<FileId> = added
        .iter()
        .chain(modified)
        .map(|(f, _)| *f)
        .chain(deleted.iter().copied())
        .collect();
    let q = Queries { db, changed: &changed_files };

    let mut symbols: Vec<Changed> = Vec::new();
    // Files that see the changed file through an import, so their lookups reach its new names.
    let mut importers: HashSet<FileId> = HashSet::new();

    for &(fid, ext) in added {
        symbols.extend(q.new_symbols(workspace, fid, ext));
    }
    for &fid in deleted {
        symbols.extend(q.stored_symbols(fid)?);
        out.extend(q.files_into_file(fid)?);
    }
    for &(fid, ext) in modified {
        let new: HashSet<Changed> = q.new_symbols(workspace, fid, ext).into_iter().collect();
        let old: HashSet<Changed> = q.stored_symbols(fid)?.into_iter().collect();
        let differing: Vec<Changed> = new.symmetric_difference(&old).cloned().collect();
        let reexports = is_barrel_file(&ext.rel_path)
            || ext.refs.iter().any(|r| r.edge_kind == EdgeKind::Exports);
        if reexports {
            out.extend(q.files_into_file(fid)?);
        } else {
            for s in &differing {
                out.extend(q.files_into_symbol(s)?);
            }
            importers.extend(q.files_importing(fid)?);
        }
        out.extend(q.waiting_importers(fid, &differing)?);
        out.extend(q.descendant_files(fid)?);
        symbols.extend(differing);
    }

    out.extend(q.newly_satisfied_imports(workspace, added, &symbols)?);
    let (package_importers, new_anchor) = q.go_package_importers(workspace, added)?;
    if new_anchor {
        out.extend(package_importers.iter().copied());
    }
    importers.extend(package_importers);

    let mut by_name: HashMap<&str, Vec<&Changed>> = HashMap::new();
    for s in &symbols {
        by_name.entry(&s.name).or_default().push(s);
    }
    let mut owner_users: HashMap<String, HashSet<FileId>> = HashMap::new();
    for (name, syms) in by_name {
        let others = q.others(name)?;
        for s in &syms {
            if let Some(owner) = s.owner()
                && !owner_users.contains_key(owner)
            {
                owner_users.insert(owner.to_owned(), q.files_using_type(owner)?);
            }
            if is_type_node_kind(s.kind)
                && others.iter().any(|o| is_type_node_kind(o.kind) && o.pkg == s.pkg)
            {
                out.extend(q.files_into_members_of(name)?);
            }
        }
        let rules = Rules {
            name,
            others: &others,
            importers: &importers,
            owner_users: &owner_users,
            symbols: &symbols,
            workspace,
        };
        for (mention, receiver) in q.unresolved(name)? {
            if !out.contains(&mention.file)
                && syms
                    .iter()
                    .any(|s| rules.alters_unresolved(s, &mention, receiver.as_deref()))
            {
                out.insert(mention.file);
            }
        }
        for (mention, target) in q.resolved(name)? {
            if !out.contains(&mention.file)
                && syms.iter().any(|s| rules.alters_edge(s, &mention, &target))
            {
                out.insert(mention.file);
            }
        }
    }
    out.retain(|f| !changed_files.contains(f));
    Ok(out)
}

struct Rules<'a> {
    name: &'a str,
    others: &'a [Other],
    importers: &'a HashSet<FileId>,
    owner_users: &'a HashMap<String, HashSet<FileId>>,
    symbols: &'a [Changed],
    workspace: &'a WorkspaceFiles<'a>,
}

impl Rules<'_> {
    fn visible(s: &Changed, m: &Mention) -> bool {
        shares_types(s.lang, m.lang) && (m.test || !s.test)
    }

    /// The caller's file refers to the type that owns `s`, so a typed receiver can reach it.
    fn uses_owner(&self, s: &Changed, m: &Mention) -> bool {
        s.owner()
            .and_then(|o| self.owner_users.get(o))
            .is_some_and(|files| files.contains(&m.file))
    }

    /// At least two exported definitions exist next to the changed ones, so the name was
    /// ambiguous before the change and still is after it.
    fn stays_ambiguous(&self, s: &Changed, m: &Mention) -> bool {
        let same_pkg = s.pkg == m.pkg;
        self.others
            .iter()
            .filter(|o| {
                o.exported
                    && !o.test
                    && same_family(o.lang, m.lang)
                    && pass5_kind_matches(m.kind, o.kind)
                    && (!same_pkg || o.pkg == m.pkg)
            })
            .nth(1)
            .is_some()
    }

    /// A definition of the wrong kind counts only when no definition of the right kind exists.
    fn is_wrong_kind(&self, s: &Changed, m: &Mention) -> bool {
        !pass5_kind_matches(m.kind, s.kind)
            && self
                .others
                .iter()
                .any(|o| same_family(o.lang, m.lang) && pass5_kind_matches(m.kind, o.kind))
    }

    /// Receiver names the module, folder or object literal that holds `s`.
    fn names_container(&self, tail: &str, s: &Changed) -> bool {
        let Some(&(path, _, _)) = self.workspace.files.get(&s.file) else {
            return true;
        };
        path_container_names(path).any(|c| c == tail)
            || self
                .symbols
                .iter()
                .any(|c| c.file == s.file && c.name == tail)
    }

    /// Both files sit in one directory, which is what a Go package is.
    fn is_next_to(&self, s: &Changed, m: &Mention) -> bool {
        let dir = |f: FileId| self.workspace.files.get(&f).map(|(p, _, _)| parent_posix_dir(p));
        dir(s.file) == dir(m.file)
    }

    fn needs_receiver(&self, m: &Mention) -> bool {
        matches!(m.kind, EdgeKind::Calls | EdgeKind::References) && is_common_method_name(self.name)
    }

    fn alters_unresolved(&self, s: &Changed, m: &Mention, receiver: Option<&str>) -> bool {
        if !Self::visible(s, m) || self.is_wrong_kind(s, m) {
            return false;
        }
        let tail = receiver.and_then(receiver_tail);
        let names_owner = match (s.owner(), tail) {
            (Some(owner), Some(tail)) => names_type(tail, owner) || is_initials_of(tail, owner),
            _ => false,
        };
        if names_owner || self.uses_owner(s, m) {
            return true;
        }
        if self.needs_receiver(m) {
            return s.kind != NodeKind::Method
                && match receiver {
                    None => {
                        !self.stays_ambiguous(s, m)
                            || self.importers.contains(&m.file)
                            || self.is_next_to(s, m)
                    }
                    Some(r) if is_own_type_receiver(r) => false,
                    Some(_) => {
                        self.importers.contains(&m.file)
                            || tail.is_some_and(|t| self.names_container(t, s))
                    }
                };
        }
        self.importers.contains(&m.file)
            || (is_type_node_kind(s.kind) && s.pkg == m.pkg)
            || !self.stays_ambiguous(s, m)
    }

    fn alters_edge(&self, s: &Changed, m: &Mention, target: &ResolvedTo) -> bool {
        if !Self::visible(s, m) || self.is_wrong_kind(s, m) {
            return false;
        }
        if self.importers.contains(&m.file) {
            return true;
        }
        // The same file wins over the package and the workspace.
        if target.file == m.file {
            return false;
        }
        let package_reaches = s.pkg == m.pkg || target.pkg != m.pkg;
        if s.owner().is_some() && s.owner() == target.owner.as_deref() {
            return package_reaches;
        }
        if self.uses_owner(s, m) {
            return true;
        }
        if self.needs_receiver(m) && (s.kind == NodeKind::Method || target.owner.is_some()) {
            return false;
        }
        package_reaches
            && (is_type_node_kind(s.kind)
                || !self.stays_ambiguous(s, m)
                || (self.needs_receiver(m) && self.is_next_to(s, m)))
    }
}

struct Queries<'a> {
    db: &'a PanoDb,
    changed: &'a HashSet<FileId>,
}

impl Queries<'_> {
    fn new_symbols(
        &self,
        workspace: &WorkspaceFiles<'_>,
        fid: FileId,
        ext: &ExtractedFile,
    ) -> Vec<Changed> {
        let pkg = workspace
            .files
            .get(&fid)
            .map_or(PackageId::ROOT, |&(_, pkg, _)| pkg);
        let lang = language_to_u8(&ext.language);
        ext.nodes
            .iter()
            .filter(|n| n.kind != NodeKind::File)
            .map(|n| Changed {
                file: fid,
                pkg,
                lang,
                kind: n.kind,
                name: n.name.clone(),
                qualified_name: n.qualified_name.clone(),
                signature: n.signature.clone().unwrap_or_default(),
                decorators: n.decorators.join("\0"),
                arity: u8::try_from(n.arity).unwrap_or(255),
                exported: n.is_exported,
                test: n.is_test,
            })
            .collect()
    }

    fn stored_symbols(&self, fid: FileId) -> Result<Vec<Changed>> {
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT pkg_id, language, kind, name, qualified_name, signature, decorators, arity, flags
             FROM nodes WHERE file_id = ?1 AND kind != 0",
        )?;
        let rows = stmt.query_map(params![i64::from(fid.raw())], |r| {
            let flags: u32 = r.get(8)?;
            Ok(Changed {
                file: fid,
                pkg: PackageId(r.get(0)?),
                lang: r.get(1)?,
                kind: NodeKind::from_u8(r.get(2)?).unwrap_or(NodeKind::Function),
                name: r.get(3)?,
                qualified_name: r.get(4)?,
                signature: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                decorators: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                arity: r.get(7)?,
                exported: flags & NODE_FLAG_EXPORTED != 0,
                test: flags & NODE_FLAG_TEST != 0,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn files(&self, sql: &str, args: &[&dyn rusqlite::ToSql]) -> Result<Vec<FileId>> {
        let mut stmt = self.db.conn().prepare_cached(sql)?;
        let rows = stmt.query_map(args, |r| Ok(FileId(r.get(0)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn files_into_file(&self, fid: FileId) -> Result<Vec<FileId>> {
        self.files(
            "SELECT DISTINCT s.file_id FROM nodes d
             JOIN edges e ON e.dst = d.nid JOIN nodes s ON s.nid = e.src
             WHERE d.file_id = ?1",
            &[&i64::from(fid.raw())],
        )
    }

    fn files_into_symbol(&self, s: &Changed) -> Result<Vec<FileId>> {
        self.files(
            "SELECT DISTINCT s.file_id FROM nodes d
             JOIN edges e ON e.dst = d.nid JOIN nodes s ON s.nid = e.src
             WHERE d.file_id = ?1 AND d.qualified_name = ?2",
            &[&i64::from(s.file.raw()), &s.qualified_name],
        )
    }

    fn files_importing(&self, fid: FileId) -> Result<Vec<FileId>> {
        self.files(
            "SELECT DISTINCT s.file_id FROM nodes d
             JOIN edges e ON e.dst = d.nid AND e.kind IN (?2, ?3) JOIN nodes s ON s.nid = e.src
             WHERE d.file_id = ?1",
            &[
                &i64::from(fid.raw()),
                &(EdgeKind::Imports as u8),
                &(EdgeKind::Exports as u8),
            ],
        )
    }

    /// Files that import, directly or through re-exports, one of `symbols` from `fid` and did not
    /// find it there.
    fn waiting_importers(&self, fid: FileId, symbols: &[Changed]) -> Result<BTreeSet<FileId>> {
        let mut waiting = BTreeSet::new();
        for s in symbols {
            waiting.extend(self.files(
                "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1 AND name_tail = ?1",
                &[&format!("module:{}", s.name)],
            )?);
        }
        if waiting.is_empty() {
            return Ok(waiting);
        }
        let mut reached = BTreeSet::from([fid]);
        let mut frontier = vec![fid];
        // The import itself, then one more level per re-export.
        for _ in 0..=MAX_REEXPORT_DEPTH {
            let mut next = Vec::new();
            for f in frontier {
                next.extend(self.files_importing(f)?.into_iter().filter(|&f| reached.insert(f)));
            }
            frontier = next;
        }
        Ok(waiting.intersection(&reached).copied().collect())
    }

    /// Files whose types extend or implement, directly or not, a type of `fid`.
    fn descendant_files(&self, fid: FileId) -> Result<BTreeSet<FileId>> {
        let mut out = BTreeSet::new();
        let mut queue = VecDeque::from([fid]);
        while let Some(f) = queue.pop_front() {
            for next in self.files(
                "SELECT DISTINCT s.file_id FROM nodes d
                 JOIN edges e ON e.dst = d.nid AND e.kind IN (?2, ?3)
                 JOIN nodes s ON s.nid = e.src
                 WHERE d.file_id = ?1",
                &[
                    &i64::from(f.raw()),
                    &(EdgeKind::Extends as u8),
                    &(EdgeKind::Implements as u8),
                ],
            )? {
                if next != fid && out.insert(next) {
                    queue.push_back(next);
                }
            }
        }
        Ok(out)
    }

    fn files_using_type(&self, type_name: &str) -> Result<HashSet<FileId>> {
        let mut out: HashSet<FileId> = self
            .files(
                "SELECT DISTINCT s.file_id FROM nodes d
                 JOIN edges e ON e.dst = d.nid JOIN nodes s ON s.nid = e.src
                 WHERE lower(d.name) = ?1 AND d.name = ?2",
                &[&type_name.to_ascii_lowercase(), &type_name],
            )?
            .into_iter()
            .collect();
        out.extend(self.files(
            "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1 AND name_tail = ?1",
            &[&type_name],
        )?);
        Ok(out)
    }

    /// Callers in other files of `T::member`: a second type `T` in the package can win.
    fn files_into_members_of(&self, type_name: &str) -> Result<Vec<FileId>> {
        self.files(
            "SELECT DISTINCT s.file_id FROM nodes d
             JOIN edges e ON e.dst = d.nid JOIN nodes s ON s.nid = e.src
             WHERE d.qualified_name >= ?1 AND d.qualified_name < ?2 AND s.file_id != d.file_id",
            &[&format!("{type_name}::"), &format!("{type_name}:;")],
        )
    }

    fn others(&self, name: &str) -> Result<Vec<Other>> {
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT file_id, pkg_id, language, kind, flags FROM nodes
             WHERE lower(name) = ?1 AND name = ?2 AND kind != 0",
        )?;
        let rows = stmt.query_map(params![name.to_ascii_lowercase(), name], |r| {
            let flags: u32 = r.get(4)?;
            Ok((
                FileId(r.get(0)?),
                Other {
                    pkg: PackageId(r.get(1)?),
                    lang: r.get(2)?,
                    kind: NodeKind::from_u8(r.get(3)?).unwrap_or(NodeKind::Function),
                    exported: flags & NODE_FLAG_EXPORTED != 0,
                    test: flags & NODE_FLAG_TEST != 0,
                },
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (fid, other) = row?;
            if !self.changed.contains(&fid) {
                out.push(other);
            }
        }
        Ok(out)
    }

    fn unresolved(&self, name: &str) -> Result<Vec<(Mention, Option<String>)>> {
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT DISTINCT u.file_id, n.pkg_id, u.language, n.flags, f.path,
                    u.reference_kind, u.reference_name
             FROM unresolved_refs u
             JOIN nodes n ON n.nid = u.from_nid JOIN files f ON f.file_id = u.file_id
             WHERE u.status = 1 AND u.name_tail = ?1",
        )?;
        let rows = stmt.query_map(params![name], |r| {
            Ok((read_mention(r)?, r.get::<_, String>(6)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mention, full) = row?;
            let receiver = full
                .strip_suffix(name)
                .and_then(|p| p.strip_suffix('.'))
                .map(str::to_owned);
            out.push((mention, receiver));
        }
        Ok(out)
    }

    fn resolved(&self, name: &str) -> Result<Vec<(Mention, ResolvedTo)>> {
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT DISTINCT s.file_id, s.pkg_id, s.language, s.flags, f.path, e.kind,
                    d.file_id, d.pkg_id, d.qualified_name, d.name
             FROM nodes d JOIN edges e ON e.dst = d.nid AND e.kind != 0
             JOIN nodes s ON s.nid = e.src JOIN files f ON f.file_id = s.file_id
             WHERE lower(d.name) = ?1 AND d.name = ?2",
        )?;
        let rows = stmt.query_map(params![name.to_ascii_lowercase(), name], |r| {
            let qname: String = r.get(8)?;
            let dst_name: String = r.get(9)?;
            Ok((
                read_mention(r)?,
                ResolvedTo {
                    file: FileId(r.get(6)?),
                    pkg: PackageId(r.get(7)?),
                    owner: owner_name_from_qname(&qname, &dst_name).map(str::to_owned),
                },
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Files with an unresolved import that now leads to an added file, or to a name that a
    /// changed file gained (`use super::name`).
    fn newly_satisfied_imports(
        &self,
        workspace: &WorkspaceFiles<'_>,
        added: &[(FileId, &ExtractedFile)],
        symbols: &[Changed],
    ) -> Result<BTreeSet<FileId>> {
        let mut out = BTreeSet::new();
        if symbols.is_empty() && added.is_empty() {
            return Ok(out);
        }
        let gained: HashSet<(&str, FileId)> =
            symbols.iter().map(|s| (s.name.as_str(), s.file)).collect();
        let added: HashSet<FileId> = added.iter().map(|(f, _)| *f).collect();
        let index = PathOnlyIndex::build(
            workspace.repo_root,
            workspace.packages,
            workspace.files.iter().map(|(&f, &(path, _, _))| (f, path)),
        );
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT DISTINCT file_id, name_tail FROM unresolved_refs
             WHERE status = 1 AND name_tail >= 'module:' AND name_tail < 'module;'",
        )?;
        let rows = stmt.query_map([], |r| Ok((FileId(r.get(0)?), r.get::<_, String>(1)?)))?;
        for row in rows {
            let (fid, tail) = row?;
            let Some(&(path, pkg, lang)) = workspace.files.get(&fid) else {
                continue;
            };
            let Some(spec) = tail.strip_prefix("module:") else {
                continue;
            };
            let targets = |spec: &str| {
                index
                    .resolve_specifier(path, language_name(lang), pkg, spec)
                    .unwrap_or_default()
            };
            if !out.contains(&fid)
                && (targets(spec).iter().any(|t| added.contains(t))
                    || split_last_path_symbol(spec).is_some_and(|(prefix, name)| {
                        targets(prefix)
                            .iter()
                            .any(|&t| added.contains(&t) || gained.contains(&(name, t)))
                    }))
            {
                out.insert(fid);
            }
        }
        Ok(out)
    }

    /// Importers of the Go packages that gained a file, and whether a new file became the one
    /// that stands for its package in `Imports` edges.
    fn go_package_importers(
        &self,
        workspace: &WorkspaceFiles<'_>,
        added: &[(FileId, &ExtractedFile)],
    ) -> Result<(HashSet<FileId>, bool)> {
        let mut importers = HashSet::new();
        let mut new_anchor = false;
        let new_files: HashSet<FileId> = added.iter().map(|(f, _)| *f).collect();
        for (_, ext) in added.iter().filter(|(_, e)| e.language == "go") {
            let dir = parent_posix_dir(&ext.rel_path);
            let siblings: Vec<FileId> = workspace
                .files
                .iter()
                .filter(|(_, (path, _, _))| {
                    path.ends_with(".go")
                        && !is_test_rel_path(path)
                        && parent_posix_dir(path) == dir
                })
                .map(|(&f, _)| f)
                .collect();
            for &f in siblings.iter().filter(|f| !new_files.contains(f)) {
                importers.extend(self.files_importing(f)?);
            }
            let path_of = |f: FileId| workspace.files.get(&f).map(|&(p, _, _)| p);
            new_anchor |= pick_go_package_anchor(&siblings, FileId(0), path_of)
                .is_some_and(|anchor| new_files.contains(&anchor));
        }
        Ok((importers, new_anchor))
    }
}

fn read_mention(r: &rusqlite::Row<'_>) -> rusqlite::Result<Mention> {
    let flags: u32 = r.get(3)?;
    let path: String = r.get(4)?;
    Ok(Mention {
        file: FileId(r.get(0)?),
        pkg: PackageId(r.get(1)?),
        lang: r.get(2)?,
        test: flags & NODE_FLAG_TEST != 0 || is_test_rel_path(&path),
        kind: EdgeKind::from_u8(r.get(5)?).unwrap_or(EdgeKind::References),
    })
}
