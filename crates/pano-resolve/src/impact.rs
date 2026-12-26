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
use pano_storage::cg_format::{NODE_FLAG_DEFAULT_EXPORT, NODE_FLAG_EXPORTED, NODE_FLAG_TEST};
use pano_workspace::DiscoveredPackage;
use rusqlite::params;

use crate::passes::{
    MAX_REEXPORT_DEPTH, PathOnlyIndex, is_barrel_file, is_js_ts_family, is_test_rel_path,
    is_type_node_kind, owner_name_from_qname, parent_posix_dir, pass5_kind_matches,
    path_container_names, pick_go_package_anchor, route_handler_languages_compatible, shares_types,
    split_last_path_symbol,
};
use crate::package_links::PackageLinks;
use crate::receiver::{
    is_common_method_name, is_initials_of, is_own_type_receiver, may_name_type, names_type,
    receiver_tail, share_last_word,
};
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
    default_export: bool,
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
    /// Member of a type, or local to a function.
    nested: bool,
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
    // Type names whose base-class / interface hierarchy changed (so callers of those types or
    // any of their transitive subclasses must be re-resolved).
    let mut hierarchy_seed_types: BTreeSet<String> = BTreeSet::new();

    for &(fid, ext) in added {
        symbols.extend(q.new_symbols(workspace, fid, ext));
        importers.extend(q.transitive_importers(workspace, fid)?);
        wake_pytest_conftest_dependents(workspace, &changed_files, &ext.rel_path, &mut out);
    }
    for &fid in deleted {
        let old_syms = q.stored_symbols(fid)?;
        for s in &old_syms {
            if is_type_node_kind(s.kind) || s.kind == NodeKind::TypeAlias {
                hierarchy_seed_types.insert(s.name.clone());
            }
        }
        symbols.extend(old_syms);
        let direct = q.files_into_file(fid)?;
        out.extend(q.expand_reverse_importers(direct)?);
        out.extend(q.transitive_importers(workspace, fid)?);
        if let Ok(Some(rel_path)) = q.file_rel_path(fid) {
            wake_pytest_conftest_dependents(workspace, &changed_files, &rel_path, &mut out);
        }
    }
    for &(fid, ext) in modified {
        wake_pytest_conftest_dependents(workspace, &changed_files, &ext.rel_path, &mut out);
        let new: HashSet<Changed> = q.new_symbols(workspace, fid, ext).into_iter().collect();
        let old: HashSet<Changed> = q.stored_symbols(fid)?.into_iter().collect();
        let differing: Vec<Changed> = new.symmetric_difference(&old).cloned().collect();
        let default_changed = differing.iter().any(|s| s.default_export);
        let reexports = is_barrel_file(&ext.rel_path)
            || !ext.file_facts.reexports.is_empty()
            || ext.refs.iter().any(|r| r.edge_kind == EdgeKind::Exports)
            || (ext.language == "python"
                && ext
                    .file_facts
                    .imports
                    .iter()
                    .any(|i| i.imported_names.iter().any(|n| n == "*")))
            || q.has_outgoing_exports(fid)?;
        for s in &differing {
            out.extend(q.files_into_symbol(s)?);
        }
        // Any modified Python file whose interface changed (including `__all__` add/edit/remove
        // or top-level alias updates) can change what `from mod import *` / importers bind.
        if reexports || default_changed || ext.language == "python" {
            out.extend(q.files_into_file(fid)?);
            out.extend(q.transitive_importers(workspace, fid)?);
        } else {
            importers.extend(q.transitive_importers(workspace, fid)?);
        }
        let waiting = q.waiting_importers(fid, &differing)?;
        out.extend(q.expand_reverse_importers(waiting)?);
        let descs = q.descendant_files(fid)?;
        let old_hier = q.stored_hierarchy_refs(fid)?;
        let new_hier = new_hierarchy_refs(ext);
        let hier_changed = old_hier != new_hier
            || ((!old_hier.is_empty() || !new_hier.is_empty())
                && differing.iter().any(|s| s.kind == NodeKind::Import));
        if hier_changed {
            for n in &ext.nodes {
                if is_type_node_kind(n.kind) || n.kind == NodeKind::TypeAlias {
                    hierarchy_seed_types.insert(n.name.clone());
                }
            }
            for tname in q.stored_type_names(fid)? {
                hierarchy_seed_types.insert(tname);
            }
            out.extend(q.files_into_file(fid)?);
            out.extend(q.transitive_importers(workspace, fid)?);
            for &desc_fid in &descs {
                for tname in q.stored_type_names(desc_fid)? {
                    hierarchy_seed_types.insert(tname);
                }
                out.extend(q.files_into_file(desc_fid)?);
                out.extend(q.transitive_importers(workspace, desc_fid)?);
            }
        }
        out.extend(descs);
        symbols.extend(differing);
    }

    out.extend(q.users_of_changed_inits(workspace, &symbols, added, deleted)?);
    for s in symbols
        .iter()
        .filter(|s| is_type_node_kind(s.kind) || s.kind == NodeKind::TypeAlias)
    {
        for fid in q.files_waiting_for_base(&s.name)? {
            out.insert(fid);
            for tname in q.stored_type_names(fid)? {
                hierarchy_seed_types.insert(tname);
            }
            out.extend(q.files_into_file(fid)?);
            out.extend(q.transitive_importers(workspace, fid)?);
            for desc_fid in q.descendant_files(fid)? {
                out.insert(desc_fid);
                for tname in q.stored_type_names(desc_fid)? {
                    hierarchy_seed_types.insert(tname);
                }
                out.extend(q.files_into_file(desc_fid)?);
                out.extend(q.transitive_importers(workspace, desc_fid)?);
            }
        }
    }
    if !hierarchy_seed_types.is_empty() {
        let mut extra_subtypes: HashMap<String, Vec<String>> = HashMap::new();
        for &(_, ext) in added.iter().chain(modified.iter()) {
            for (sub, _, base) in new_hierarchy_refs(ext) {
                if !sub.is_empty() && !base.is_empty() {
                    extra_subtypes.entry(base).or_default().push(sub);
                }
            }
        }
        let mut all_hier_types = BTreeSet::new();
        let mut hq: VecDeque<String> = hierarchy_seed_types.into_iter().collect();
        while let Some(tname) = hq.pop_front() {
            if !all_hier_types.insert(tname.clone()) {
                continue;
            }
            for desc in q.type_and_descendants(&tname)? {
                if !all_hier_types.contains(&desc) {
                    hq.push_back(desc);
                }
            }
            if let Some(subs) = extra_subtypes.get(&tname) {
                for sub in subs {
                    if !all_hier_types.contains(sub) {
                        hq.push_back(sub.clone());
                    }
                }
            }
        }
        for tname in &all_hier_types {
            out.extend(q.files_using_type(tname)?);
        }
    }
    let newly = q.newly_satisfied_imports(workspace, added, &symbols)?;
    out.extend(q.expand_reverse_importers(newly)?);
    let shadowed_twins = q.importers_of_shadowed_stem_twins(workspace, added)?;
    out.extend(q.expand_reverse_importers(shadowed_twins)?);
    let mod_importers = q.importers_of_changed_modules(workspace, added, deleted)?;
    out.extend(q.expand_reverse_importers(mod_importers)?);
    let (package_importers, new_anchor) = q.go_package_importers(workspace, added)?;
    if new_anchor {
        out.extend(package_importers.iter().copied());
    }
    importers.extend(package_importers);

    let mut by_name: HashMap<&str, Vec<&Changed>> = HashMap::new();
    for s in &symbols {
        by_name.entry(&s.name).or_default().push(s);
    }
    out.extend(q.contract_files_naming_symbols(workspace, &by_name)?);
    let links = PackageLinks::load(workspace.repo_root, workspace.packages);
    let mut owner_users: HashMap<String, HashSet<FileId>> = HashMap::new();
    for (name, syms) in by_name {
        let others = q.others(name)?;
        for s in &syms {
            if let Some(owner) = s.owner()
                && !owner_users.contains_key(owner)
            {
                let mut users = HashSet::new();
                for name in q.type_and_descendants(owner)? {
                    users.extend(q.files_using_type(&name)?);
                }
                owner_users.insert(owner.to_owned(), users);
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
            links: &links,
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
    links: &'a PackageLinks,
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

    /// At least two definitions that a plain mention reaches exist next to the changed ones, so
    /// the name was ambiguous before the change and still is after it.
    fn stays_ambiguous(&self, s: &Changed, m: &Mention) -> bool {
        let same_pkg = s.pkg == m.pkg;
        self.others
            .iter()
            .filter(|o| {
                o.exported
                    && (s.exported || !is_js_ts_family(m.lang))
                    && !o.test
                    && !o.nested
                    && same_family(o.lang, m.lang)
                    && pass5_kind_matches(m.kind, o.kind)
                    && (!same_pkg || o.pkg == m.pkg)
                    && self.links.can_link(m.pkg, o.pkg, m.lang, m.test)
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
        matches!(m.kind, EdgeKind::Calls | EdgeKind::References)
    }

    /// The manifests let the caller reach `s`, in test code at least.
    fn can_link(&self, s: &Changed, m: &Mention) -> bool {
        self.links.can_link(m.pkg, s.pkg, m.lang, true)
    }

    /// Languages in which a bare call can reach an inherited method.
    fn has_bare_methods(m: &Mention) -> bool {
        !is_js_ts_family(m.lang)
            && !["rust", "go", "python"].iter().any(|l| language_to_u8(l) == m.lang)
    }

    fn alters_unresolved(&self, s: &Changed, m: &Mention, receiver: Option<&str>) -> bool {
        if !Self::visible(s, m) || self.is_wrong_kind(s, m) {
            return false;
        }
        let tail = receiver.and_then(receiver_tail);
        let names_owner = match (s.owner(), tail) {
            (Some(owner), Some(tail)) => {
                names_type(tail, owner) || may_name_type(tail, owner) || is_initials_of(tail, owner)
            }
            _ => false,
        };
        if names_owner || self.uses_owner(s, m) {
            return true;
        }
        let imports = self.importers.contains(&m.file);
        if !imports && !self.can_link(s, m) {
            return false;
        }
        if self.needs_receiver(m) {
            let is_common = is_common_method_name(self.name);
            if s.kind == NodeKind::Method {
                return !is_common && Self::has_bare_methods(m);
            }
            return match receiver {
                None => !self.stays_ambiguous(s, m) || imports || self.is_next_to(s, m),
                Some(r) if is_own_type_receiver(r) => false,
                Some(_) => {
                    !is_common || imports || tail.is_some_and(|t| self.names_container(t, s))
                }
            };
        }
        imports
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
        if !self.can_link(s, m) {
            return false;
        }
        if self.needs_receiver(m) {
            let is_common = is_common_method_name(self.name);
            if s.kind == NodeKind::Method {
                // The receiver that named the target can name the owner of `s` as well.
                return match (s.owner(), target.owner.as_deref()) {
                    (Some(a), Some(b)) => share_last_word(a, b),
                    _ => !is_common && Self::has_bare_methods(m),
                };
            }
            if target.owner.is_some() {
                return !is_common && package_reaches;
            }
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
        let default_name = ext.file_facts.default_export.as_deref();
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
                default_export: default_name == Some(n.name.as_str())
                    && !matches!(n.kind, NodeKind::Import | NodeKind::Export | NodeKind::Parameter),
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
                default_export: flags & NODE_FLAG_DEFAULT_EXPORT != 0,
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

    fn has_outgoing_exports(&self, fid: FileId) -> Result<bool> {
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT 1 FROM nodes s
             JOIN edges e ON e.src = s.nid AND e.kind = ?2
             WHERE s.file_id = ?1
             LIMIT 1",
        )?;
        Ok(stmt
            .query_row(params![i64::from(fid.raw()), EdgeKind::Exports as u8], |_| Ok(()))
            .is_ok())
    }

    /// Direct importers of `fid` plus files that import `fid` through barrel / `Exports` chains
    /// (up to `MAX_REEXPORT_DEPTH` hops).
    fn transitive_importers(
        &self,
        workspace: &WorkspaceFiles<'_>,
        fid: FileId,
    ) -> Result<HashSet<FileId>> {
        let mut out = HashSet::new();
        let mut frontier = vec![fid];
        let mut visited = HashSet::from([fid]);
        for hop in 0..=MAX_REEXPORT_DEPTH {
            let mut next = Vec::new();
            for cur in frontier {
                for imp_fid in self.files_importing(cur)? {
                    out.insert(imp_fid);
                    if hop < MAX_REEXPORT_DEPTH && visited.insert(imp_fid) {
                        let is_reexporter = workspace
                            .files
                            .get(&imp_fid)
                            .is_some_and(|(p, _, _)| is_barrel_file(p))
                            || self.has_outgoing_exports(imp_fid)?;
                        if is_reexporter {
                            next.push(imp_fid);
                        }
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            frontier = next;
        }
        Ok(out)
    }

    /// Files that import, directly or through re-exports, one of `symbols` from `fid` and did not
    /// find it there.
    fn waiting_importers(&self, fid: FileId, symbols: &[Changed]) -> Result<BTreeSet<FileId>> {
        let mut waiting = BTreeSet::new();
        let mut need_default = false;
        for s in symbols {
            waiting.extend(self.files(
                "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1 AND name_tail = ?1",
                &[&format!("module:{}", s.name)],
            )?);
            if s.default_export {
                need_default = true;
            }
        }
        if need_default {
            waiting.extend(self.files(
                "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1 AND name_tail = ?1",
                &[&"module:default"],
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

    /// Expand `seeds` along reverse file-import edges up to `MAX_REEXPORT_DEPTH` hops so
    /// consumers behind re-exporters wake up when a missing symbol or leaf module returns.
    fn expand_reverse_importers(
        &self,
        seeds: impl IntoIterator<Item = FileId>,
    ) -> Result<BTreeSet<FileId>> {
        let mut reached: BTreeSet<FileId> = seeds.into_iter().collect();
        let mut frontier: Vec<FileId> = reached.iter().copied().collect();
        for _ in 0..MAX_REEXPORT_DEPTH {
            if frontier.is_empty() {
                break;
            }
            let mut next = Vec::new();
            for f in frontier {
                for imp in self.files_importing(f)? {
                    if reached.insert(imp) {
                        next.push(imp);
                    }
                }
            }
            frontier = next;
        }
        Ok(reached)
    }

    /// Files with a type that extends or implements a `type_name` that nothing defined so far.
    fn files_waiting_for_base(&self, type_name: &str) -> Result<Vec<FileId>> {
        self.files(
            "SELECT DISTINCT file_id FROM unresolved_refs
             WHERE status = 1 AND name_tail = ?1 AND reference_kind IN (?2, ?3)",
            &[&type_name, &(EdgeKind::Extends as u8), &(EdgeKind::Implements as u8)],
        )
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

    /// `type_name` and the names of the types that inherit its members, whether the base resolved
    /// or not.
    fn type_and_descendants(&self, type_name: &str) -> Result<BTreeSet<String>> {
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT s.name FROM nodes d
             JOIN edges e ON e.dst = d.nid AND e.kind IN (?3, ?4) JOIN nodes s ON s.nid = e.src
             WHERE lower(d.name) = ?1 AND d.name = ?2
             UNION
             SELECT n.name FROM unresolved_refs u JOIN nodes n ON n.nid = u.from_nid
             WHERE u.status = 1 AND u.name_tail = ?2 AND u.reference_kind IN (?3, ?4)",
        )?;
        let mut out = BTreeSet::from([type_name.to_owned()]);
        let mut queue = VecDeque::from([type_name.to_owned()]);
        while let Some(name) = queue.pop_front() {
            let args = params![
                name.to_ascii_lowercase(),
                name,
                EdgeKind::Extends as u8,
                EdgeKind::Implements as u8
            ];
            for next in stmt.query_map(args, |r| r.get::<_, String>(0))? {
                let next = next?;
                if out.insert(next.clone()) {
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
        // The type can also be a receiver only (`Type.make()`).
        out.extend(self.files(
            "SELECT DISTINCT file_id FROM unresolved_refs WHERE status = 1 AND name_tail IN (?1, ?2)",
            &[&type_name, &format!("module:{type_name}")],
        )?);
        out.extend(self.files(
            "SELECT DISTINCT file_id FROM unresolved_refs
             WHERE status = 1 AND reference_name >= ?1 AND reference_name < ?2",
            &[&format!("{type_name}."), &format!("{type_name}/")],
        )?);
        out.extend(self.files(
            "SELECT DISTINCT file_id FROM unresolved_refs
             WHERE status = 1 AND reference_name >= ?1 AND reference_name < ?2",
            &[&format!("{type_name}::"), &format!("{type_name}:;")],
        )?);
        out.extend(self.files_into_members_of(type_name)?);
        // An `impl` block can sit in another file than its type.
        out.extend(self.files(
            "SELECT DISTINCT file_id FROM nodes WHERE qualified_name >= ?1 AND qualified_name < ?2",
            &[&format!("{type_name}::"), &format!("{type_name}:;")],
        )?);
        Ok(out)
    }

    /// Files that import something from the package of an `__init__.py` that came, went, or
    /// started or stopped to import modules itself.
    fn users_of_changed_inits(
        &self,
        workspace: &WorkspaceFiles<'_>,
        symbols: &[Changed],
        added: &[(FileId, &ExtractedFile)],
        deleted: &[FileId],
    ) -> Result<BTreeSet<FileId>> {
        let mut paths: BTreeSet<String> = added.iter().map(|(_, e)| e.rel_path.clone()).collect();
        for &fid in deleted {
            paths.extend(self.stored_path(fid)?);
        }
        for s in symbols.iter().filter(|s| s.kind == NodeKind::Import) {
            paths.extend(workspace.files.get(&s.file).map(|&(p, _, _)| p.to_owned()));
        }
        let mut out = BTreeSet::new();
        for path in paths.iter().filter(|p| p.ends_with("/__init__.py")) {
            let dir = format!("{}/", parent_posix_dir(path));
            for (&fid, _) in workspace.files.iter().filter(|(_, (p, _, _))| p.starts_with(&dir)) {
                out.extend(self.files_importing(fid)?);
            }
        }
        Ok(out)
    }

    /// Python files with an import that no file answers, but whose first segment is the name of a
    /// file or folder that came or went: the import stops or starts to be one of the repository.
    fn importers_of_changed_modules(
        &self,
        workspace: &WorkspaceFiles<'_>,
        added: &[(FileId, &ExtractedFile)],
        deleted: &[FileId],
    ) -> Result<BTreeSet<FileId>> {
        let mut paths: BTreeSet<String> = added.iter().map(|(_, e)| e.rel_path.clone()).collect();
        for &fid in deleted {
            paths.extend(self.stored_path(fid)?);
        }
        let heads: HashSet<&str> = paths
            .iter()
            .flat_map(|p| p.split('/'))
            .map(|part| part.strip_suffix(".py").unwrap_or(part))
            .collect();
        let mut out = BTreeSet::new();
        if heads.is_empty() {
            return Ok(out);
        }
        let python = language_to_u8("python");
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT DISTINCT file_id, name_tail FROM unresolved_refs
             WHERE status = 1 AND name_tail >= 'module:' AND name_tail < 'module;'",
        )?;
        let rows = stmt.query_map([], |r| Ok((FileId(r.get(0)?), r.get::<_, String>(1)?)))?;
        for row in rows {
            let (fid, tail) = row?;
            let head = tail.trim_start_matches("module:").split('.').next().unwrap_or("");
            if heads.contains(head) && workspace.files.get(&fid).is_some_and(|f| f.2 == python) {
                out.insert(fid);
            }
        }
        Ok(out)
    }

    fn stored_path(&self, fid: FileId) -> Result<Option<String>> {
        let mut stmt =
            self.db.conn().prepare_cached("SELECT path FROM files WHERE file_id = ?1")?;
        let mut rows = stmt.query_map(params![i64::from(fid.raw())], |r| r.get(0))?;
        Ok(rows.next().transpose()?)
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
            "SELECT file_id, pkg_id, language, kind, flags, qualified_name FROM nodes
             WHERE lower(name) = ?1 AND name = ?2 AND kind != 0",
        )?;
        let rows = stmt.query_map(params![name.to_ascii_lowercase(), name], |r| {
            let flags: u32 = r.get(4)?;
            let qualified_name: String = r.get(5)?;
            Ok((
                FileId(r.get(0)?),
                Other {
                    pkg: PackageId(r.get(1)?),
                    lang: r.get(2)?,
                    kind: NodeKind::from_u8(r.get(3)?).unwrap_or(NodeKind::Function),
                    exported: flags & NODE_FLAG_EXPORTED != 0,
                    test: flags & NODE_FLAG_TEST != 0,
                    nested: owner_name_from_qname(&qualified_name, name).is_some(),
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

    /// Files that already imported a lower-priority stem twin (e.g. `src/setup.js`,
    /// `src/m1.tsx`, or `src/sub/index.ts`) when a higher-priority twin (`src/setup.ts`,
    /// `src/m1.ts`, `src/sub.mjs`) is added.
    fn importers_of_shadowed_stem_twins(
        &self,
        workspace: &WorkspaceFiles<'_>,
        added: &[(FileId, &ExtractedFile)],
    ) -> Result<BTreeSet<FileId>> {
        let mut out = BTreeSet::new();
        if added.is_empty() {
            return Ok(out);
        }
        let mut added_stems: HashSet<String> = HashSet::new();
        for (_, ext) in added {
            for key in stem_keys_of_path(&ext.rel_path) {
                added_stems.insert(key);
            }
        }
        if added_stems.is_empty() {
            return Ok(out);
        }
        for (&existing_fid, &(existing_path, _, _)) in &workspace.files {
            if self.changed.contains(&existing_fid) {
                continue;
            }
            if stem_keys_of_path(existing_path)
                .iter()
                .any(|k| added_stems.contains(k))
            {
                out.extend(self.files_into_file(existing_fid)?);
                out.extend(self.transitive_importers(workspace, existing_fid)?);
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
            let all_dir_go: Vec<FileId> = workspace
                .files
                .iter()
                .filter(|(_, (path, _, _))| path.ends_with(".go") && parent_posix_dir(path) == dir)
                .map(|(&f, _)| f)
                .collect();
            for &f in all_dir_go.iter().filter(|f| !new_files.contains(f)) {
                importers.extend(self.files_importing(f)?);
            }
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
            let path_of = |f: FileId| workspace.files.get(&f).map(|&(p, _, _)| p);
            new_anchor |= (!siblings.is_empty() && siblings.iter().all(|f| new_files.contains(f)))
                || pick_go_package_anchor(&siblings, FileId(0), path_of)
                    .is_some_and(|anchor| new_files.contains(&anchor));
        }
        Ok((importers, new_anchor))
    }

    /// Stored `(subtype_name, edge_kind, base_name)` inheritance/interface edges and unresolved
    /// hierarchy references originating in `fid`.
    fn stored_hierarchy_refs(&self, fid: FileId) -> Result<BTreeSet<(String, u8, String)>> {
        let mut out = BTreeSet::new();
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT s.name, e.kind, d.name FROM edges e
             JOIN nodes s ON s.nid = e.src
             JOIN nodes d ON d.nid = e.dst
             WHERE s.file_id = ?1 AND e.kind IN (?2, ?3)",
        )?;
        for row in stmt.query_map(
            params![
                i64::from(fid.raw()),
                EdgeKind::Extends as u8,
                EdgeKind::Implements as u8
            ],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, u8>(1)?, r.get::<_, String>(2)?)),
        )? {
            out.insert(row?);
        }
        let mut ustmt = self.db.conn().prepare_cached(
            "SELECT COALESCE(s.name, ''), u.reference_kind, u.name_tail FROM unresolved_refs u
             LEFT JOIN nodes s ON s.nid = u.from_nid
             WHERE u.file_id = ?1 AND u.status = 1 AND u.reference_kind IN (?2, ?3)",
        )?;
        for row in ustmt.query_map(
            params![
                i64::from(fid.raw()),
                EdgeKind::Extends as u8,
                EdgeKind::Implements as u8
            ],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, u8>(1)?, r.get::<_, String>(2)?)),
        )? {
            out.insert(row?);
        }
        Ok(out)
    }

    fn stored_type_names(&self, fid: FileId) -> Result<Vec<String>> {
        let mut stmt = self
            .db
            .conn()
            .prepare_cached("SELECT kind, name FROM nodes WHERE file_id = ?1")?;
        let mut out = Vec::new();
        for row in stmt.query_map(params![i64::from(fid.raw())], |r| {
            Ok((r.get::<_, u8>(0)?, r.get::<_, String>(1)?))
        })? {
            let (kind_raw, name) = row?;
            let kind = NodeKind::from_u8(kind_raw).unwrap_or(NodeKind::Function);
            if is_type_node_kind(kind) || kind == NodeKind::TypeAlias {
                out.push(name);
            }
        }
        Ok(out)
    }

    /// Files that declare a contract naming a changed symbol in `meta_json.symbol_name`
    /// (e.g. `app.get('/users', h0)` without an explicit import when `h0` is created later).
    fn contract_files_naming_symbols(
        &self,
        workspace: &WorkspaceFiles<'_>,
        by_name: &HashMap<&str, Vec<&Changed>>,
    ) -> Result<BTreeSet<FileId>> {
        let mut out = BTreeSet::new();
        if by_name.is_empty() {
            return Ok(out);
        }
        let mut stmt = self.db.conn().prepare_cached(
            "SELECT DISTINCT file_id, meta_json FROM contracts WHERE meta_json IS NOT NULL",
        )?;
        let rows = stmt.query_map([], |r| Ok((FileId(r.get(0)?), r.get::<_, String>(1)?)))?;
        for row in rows {
            let (fid, meta_json) = row?;
            if self.changed.contains(&fid) {
                continue;
            }
            let Some(&(_, _, contract_lang)) = workspace.files.get(&fid) else {
                continue;
            };
            let Some(sym) = serde_json::from_str::<serde_json::Value>(&meta_json)
                .ok()
                .and_then(|v| v.get("symbol_name")?.as_str().map(str::to_owned))
            else {
                continue;
            };
            let cands = by_name.get(sym.as_str()).or_else(|| {
                sym.rsplit(['.', ':'])
                    .next()
                    .filter(|leaf| !leaf.is_empty())
                    .and_then(|leaf| by_name.get(leaf))
            });
            if cands.is_some_and(|list| {
                list.iter()
                    .any(|ch| route_handler_languages_compatible(contract_lang, ch.lang))
            }) {
                out.insert(fid);
            }
        }
        Ok(out)
    }

    fn file_rel_path(&self, fid: FileId) -> Result<Option<String>> {
        let mut stmt = self
            .db
            .conn()
            .prepare_cached("SELECT path FROM files WHERE file_id = ?1")?;
        let mut rows = stmt.query(params![fid.raw()])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }
}

/// Extract `(subtype_name, edge_kind, base_name)` for every `Extends`/`Implements` reference
/// in `ext`.
fn new_hierarchy_refs(ext: &ExtractedFile) -> BTreeSet<(String, u8, String)> {
    let mut name_by_key: HashMap<&str, &str> = HashMap::new();
    for n in &ext.nodes {
        name_by_key.insert(n.local_key.as_str(), n.name.as_str());
    }
    let mut out = BTreeSet::new();
    for r in &ext.refs {
        if matches!(r.edge_kind, EdgeKind::Extends | EdgeKind::Implements) {
            let sub = name_by_key
                .get(r.from_key.as_str())
                .copied()
                .unwrap_or("")
                .to_owned();
            let base = r
                .target_name
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(&r.target_name)
                .to_owned();
            out.insert((sub, r.edge_kind as u8, base));
        }
    }
    out
}

/// Stem and index-directory keys matching `passes::register_file_stems`.
fn stem_keys_of_path(rel_path: &str) -> Vec<String> {
    const EXTS: &[&str] = &[
        ".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".vue", ".astro",
        ".rs", ".py", ".go", ".java", ".cs", ".kt", ".rb", ".php", ".swift", ".h", ".hpp", ".c",
        ".cpp",
    ];
    const INDEXES: &[&str] = &[
        "/index.ts",
        "/index.tsx",
        "/index.mts",
        "/index.cts",
        "/index.js",
        "/index.jsx",
        "/index.mjs",
        "/index.cjs",
        "/mod.rs",
        "/lib.rs",
        "/__init__.py",
    ];
    let mut keys = Vec::new();
    for ext in EXTS {
        if let Some(stem) = rel_path.strip_suffix(ext) {
            keys.push(stem.to_owned());
            break;
        }
    }
    for suffix in INDEXES {
        if let Some(dir) = rel_path.strip_suffix(suffix) {
            keys.push(dir.to_owned());
            break;
        }
    }
    keys
}

/// When a pytest `conftest.py` is added, modified, or deleted, wake Python test and
/// descendant `conftest.py` files in its directory subtree so fixture injection edges stay
/// synchronized across `pano sync` and linked worktrees.
fn wake_pytest_conftest_dependents(
    workspace: &WorkspaceFiles<'_>,
    changed_files: &HashSet<FileId>,
    rel_path: &str,
    out: &mut BTreeSet<FileId>,
) {
    if rel_path != "conftest.py" && !rel_path.ends_with("/conftest.py") {
        return;
    }
    let dir = parent_posix_dir(rel_path);
    for (&fid, &(path, _, lang)) in &workspace.files {
        if changed_files.contains(&fid) || language_name(lang) != "python" {
            continue;
        }
        let in_scope = dir.is_empty() || path.starts_with(&format!("{dir}/"));
        if !in_scope {
            continue;
        }
        out.insert(fid);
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
