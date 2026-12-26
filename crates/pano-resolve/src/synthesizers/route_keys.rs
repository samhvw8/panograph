//! What a sync must do about routes and client calls whose path depends on another file.
//!
//! A router prefix (`include_router(router, prefix=API_PREFIX)`), the constant that holds it and the
//! base URL of an HTTP client apply to contracts of other files. Every file that takes part has a
//! row in `project_metadata`. From the rows a sync finds the unchanged files that it must read, and
//! [`pano_contracts::ContractEngine`] then says which contracts differ from the stored ones. Only
//! the files behind those contracts, and the clients of the paths that moved, are resolved again.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};

use pano_contracts::{
    ContractRole, EmittedContract, FileFacts, RoutingProfile, module_word, parse_http_contract_key,
    routing_targets,
};
use pano_core::{ContractKind, FileId, PackageId};
use pano_storage::PanoDb;
use rusqlite::params;
use serde::{Deserialize, Serialize};
use xxhash_rust::xxh3::Xxh3;

use crate::{Result, language_name};

const META_PREFIX: &str = "route_keys:";

/// The part that one file plays in the paths of other files.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RouteRow {
    /// Digest of the mounts of other routers; 0 when there are none.
    mounts: u64,
    /// Digest of what other files can look up here: prefix constants, clients and imports that
    /// are passed on; 0 when there is nothing.
    offers: u64,
    is_global: bool,
    passes_on: bool,
    calls_client: bool,
    /// See [`RoutingProfile::modules`] and [`RoutingProfile::names`].
    modules: BTreeSet<String>,
    names: BTreeSet<String>,
}

fn digest(value: &impl Serialize) -> Result<u64> {
    let mut h = Xxh3::new();
    serde_json::to_string(value)?.hash(&mut h);
    Ok(h.finish().max(1))
}

impl RouteRow {
    fn of(facts: &FileFacts, asked: &Asked) -> Result<Self> {
        let mut profile = RoutingProfile::of(facts);
        let passed_on = if asked.modules.contains(module_word(&facts.rel_path)) {
            profile.pass_on(facts, &asked.names)
        } else {
            Vec::new()
        };
        let mounts = if profile.mounts.is_empty() {
            0
        } else {
            digest(&(
                &profile.mounts,
                &profile.mount_imports,
                &facts.string_constants,
                &facts.url_defs,
            ))?
        };
        let offers = if profile.clients.is_empty()
            && facts.string_constants.is_empty()
            && facts.url_defs.is_empty()
            && passed_on.is_empty()
        {
            0
        } else {
            digest(&(&profile.clients, &facts.string_constants, &facts.url_defs, &passed_on))?
        };
        Ok(Self {
            mounts,
            offers,
            is_global: profile.is_global,
            passes_on: !passed_on.is_empty(),
            calls_client: profile.calls_client,
            modules: profile.modules,
            names: profile.names,
        })
    }

    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Everything that some file looks up in another one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Asked {
    modules: BTreeSet<String>,
    names: BTreeSet<String>,
}

impl Asked {
    fn add(&mut self, row: &RouteRow) {
        self.modules.extend(row.modules.iter().cloned());
        self.names.extend(row.names.iter().cloned());
    }
}

type Rows = BTreeMap<FileId, RouteRow>;

/// Rows of `files`. A file that passes a router on extends what is asked for, so this repeats until
/// nothing new is asked.
fn rows_of<'f>(files: impl Iterator<Item = &'f FileFacts> + Clone, asked: &mut Asked) -> Result<Rows> {
    loop {
        let before = asked.clone();
        let mut rows = Rows::new();
        for facts in files.clone() {
            let row = RouteRow::of(facts, asked)?;
            asked.add(&row);
            rows.insert(facts.file_id, row);
        }
        if *asked == before {
            return Ok(rows);
        }
    }
}

fn load(db: &PanoDb) -> Result<Rows> {
    let mut stmt = db
        .conn()
        .prepare_cached("SELECT key, value FROM project_metadata WHERE key >= ?1 AND key < ?2")?;
    let end = META_PREFIX.replace(':', ";");
    let found = stmt.query_map(params![META_PREFIX, end], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    let mut rows = Rows::new();
    for entry in found {
        let (key, value) = entry?;
        if let Some(fid) = key.strip_prefix(META_PREFIX).and_then(|f| f.parse().ok()) {
            rows.insert(FileId(fid), serde_json::from_str(&value)?);
        }
    }
    Ok(rows)
}

/// Store the rows of a full index.
pub(crate) fn persist_all<'f>(
    db: &PanoDb,
    files: impl Iterator<Item = &'f FileFacts> + Clone,
) -> Result<()> {
    persist(db, &rows_of(files, &mut Asked::default())?)
}

/// Store or clear each row.
pub(crate) fn persist(db: &PanoDb, rows: &Rows) -> Result<()> {
    for (&file, row) in rows {
        if row.is_empty() {
            forget(db, file)?;
        } else {
            let key = format!("{META_PREFIX}{}", file.raw());
            db.set_metadata(&key, &serde_json::to_string(row)?)?;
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

/// What changed in the tree since the index was written.
pub(crate) struct Change<'a> {
    /// Every file after the change.
    pub(crate) files: &'a HashMap<FileId, (&'a str, PackageId, u8)>,
    /// Facts of the added and modified files.
    pub(crate) changed: Vec<FileFacts>,
    pub(crate) deleted: &'a [FileId],
    /// Paths that appeared or disappeared.
    pub(crate) moved_paths: Vec<&'a str>,
    /// Files that are resolved again anyway, the changed ones included.
    pub(crate) re_resolve: &'a BTreeSet<FileId>,
}

/// What a sync has to do for routes and client calls.
#[derive(Debug, Clone, Default)]
pub(crate) struct RoutePlan {
    /// Unchanged files with contracts or links that change.
    pub(crate) dirty: BTreeSet<FileId>,
    /// Unchanged files whose facts decide the paths of the re-resolved files.
    pub(crate) context: BTreeSet<FileId>,
    /// Files, known by path only, that a module path could mean as well.
    pub(crate) namesakes: Vec<FileFacts>,
    pub(crate) rows: Rows,
}

/// (role, key, line, framework, symbol_name) of the HTTP contracts of one file.
type HttpContracts = BTreeSet<(u8, String, u32, String, Option<String>)>;

fn stored_http_contracts(db: &PanoDb) -> Result<HashMap<FileId, HttpContracts>> {
    let mut stmt = db.conn().prepare_cached(
        "SELECT file_id, role, key, line, COALESCE(source_tag, ''), meta_json FROM contracts
         WHERE contract_type = ?1",
    )?;
    let rows = stmt.query_map(params![ContractKind::Http as u8], |r| {
        let meta_json: Option<String> = r.get(5)?;
        let sym = meta_json
            .as_deref()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|v| v.get("symbol_name")?.as_str().map(str::to_owned));
        Ok((FileId(r.get(0)?), (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, sym)))
    })?;
    let mut out: HashMap<FileId, HttpContracts> = HashMap::new();
    for row in rows {
        let (file, contract) = row?;
        out.entry(file).or_default().insert(contract);
    }
    Ok(out)
}

fn http_contracts(contracts: Vec<EmittedContract>) -> HashMap<FileId, HttpContracts> {
    let mut out: HashMap<FileId, HttpContracts> = HashMap::new();
    for c in contracts.into_iter().filter(|c| c.contract_type == ContractKind::Http) {
        out.entry(c.file_id)
            .or_default()
            .insert((c.role as u8, c.key, c.line, c.framework_id, c.symbol_name));
    }
    out
}

/// Paths of the contracts that only one of the two sets holds. A line shift is no difference.
fn moved_paths(old: &HttpContracts, new: &HttpContracts) -> BTreeSet<String> {
    let keys = |set: &HttpContracts| -> BTreeSet<(u8, String, Option<String>)> {
        set.iter()
            .map(|(role, key, _, _, sym)| (*role, key.clone(), sym.clone()))
            .collect()
    };
    keys(old)
        .symmetric_difference(&keys(new))
        .filter_map(|(_, key, _)| parse_http_contract_key(key).map(|(_, path)| path.to_owned()))
        .collect()
}

/// Facts read so far, and the files they lead to.
struct Reader<'a, L> {
    files: &'a HashMap<FileId, (&'a str, PackageId, u8)>,
    facts: BTreeMap<FileId, FileFacts>,
    load: L,
}

impl<L: FnMut(&[FileId]) -> Vec<FileFacts>> Reader<'_, L> {
    fn read(&mut self, wanted: &BTreeSet<FileId>) {
        let missing: Vec<FileId> = wanted
            .iter()
            .copied()
            .filter(|f| !self.facts.contains_key(f) && self.files.contains_key(f))
            .collect();
        if !missing.is_empty() {
            self.facts.extend((self.load)(&missing).into_iter().map(|f| (f.file_id, f)));
        }
    }

    /// Facts of `start` and of every file that their mounts, constants and clients lead to, and
    /// the other files that one of their module paths could mean.
    fn closure(&mut self, start: &BTreeSet<FileId>) -> (Vec<FileFacts>, Vec<FileFacts>) {
        let mut members = start.clone();
        loop {
            self.read(&members);
            members.retain(|f| self.facts.contains_key(f));
            let facts: Vec<FileFacts> = members.iter().map(|f| self.facts[f].clone()).collect();
            let words = module_words(&facts);
            let namesakes: Vec<FileFacts> = self
                .files
                .iter()
                .filter(|(f, (path, ..))| !members.contains(f) && words.contains(module_word(path)))
                .map(|(&f, &(path, _, lang))| FileFacts::new(f, path, language_name(lang)))
                .collect();
            let all: Vec<FileFacts> = facts.iter().chain(&namesakes).cloned().collect();
            let mut found = routing_targets(&all);
            found.retain(|f| !members.contains(f));
            self.read(&found);
            // A file that cannot be read stays a namesake: the path still means that file.
            found.retain(|f| self.facts.contains_key(f));
            if found.is_empty() {
                return (facts, namesakes);
            }
            members.extend(found);
        }
    }
}

/// Every segment of the module paths in `files`.
fn module_words(files: &[FileFacts]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for f in files {
        out.extend(RoutingProfile::of(f).modules);
        let bound = f.import_bindings.iter().flat_map(|b| [Some(&b.module), b.exported.as_ref()]);
        let imported = f.imports.iter().map(|i| Some(&i.module_path));
        let reexported = f.reexports.iter().map(|r| r.module.as_ref());
        for path in bound.chain(imported).chain(reexported).flatten() {
            out.extend(path.split(['.', '/', ':']).map(str::to_owned));
        }
    }
    out
}

/// Files that can state a prefix for one of `files`, directly or through other routers.
fn mounting_files(
    rows: &Rows,
    paths: &HashMap<FileId, (&str, PackageId, u8)>,
    files: &BTreeSet<FileId>,
) -> BTreeSet<FileId> {
    let word = |f: &FileId| paths.get(f).map(|&(path, ..)| module_word(path));
    let mut out: BTreeSet<FileId> =
        rows.iter().filter(|(_, row)| row.is_global).map(|(&f, _)| f).collect();
    let mut targets: Vec<&str> = files.iter().chain(&out).filter_map(word).collect();
    while let Some(target) = targets.pop() {
        for (f, row) in rows {
            if (row.mounts != 0 || row.passes_on) && row.modules.contains(target) && out.insert(*f) {
                targets.extend(word(f));
            }
        }
    }
    out
}

/// Plan the work of a sync, or of a worktree overlay on top of the index `db`.
///
/// `load` reads unchanged files and `evaluate` runs the contract engine.
pub(crate) fn plan(
    db: &PanoDb,
    change: Change<'_>,
    load_files: impl FnMut(&[FileId]) -> Vec<FileFacts>,
    evaluate: impl Fn(&[FileFacts]) -> Vec<EmittedContract>,
) -> Result<RoutePlan> {
    let Change { files, changed, deleted, moved_paths: new_or_gone, re_resolve } = change;
    let mut rows = load(db)?;
    let mut asked = Asked::default();
    for row in rows.values() {
        asked.add(row);
    }
    let changed_ids: BTreeSet<FileId> = changed.iter().map(|f| f.file_id).collect();
    let new_rows = rows_of(changed.iter(), &mut asked)?;

    // Did the change touch what decides the paths of other files?
    let mut moves_others = new_or_gone.iter().any(|p| asked.modules.contains(module_word(p)));
    let mut imports_changed: BTreeSet<FileId> = BTreeSet::new();
    for file in changed_ids.iter().chain(deleted) {
        let old = rows.remove(file).unwrap_or_default();
        let new = new_rows.get(file).cloned().unwrap_or_default();
        if old.modules != new.modules || old.names != new.names {
            imports_changed.insert(*file);
        }
        let is_asked = files
            .get(file)
            .is_none_or(|&(path, ..)| asked.modules.contains(module_word(path)));
        moves_others |= old.mounts != new.mounts || (is_asked && old.offers != new.offers);
    }
    rows.extend(new_rows.clone());

    let stored = stored_http_contracts(db)?;
    let own = http_contracts(evaluate(&changed));
    let takes_part: BTreeSet<FileId> = stored
        .keys()
        .chain(own.keys())
        .chain(rows.iter().filter(|(_, row)| row.calls_client).map(|(f, _)| f))
        .copied()
        .collect();
    // Every file whose paths may differ from the stored ones.
    let mut suspects: BTreeSet<FileId> =
        re_resolve.iter().copied().filter(|f| takes_part.contains(f)).collect();
    if moves_others {
        suspects.extend(files.keys().copied().filter(|f| takes_part.contains(f)));
    }
    if suspects.is_empty() && !moves_others {
        return Ok(RoutePlan { rows: new_rows, ..RoutePlan::default() });
    }

    let mut reader = Reader {
        files,
        facts: changed.into_iter().map(|f| (f.file_id, f)).collect(),
        load: load_files,
    };
    let mut start = mounting_files(&rows, files, &suspects);
    start.extend(&suspects);
    if moves_others {
        // A new mount can reach its target through a file that nobody asked anything before.
        start.extend(rows.iter().filter(|(_, row)| row.mounts != 0).map(|(&f, _)| f));
    }
    let (mut facts, namesakes) = reader.closure(&start);
    let mut read = rows_of(facts.iter(), &mut asked)?;
    rows.extend(read.clone());
    facts.extend(namesakes);
    let current = http_contracts(evaluate(&facts));

    let none = HttpContracts::new();
    let mut dirty: BTreeSet<FileId> = BTreeSet::new();
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let gone = deleted.iter().copied();
    for file in suspects.iter().copied().chain(gone) {
        let (old, new) = (stored.get(&file).unwrap_or(&none), current.get(&file).unwrap_or(&none));
        paths.extend(moved_paths(old, new));
        // A re-resolved producer file may bind an existing route path to a newly-created or
        // rebound handler symbol (`server.js` -> `handlers.js::h0`), so wake its consumers too
        // whenever another file woke it or its own contracts/imports changed (not on a pure
        // comment/body edit with identical contracts and imports).
        if re_resolve.contains(&file)
            && (!changed_ids.contains(&file) || old != new || imports_changed.contains(&file))
        {
            for (role, key, ..) in old.iter().chain(new.iter()) {
                if *role == ContractRole::Producer as u8
                    && let Some((_, p)) = parse_http_contract_key(key)
                {
                    paths.insert(p.to_owned());
                }
            }
        }
        if old != new && !changed_ids.contains(&file) {
            dirty.insert(file);
        }
    }
    // The edge of a client call belongs to the file that makes the call.
    let is_moved = |key: &str| {
        parse_http_contract_key(key).is_some_and(|(_, p)| {
            paths.contains(p)
                || paths.iter().any(|mp| {
                    pano_contracts::http_template_specificity(mp, p).is_some()
                        || pano_contracts::http_template_specificity(p, mp).is_some()
                })
        })
    };
    dirty.extend(
        stored
            .iter()
            .filter(|(_, contracts)| {
                contracts
                    .iter()
                    .any(|(role, key, ..)| *role == ContractRole::Consumer as u8 && is_moved(key))
            })
            .map(|(&f, _)| f),
    );
    dirty.retain(|f| files.contains_key(f) && !re_resolve.contains(f));

    let resolved: BTreeSet<FileId> = re_resolve
        .iter()
        .copied()
        .filter(|f| takes_part.contains(f))
        .chain(dirty.iter().copied())
        .collect();
    let mut start = mounting_files(&rows, files, &resolved);
    start.extend(&resolved);
    let (facts, namesakes) = reader.closure(&start);
    read.extend(rows_of(facts.iter(), &mut asked)?);
    let context = facts
        .iter()
        .map(|f| f.file_id)
        .filter(|f| !dirty.contains(f) && !re_resolve.contains(f))
        .collect();
    let mut persisted = new_rows;
    persisted.extend(read);
    Ok(RoutePlan { dirty, context, namesakes, rows: persisted })
}
