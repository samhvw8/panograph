//! What a linker can ask about the workspace, and the driver that runs all linkers.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;

use pano_core::{CallKind, EdgeFlags, EdgeKind, FileId, NodeId, NodeKind, ProvenanceTier};
use pano_extract::ExtractedRef;
use pano_storage::EdgeMetaRecord;

use super::keys::{KeyRow, oversized_keys};
use super::{Role, SynthFact, SynthPass};
use crate::passes::{
    AllocatedSymbol, FileImportBindings, FileTypeHints, Pass5Outcome, ResolvedEdge,
    ResolvedFileInput, WorkspaceIndex, extract_file_receiver_type_hints,
    find_enclosing_type_for_sym, find_member_in_supertypes, is_type_node_kind,
    lookup_member_direct, parent_posix_dir, resolve_pass1, resolve_pass2, resolve_pass3, resolve_pass5,
    resolve_type_name,
};

const CONFIDENCE: u8 = 40;

/// A fact together with the file it comes from.
#[derive(Clone, Copy)]
pub(crate) struct Site<'a> {
    pub(crate) file: &'a ResolvedFileInput,
    pub(crate) fact: &'a SynthFact,
}

/// All facts of one pass that share a key.
pub(crate) struct Group<'a> {
    pub(crate) key: &'a str,
    pub(crate) sites: Vec<Site<'a>>,
    /// The key is too widespread to join facts across files.
    pub(crate) oversized: bool,
}

impl<'a> Group<'a> {
    pub(crate) fn role(&self, role: Role) -> impl Iterator<Item = Site<'a>> + '_ {
        self.sites.iter().copied().filter(move |s| s.fact.role == role)
    }
}

pub(crate) struct LinkContext<'a> {
    pub(crate) idx: &'a WorkspaceIndex<'a>,
    pub(crate) import_table: &'a HashMap<FileId, FileImportBindings>,
    pub(crate) supertypes: &'a HashMap<NodeId, Vec<NodeId>>,
    pub(crate) targets: Option<&'a HashSet<FileId>>,
    hints: RefCell<HashMap<FileId, Rc<FileTypeHints>>>,
}

impl<'a> LinkContext<'a> {
    pub(crate) fn is_target(&self, file: FileId) -> bool {
        self.targets.is_none_or(|t| t.contains(&file))
    }

    fn hints(&self, file: &ResolvedFileInput) -> Rc<FileTypeHints> {
        self.hints
            .borrow_mut()
            .entry(file.file_id)
            .or_insert_with(|| Rc::new(extract_file_receiver_type_hints(file)))
            .clone()
    }

    pub(crate) fn node(&self, nid: NodeId) -> Option<&'a AllocatedSymbol> {
        self.idx.node_by_id.get(&nid).copied()
    }

    /// Innermost function or method around a position, else the file node.
    pub(crate) fn enclosing(&self, site: Site<'_>) -> Option<NodeId> {
        self.enclosing_fn(site)
            .or_else(|| self.idx.file_node_by_file.get(&site.file.file_id).copied())
    }

    pub(crate) fn enclosing_fn(&self, site: Site<'_>) -> Option<NodeId> {
        let at = (site.fact.line, site.fact.col);
        site.file
            .nodes
            .iter()
            .filter(|n| {
                is_callable(n.kind)
                    && (n.start_line, n.start_col) <= at
                    && at <= (n.end_line, n.end_col)
            })
            .min_by_key(|n| {
                (n.end_line - n.start_line, u32::from(n.end_col).wrapping_sub(n.start_col.into()))
            })
            .map(|n| n.nid)
    }

    /// Function or method called `name` that starts at, or just above, a position.
    pub(crate) fn callable_at(&self, site: Site<'_>, name: &str) -> Option<NodeId> {
        site.file
            .nodes
            .iter()
            .filter(|n| {
                is_callable(n.kind)
                    && n.name == name
                    && n.start_line <= site.fact.line
                    && site.fact.line <= n.end_line
            })
            .max_by_key(|n| (n.start_line, n.start_col))
            .map(|n| n.nid)
    }

    /// Resolve `a.b.name` at a site the way an ordinary reference resolves. `certain` stops
    /// before the passes that go by the name alone.
    fn resolve(
        &self,
        site: Site<'_>,
        chain: &str,
        kind: EdgeKind,
        certain: bool,
    ) -> Option<NodeId> {
        let (receiver, name) = match chain.rsplit_once('.') {
            Some((r, n)) => (Some(r), n),
            None => (None, chain),
        };
        if name.is_empty() {
            return None;
        }
        let file = site.file;
        let from = self.enclosing(site)?;
        let eref = ExtractedRef {
            from_key: String::new(),
            target_name: name.to_owned(),
            receiver: receiver.map(str::to_owned),
            edge_kind: kind,
            line: site.fact.line,
            col: site.fact.col,
            flags: EdgeFlags::NONE,
        };
        let bindings = self.import_table.get(&file.file_id);
        let hints = self.hints(file);
        let is_test = file.is_test_file || self.node(from).is_some_and(|n| n.is_test);
        if let Some((nid, _)) = resolve_pass1(self.idx, file, bindings, None, self.supertypes, &hints, None, &eref, from) {
            return Some(nid);
        }
        if let Some((nid, _, _)) =
            resolve_pass2(self.idx, file, bindings, self.supertypes, &hints, &eref, from)
        {
            return Some(nid);
        }
        if certain {
            return None;
        }
        if let Some((nid, _)) = resolve_pass3(self.idx, file, bindings, &hints, &eref, from, is_test) {
            return Some(nid);
        }
        match resolve_pass5(self.idx, file, bindings, &hints, &eref, from, is_test) {
            Pass5Outcome::Resolved { dst, .. } => Some(dst),
            _ => None,
        }
    }

    /// The outermost function or method around a position.
    pub(crate) fn outermost_fn(&self, site: Site<'_>) -> Option<NodeId> {
        site.file
            .nodes
            .iter()
            .filter(|n| {
                is_callable(n.kind)
                    && n.start_line <= site.fact.line
                    && site.fact.line <= n.end_line
            })
            .min_by_key(|n| (n.start_line, n.start_col))
            .map(|n| n.nid)
    }

    /// What `chain` names at a site: an import, a member of a known type, or a declaration that
    /// the site can see. A bare name is often a parameter, so nothing is guessed from it.
    fn visible(
        &self,
        site: Site<'_>,
        chain: &str,
        accept: impl Fn(&AllocatedSymbol) -> bool,
    ) -> Option<NodeId> {
        let is_wanted = |n: &NodeId| self.node(*n).is_some_and(&accept);
        if chain.contains('.') {
            return self.resolve(site, chain, EdgeKind::References, true).filter(is_wanted);
        }
        let at = (site.fact.line, site.fact.col);
        let scope_of = |s: &AllocatedSymbol| {
            site.file
                .nodes
                .iter()
                .filter(|f| {
                    is_callable(f.kind)
                        && f.nid != s.nid
                        && (f.start_line, f.start_col) <= (s.start_line, s.start_col)
                        && (s.end_line, s.end_col) <= (f.end_line, f.end_col)
                })
                .max_by_key(|f| (f.start_line, f.start_col))
        };
        let local = site
            .file
            .nodes
            .iter()
            .filter(|s| s.name == chain && s.kind != NodeKind::Method && accept(s))
            .filter_map(|s| match scope_of(s) {
                None => Some(((0, 0), s.nid)),
                Some(f) => ((f.start_line, f.start_col) <= at && at <= (f.end_line, f.end_col))
                    .then_some(((f.start_line, f.start_col), s.nid)),
            })
            .max_by_key(|(scope, _)| *scope)
            .map(|(_, nid)| nid);
        if local.is_some() {
            return local;
        }
        let is_go = site.file.language == "go";
        self.resolve(site, chain, EdgeKind::References, !is_go).filter(|n| {
            is_wanted(n)
                && (!is_go
                    || self.node(*n).is_some_and(|s| {
                        self.idx.path_by_file.get(&s.file_id).is_some_and(|p| {
                            parent_posix_dir(p) == parent_posix_dir(&site.file.rel_path)
                        })
                    }))
        })
    }

    /// The function that `chain` names when it is used as a value.
    pub(crate) fn callable_value(&self, site: Site<'_>, chain: &str) -> Option<NodeId> {
        self.visible(site, chain, |s| is_callable(s.kind))
    }

    /// The function that a call to `chain` reaches.
    pub(crate) fn callee(&self, site: Site<'_>, chain: &str) -> Option<NodeId> {
        self.resolve(site, chain, EdgeKind::Calls, false)
    }

    /// The variable, constant or field that `chain` names.
    pub(crate) fn variable(&self, site: Site<'_>, chain: &str) -> Option<NodeId> {
        self.visible(site, chain, |s| {
            matches!(
                s.kind,
                NodeKind::Variable | NodeKind::Constant | NodeKind::Field | NodeKind::Property
            )
        })
    }

    /// The type called `name` (or `pkg.name`) as seen from a file.
    pub(crate) fn type_named(&self, file: &ResolvedFileInput, name: &str) -> Option<NodeId> {
        let (receiver, name) = match name.rsplit_once('.') {
            Some((r, n)) => (Some(r), n),
            None => (None, name),
        };
        resolve_type_name(
            self.idx,
            file,
            self.import_table.get(&file.file_id),
            name,
            receiver,
        )
    }

    /// Type that a declaration in this file gives to `receiver`.
    pub(crate) fn declared_type(&self, site: Site<'_>, receiver: &str) -> Option<NodeId> {
        let scope = self.enclosing(site).and_then(|n| self.node(n));
        let hints = self.hints(site.file);
        let name = hints.certain_type(scope.map(|s| s.name.as_str()), receiver)?;
        self.type_named(site.file, name)
    }

    pub(crate) fn own_type(&self, site: Site<'_>) -> Option<NodeId> {
        let scope = self.node(self.enclosing_fn(site)?)?;
        find_enclosing_type_for_sym(self.idx, site.file, scope)
    }

    /// Method `name` of a type, inherited ones included.
    pub(crate) fn method(&self, type_nid: NodeId, name: &str) -> Option<NodeId> {
        lookup_member_direct(self.idx, type_nid, name)
            .or_else(|| find_member_in_supertypes(self.idx, self.supertypes, type_nid, name))
            .filter(|&n| self.node(n).is_some_and(|s| is_callable(s.kind)))
    }

    /// `true` when both are the same type or one inherits from the other.
    pub(crate) fn is_same_line(&self, a: NodeId, b: NodeId) -> bool {
        a == b || self.inherits(a, b) || self.inherits(b, a)
    }

    fn inherits(&self, from: NodeId, ancestor: NodeId) -> bool {
        let mut seen = HashSet::from([from]);
        let mut queue = vec![from];
        while let Some(n) = queue.pop() {
            for &p in self.supertypes.get(&n).into_iter().flatten() {
                if p == ancestor {
                    return true;
                }
                if seen.insert(p) {
                    queue.push(p);
                }
            }
        }
        false
    }

    pub(crate) fn owner_is_type(&self, nid: NodeId) -> bool {
        self.node(nid).is_some_and(|s| is_type_node_kind(s.kind))
    }
}

pub(crate) const fn is_callable(kind: NodeKind) -> bool {
    matches!(kind, NodeKind::Function | NodeKind::Method | NodeKind::Component)
}

/// Collects the edges of one linker run.
pub(crate) struct EdgeSink<'a, 'c> {
    ctx: &'c LinkContext<'a>,
    out: Vec<ResolvedEdge>,
}

impl EdgeSink<'_, '_> {
    /// Emit `caller -> dst` at the call site.
    ///
    /// `details` are the metadata fields that name the channel; `registered` is the file that
    /// connected the two ends.
    pub(crate) fn calls(
        &mut self,
        call: Site<'_>,
        dst: NodeId,
        synth_by: &str,
        details: &[(&str, &str)],
        registered: &ResolvedFileInput,
    ) {
        let Some(src) = self.ctx.enclosing(call) else {
            return;
        };
        if src == dst || !self.ctx.is_target(call.file.file_id) {
            return;
        }
        let mut meta = serde_json::Map::new();
        meta.insert("synthesizedBy".into(), synth_by.into());
        for (k, v) in details {
            meta.insert((*k).to_owned(), (*v).into());
        }
        meta.insert("registeredAt".into(), registered.rel_path.as_str().into());
        self.out.push(ResolvedEdge {
            src,
            dst,
            kind: EdgeKind::Calls,
            callsite_line: call.fact.line,
            col: call.fact.col,
            flags: (EdgeFlags::SYNTHESIZED | EdgeFlags::DYNAMIC)
                .with_provenance(ProvenanceTier::Ambiguous)
                .with_call_kind(CallKind::DynamicDispatch),
            confidence: CONFIDENCE,
            pass: 4,
            meta: Some(EdgeMetaRecord {
                metadata_json: serde_json::Value::Object(meta).to_string(),
                synth_by: Some(synth_by.to_owned()),
                registered_at: Some(registered.file_id),
            }),
        });
    }
}

/// Run every linker over the facts of `files`.
///
/// `oversized` holds the `pass:key` texts that too many files share. A full index leaves it out
/// and counts here; a sync sees only some of the files and passes the workspace-wide set.
pub(crate) fn link_all(
    idx: &WorkspaceIndex<'_>,
    import_table: &HashMap<FileId, FileImportBindings>,
    supertypes: &HashMap<NodeId, Vec<NodeId>>,
    files: &[ResolvedFileInput],
    targets: Option<&HashSet<FileId>>,
    oversized: Option<&HashSet<String>>,
) -> Vec<ResolvedEdge> {
    let mut groups: BTreeMap<(SynthPass, &str), Vec<Site<'_>>> = BTreeMap::new();
    for file in files {
        for fact in &file.source.synth {
            groups
                .entry((fact.pass, fact.key.as_str()))
                .or_default()
                .push(Site { file, fact });
        }
    }
    if groups.is_empty() {
        return Vec::new();
    }
    let counted;
    let oversized = match oversized {
        Some(o) => o,
        None => {
            let rows: Vec<KeyRow> = files.iter().map(|f| KeyRow::of(&f.source.synth)).collect();
            counted = oversized_keys(rows.iter());
            &counted
        }
    };

    let ctx = LinkContext {
        idx,
        import_table,
        supertypes,
        targets,
        hints: RefCell::new(HashMap::new()),
    };
    let mut sink = EdgeSink { ctx: &ctx, out: Vec::new() };
    for ((pass, key), sites) in groups {
        let is_oversized = oversized.contains(&sites[0].fact.full_key());
        let group = Group { key, sites, oversized: is_oversized };
        match pass {
            SynthPass::EventEmitter => super::event_emitter::link(&ctx, &group, &mut sink),
            SynthPass::GoFuncField => super::go_func_field::link(&ctx, &group, &mut sink),
            SynthPass::CppTemplates => super::cpp_templates::link(&ctx, &group, &mut sink),
            SynthPass::ParameterFlow => super::parameter_flow::link(&ctx, &group, &mut sink),
            SynthPass::SwiftObjcBridge => super::swift_objc_bridge::link(&ctx, &group, &mut sink),
            SynthPass::ObjectLiteralStores => {
                super::object_literal_stores::link(&ctx, &group, &mut sink);
            }
            SynthPass::CjsMixins => super::cjs_mixins::link(&ctx, &group, &mut sink),
        }
    }
    sink.out
}
