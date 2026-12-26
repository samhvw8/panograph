//! Canonical persisted [`PersistedFileSurface`] codec (`file_surfaces` table).
//!
//! Stores the exact extracted `(FileFacts, Vec<ExtractedRef>, local_key_map, parent_keys,
//! SourceFacts)` of every indexed file in SQLite (`b"PFS2"` + zstd level 1), eliminating all
//! lossy SQLite edge guesses and regex disk re-reads across `sync`, `--force-compact`, and linked
//! git worktree overlays.

use std::collections::HashMap;
use std::io::Cursor;

use pano_contracts::FileFacts;
use pano_core::{FileId, NodeId, PackageId};
use pano_extract::ExtractedRef;
use serde::{Deserialize, Serialize};

use crate::passes::{AllocatedSymbol, ResolvedFileInput};
use crate::receiver::{CallShapes, DeclaredTypes};
use crate::source_facts::SourceFacts;
use crate::synthesizers::SynthFact;

const MAGIC: &[u8; 4] = b"PFS2";

/// Canonical per-file extraction & resolution surface persisted to `panograph.db::file_surfaces`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedFileSurface {
    pub language: String,
    pub is_test_file: bool,
    /// `(nid, extracted_local_key, extracted_parent_key)` for every symbol in the file.
    pub symbol_keys: Vec<(u32, String, Option<String>)>,
    /// Full deduplicated `local_key -> nid` map built during symbol allocation.
    pub local_key_map: Vec<(String, u32)>,
    pub refs: Vec<ExtractedRef>,
    pub file_facts: FileFacts,
    pub declared: DeclaredTypes,
    pub call_shapes: CallShapes,
    pub synth_defs: Vec<SynthFact>,
}

impl PersistedFileSurface {
    /// Snapshot a [`ResolvedFileInput`] into its canonical persistable surface.
    #[must_use]
    pub fn from_resolved(input: &ResolvedFileInput) -> Self {
        let mut symbol_keys: Vec<(u32, String, Option<String>)> = input
            .nodes
            .iter()
            .map(|s| (s.nid.raw(), s.local_key.clone(), s.parent_key.clone()))
            .collect();
        symbol_keys.sort_by_key(|(nid, _, _)| *nid);

        let mut local_key_map: Vec<(String, u32)> = input
            .local_key_map
            .iter()
            .map(|(k, v)| (k.clone(), v.raw()))
            .collect();
        local_key_map.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        Self {
            language: input.language.clone(),
            is_test_file: input.is_test_file,
            symbol_keys,
            local_key_map,
            refs: input.refs.clone(),
            file_facts: input.file_facts.clone(),
            declared: input.source.declared.clone(),
            call_shapes: input.source.call_shapes.clone(),
            synth_defs: input.source.synth.clone(),
        }
    }

    /// Reconstruct an exact [`ResolvedFileInput`] from persisted symbols + [`PersistedFileSurface`].
    ///
    /// Shared across `load_snapshot_slice_for_dirty_files`, `load_untouched_files_from_db`, and
    /// `sync_worktree_overlay_with_options` so all three incremental paths feed identical data to
    /// `passes.rs`.
    #[must_use]
    pub fn hydrate(
        self,
        fid: FileId,
        pkg_id: PackageId,
        rel_path: String,
        lang_code: u8,
        mut syms: Vec<AllocatedSymbol>,
    ) -> ResolvedFileInput {
        let key_by_nid: HashMap<u32, (String, Option<String>)> = self
            .symbol_keys
            .into_iter()
            .map(|(nid, lk, pk)| (nid, (lk, pk)))
            .collect();

        let mut local_key_map: HashMap<String, NodeId> =
            HashMap::with_capacity(self.local_key_map.len() + syms.len());
        for (k, nid) in self.local_key_map {
            local_key_map.insert(k, NodeId(nid));
        }
        for sym in &mut syms {
            local_key_map.insert(sym.nid.raw().to_string(), sym.nid);
            if let Some((lk, pk)) = key_by_nid.get(&sym.nid.raw()) {
                sym.local_key.clone_from(lk);
                if sym.parent_key.is_none() {
                    sym.parent_key.clone_from(pk);
                }
                local_key_map.insert(lk.clone(), sym.nid);
            } else {
                local_key_map.insert(sym.local_key.clone(), sym.nid);
            }
        }

        let mut file_facts = self.file_facts;
        file_facts.file_id = fid;

        ResolvedFileInput {
            file_id: fid,
            pkg_id,
            rel_path,
            language: self.language,
            lang_code,
            is_test_file: self.is_test_file,
            nodes: syms,
            local_key_map,
            refs: self.refs,
            file_facts,
            source: SourceFacts {
                declared: self.declared,
                call_shapes: self.call_shapes,
                synth: self.synth_defs,
            },
        }
    }
}

/// Encode `surface` into a compact `b"PFS2"` + zstd(level=1) blob.
pub fn encode_surface(surface: &PersistedFileSurface) -> crate::Result<Vec<u8>> {
    let json = serde_json::to_vec(surface)?;
    let compressed = zstd::bulk::compress(&json, 1)
        .map_err(|e| crate::ResolveError::Io(std::io::Error::other(e)))?;
    let mut out = Vec::with_capacity(MAGIC.len() + compressed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&compressed);
    Ok(out)
}

/// Decode a `b"PFS2"` + zstd blob back into a [`PersistedFileSurface`].
pub fn decode_surface(blob: &[u8]) -> Option<PersistedFileSurface> {
    if blob.len() < MAGIC.len() || &blob[..MAGIC.len()] != MAGIC {
        return None;
    }
    let raw = zstd::stream::decode_all(Cursor::new(&blob[MAGIC.len()..])).ok()?;
    serde_json::from_slice(&raw).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pano_contracts::{ImportBinding, ImportFact, ReexportFact};
    use pano_core::{EdgeFlags, EdgeKind};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn prop_surface_codec_roundtrip_exact(
            lang in prop_oneof!["typescript", "python", "go", "rust", "java"],
            is_test in any::<bool>(),
            mod_path in "[a-z./_]{1,24}",
            local in "[a-zA-Z_][a-zA-Z0-9_]{0,12}",
            line in 1u32..500u32,
            col in 0u16..120u16,
        ) {
            let mut ff = FileFacts::new(FileId(7), "src/a.ts", &lang);
            ff.imports.push(ImportFact {
                module_path: mod_path.clone(),
                imported_names: vec![local.clone()],
                alias: None,
                is_default: false,
                line,
            });
            ff.import_bindings.push(ImportBinding {
                local: local.clone(),
                module: mod_path.clone(),
                exported: Some(local.clone()),
                scope_lines: Some((line, line + 2)),
                scope_span: Some((line, col, line + 2, col + 10)),
            });
            ff.reexports.push(ReexportFact {
                module: Some(mod_path),
                imported: local.clone(),
                exported: local.clone(),
                line,
            });
            ff.py_all = Some(vec![local.clone()]);
            ff.shadowed_names.push((line, col, local.clone()));
            let surface = PersistedFileSurface {
                language: lang,
                is_test_file: is_test,
                symbol_keys: vec![(1, "file:src/a.ts".to_owned(), None), (2, format!("fn:{local}"), Some("file:src/a.ts".to_owned()))],
                local_key_map: vec![("file:src/a.ts".to_owned(), 1), (format!("fn:{local}"), 2)],
                refs: vec![ExtractedRef {
                    from_key: format!("fn:{local}"),
                    target_name: local,
                    receiver: None,
                    edge_kind: EdgeKind::Calls,
                    line,
                    col,
                    flags: EdgeFlags::NONE,
                }],
                file_facts: ff,
                declared: DeclaredTypes::default(),
                call_shapes: CallShapes::default(),
                synth_defs: Vec::new(),
            };
            let encoded = encode_surface(&surface).unwrap();
            let decoded = decode_surface(&encoded).unwrap();
            prop_assert_eq!(decoded, surface);
        }
    }
}
