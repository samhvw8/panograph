//! Core domain types, identifiers, bitflags, and POSIX path validation (`pano-core::types`).
//!
//! Strictly pure: zero filesystem I/O and zero async dependencies.

use std::fmt;
use std::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign};
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Semantic-hash 32-bit node identifier with Bit-31 worktree namespace partitioning.
///
/// - Base snapshot IDs live in `[1 ..= BASE_MAX]` (`0x0000_0001 ..= 0x7FFF_FFFF`).
/// - Worktree overlay IDs live in `[OVERLAY_BIT ..= 0xFFFF_FFFE]` (`0x8000_0000 ..= 0xFFFF_FFFE`).
/// - `0` and `INVALID` (`0xFFFF_FFFF`) are reserved sentinels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct NodeId(pub u32);

impl NodeId {
    /// Highest valid base snapshot ID (`0x7FFF_FFFF`).
    pub const BASE_MAX: u32 = 0x7FFF_FFFF;

    /// Bit-31 mask partitioning worktree overlay IDs (`0x8000_0000`).
    pub const OVERLAY_BIT: u32 = 0x8000_0000;

    /// Alias for [`Self::OVERLAY_BIT`].
    pub const WORKTREE_BIT: u32 = Self::OVERLAY_BIT;

    /// Highest valid worktree overlay ID (`0xFFFF_FFFE`).
    pub const OVERLAY_MAX: u32 = 0xFFFF_FFFE;

    /// Reserved invalid sentinel (`0xFFFF_FFFF`).
    pub const INVALID: Self = Self(0xFFFF_FFFF);

    /// Construct a validated base-namespace `NodeId`, returning `None` if out of `[1 ..= BASE_MAX]`.
    #[must_use]
    pub const fn from_base(raw: u32) -> Option<Self> {
        if raw >= 1 && raw <= Self::BASE_MAX {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Construct a validated overlay-namespace `NodeId`, returning `None` if out of `[OVERLAY_BIT ..= OVERLAY_MAX]`.
    #[must_use]
    pub const fn from_overlay(raw: u32) -> Option<Self> {
        if (raw & Self::OVERLAY_BIT) != 0 && raw != Self::INVALID.0 {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Return the underlying `u32`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// True if `self` is neither `0` nor `INVALID` (`0xFFFF_FFFF`).
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0 && self.0 != Self::INVALID.0
    }

    /// True if `self` lives in the base snapshot namespace `[1 ..= BASE_MAX]`.
    #[must_use]
    pub const fn is_base(self) -> bool {
        self.0 != 0 && self.0 <= Self::BASE_MAX
    }

    /// True if `self` lives in the Bit-31 worktree overlay namespace `[0x8000_0000 ..= 0xFFFF_FFFE]`.
    #[must_use]
    pub const fn is_overlay(self) -> bool {
        (self.0 & Self::OVERLAY_BIT) != 0 && self.0 != Self::INVALID.0
    }

    /// Alias for [`Self::is_overlay`].
    #[must_use]
    pub const fn is_worktree(self) -> bool {
        self.is_overlay()
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({:#010x})", self.0)
    }
}

/// Dense 32-bit repository-relative file identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct FileId(pub u32);

impl FileId {
    /// Reserved invalid file sentinel (`0xFFFF_FFFF`).
    pub const INVALID: Self = Self(u32::MAX);

    /// Return the underlying `u32`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// True if `self` is not [`Self::INVALID`].
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != Self::INVALID.0
    }
}

/// Dense 32-bit monorepo workspace package identifier (`0` = repository root / default package).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(transparent)]
pub struct PackageId(pub u32);

impl PackageId {
    /// Default / repository-root package ID (`0`).
    pub const ROOT: Self = Self(0);

    /// Reserved invalid package sentinel (`0xFFFF_FFFF`).
    pub const INVALID: Self = Self(u32::MAX);

    /// Return the underlying `u32`.
    #[must_use]
    pub const fn raw(self) -> u32 {
        self.0
    }

    /// Narrow to `u16` for compact SoA storage when within range.
    #[must_use]
    pub fn as_u16(self) -> Option<u16> {
        u16::try_from(self.0).ok()
    }
}

/// Canonical 23 AST/graph symbol node kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum NodeKind {
    File = 0,
    Module = 1,
    Class = 2,
    Struct = 3,
    Interface = 4,
    Trait = 5,
    Protocol = 6,
    Function = 7,
    Method = 8,
    Property = 9,
    Field = 10,
    Variable = 11,
    Constant = 12,
    Enum = 13,
    EnumMember = 14,
    TypeAlias = 15,
    Namespace = 16,
    Parameter = 17,
    Import = 18,
    Export = 19,
    Route = 20,
    Component = 21,
    Union = 22,
}

impl NodeKind {
    /// All 23 canonical node kinds in discriminant order.
    pub const ALL: [Self; 23] = [
        Self::File,
        Self::Module,
        Self::Class,
        Self::Struct,
        Self::Interface,
        Self::Trait,
        Self::Protocol,
        Self::Function,
        Self::Method,
        Self::Property,
        Self::Field,
        Self::Variable,
        Self::Constant,
        Self::Enum,
        Self::EnumMember,
        Self::TypeAlias,
        Self::Namespace,
        Self::Parameter,
        Self::Import,
        Self::Export,
        Self::Route,
        Self::Component,
        Self::Union,
    ];

    /// Total count of canonical node kinds.
    pub const COUNT: usize = Self::ALL.len();

    /// Convert a raw `u8` discriminant to `NodeKind`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::File),
            1 => Some(Self::Module),
            2 => Some(Self::Class),
            3 => Some(Self::Struct),
            4 => Some(Self::Interface),
            5 => Some(Self::Trait),
            6 => Some(Self::Protocol),
            7 => Some(Self::Function),
            8 => Some(Self::Method),
            9 => Some(Self::Property),
            10 => Some(Self::Field),
            11 => Some(Self::Variable),
            12 => Some(Self::Constant),
            13 => Some(Self::Enum),
            14 => Some(Self::EnumMember),
            15 => Some(Self::TypeAlias),
            16 => Some(Self::Namespace),
            17 => Some(Self::Parameter),
            18 => Some(Self::Import),
            19 => Some(Self::Export),
            20 => Some(Self::Route),
            21 => Some(Self::Component),
            22 => Some(Self::Union),
            _ => None,
        }
    }

    /// Canonical snake_case string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Module => "module",
            Self::Class => "class",
            Self::Struct => "struct",
            Self::Interface => "interface",
            Self::Trait => "trait",
            Self::Protocol => "protocol",
            Self::Function => "function",
            Self::Method => "method",
            Self::Property => "property",
            Self::Field => "field",
            Self::Variable => "variable",
            Self::Constant => "constant",
            Self::Enum => "enum",
            Self::EnumMember => "enum_member",
            Self::TypeAlias => "type_alias",
            Self::Namespace => "namespace",
            Self::Parameter => "parameter",
            Self::Import => "import",
            Self::Export => "export",
            Self::Route => "route",
            Self::Component => "component",
            Self::Union => "union",
        }
    }
}

impl fmt::Display for NodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == s)
            .ok_or_else(|| format!("unknown node kind: '{s}'"))
    }
}

/// Canonical 12 directed graph edge kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum EdgeKind {
    Contains = 0,
    Calls = 1,
    Imports = 2,
    Exports = 3,
    Extends = 4,
    Implements = 5,
    References = 6,
    TypeOf = 7,
    Returns = 8,
    Instantiates = 9,
    Overrides = 10,
    Decorates = 11,
}

impl EdgeKind {
    /// All 12 canonical edge kinds in discriminant order.
    pub const ALL: [Self; 12] = [
        Self::Contains,
        Self::Calls,
        Self::Imports,
        Self::Exports,
        Self::Extends,
        Self::Implements,
        Self::References,
        Self::TypeOf,
        Self::Returns,
        Self::Instantiates,
        Self::Overrides,
        Self::Decorates,
    ];

    /// Total count of canonical edge kinds.
    pub const COUNT: usize = Self::ALL.len();

    /// Convert a raw `u8` discriminant to `EdgeKind`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Contains),
            1 => Some(Self::Calls),
            2 => Some(Self::Imports),
            3 => Some(Self::Exports),
            4 => Some(Self::Extends),
            5 => Some(Self::Implements),
            6 => Some(Self::References),
            7 => Some(Self::TypeOf),
            8 => Some(Self::Returns),
            9 => Some(Self::Instantiates),
            10 => Some(Self::Overrides),
            11 => Some(Self::Decorates),
            _ => None,
        }
    }

    /// Canonical snake_case string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Calls => "calls",
            Self::Imports => "imports",
            Self::Exports => "exports",
            Self::Extends => "extends",
            Self::Implements => "implements",
            Self::References => "references",
            Self::TypeOf => "type_of",
            Self::Returns => "returns",
            Self::Instantiates => "instantiates",
            Self::Overrides => "overrides",
            Self::Decorates => "decorates",
        }
    }
}

impl fmt::Display for EdgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EdgeKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == s)
            .ok_or_else(|| format!("unknown edge kind: '{s}'"))
    }
}

/// Cross-boundary contract kinds persisted in the `contracts` table and `FST_CONTRACTS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ContractKind {
    Http = 0,
    Env = 1,
    Ws = 2,
    Topic = 3,
    OpenApi = 4,
    Grpc = 5,
    GraphQl = 6,
    Temporal = 7,
    Table = 8,
    Migration = 9,
}

impl ContractKind {
    /// All 10 canonical contract kinds in discriminant order.
    pub const ALL: [Self; 10] = [
        Self::Http,
        Self::Env,
        Self::Ws,
        Self::Topic,
        Self::OpenApi,
        Self::Grpc,
        Self::GraphQl,
        Self::Temporal,
        Self::Table,
        Self::Migration,
    ];

    /// Convert a raw `u8` discriminant to `ContractKind`.
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Http),
            1 => Some(Self::Env),
            2 => Some(Self::Ws),
            3 => Some(Self::Topic),
            4 => Some(Self::OpenApi),
            5 => Some(Self::Grpc),
            6 => Some(Self::GraphQl),
            7 => Some(Self::Temporal),
            8 => Some(Self::Table),
            9 => Some(Self::Migration),
            _ => None,
        }
    }

    /// Canonical lowercase string name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Env => "env",
            Self::Ws => "ws",
            Self::Topic => "topic",
            Self::OpenApi => "openapi",
            Self::Grpc => "grpc",
            Self::GraphQl => "graphql",
            Self::Temporal => "temporal",
            Self::Table => "table",
            Self::Migration => "migration",
        }
    }
}

impl fmt::Display for ContractKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ContractKind {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == s)
            .ok_or_else(|| format!("unknown contract kind: '{s}'"))
    }
}

/// Source code location span (1-based lines, 0-based byte/character columns).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
pub struct Span {
    pub start_line: u32,
    pub end_line: u32,
    pub start_col: u16,
    pub end_col: u16,
}

impl Span {
    /// Construct a new [`Span`].
    #[must_use]
    pub const fn new(start_line: u32, end_line: u32, start_col: u16, end_col: u16) -> Self {
        Self {
            start_line,
            end_line,
            start_col,
            end_col,
        }
    }

    /// Number of lines covered by this span (inclusive, saturating).
    #[must_use]
    pub const fn line_count(self) -> u32 {
        if self.end_line >= self.start_line {
            self.end_line - self.start_line + 1
        } else {
            0
        }
    }
}

/// 2-bit structural provenance tier packed into [`EdgeFlags`] bits `5..=6`.
///
/// Orthogonal to [`EdgeFlags::OBSERVED`] (runtime/coverage evidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum ProvenanceTier {
    /// Direct Tree-sitter AST definition/reference/import/call (`1.00` default confidence).
    #[default]
    Extracted = 0,
    /// Cross-file type-resolved, wrapper-synthesized, or contract-matched edge (`0.80` default).
    Inferred = 1,
    /// Dynamic dispatch, reflection, or unresolved-prefix/alpha fallback (`0.20` default, capped <= `0.40`).
    Ambiguous = 2,
}

impl ProvenanceTier {
    /// Decode from a 2-bit integer (`0` = Extracted, `1` = Inferred, `2|3` = Ambiguous).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::Extracted,
            1 => Self::Inferred,
            _ => Self::Ambiguous,
        }
    }

    /// Default integer confidence (`0..=100`, representing `0.00..=1.00`) for this tier.
    #[must_use]
    pub const fn default_confidence_u8(self) -> u8 {
        match self {
            Self::Extracted => 100,
            Self::Inferred => 80,
            Self::Ambiguous => 20,
        }
    }

    /// Canonical lowercase label for CLI/MCP serialization.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Extracted => "extracted",
            Self::Inferred => "inferred",
            Self::Ambiguous => "ambiguous",
        }
    }
}

/// 3-bit compact call/edge mechanism kind packed into [`EdgeFlags`] bits `7..=9`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CallKind {
    /// Direct static function call or unspecified non-call structural edge.
    #[default]
    Direct = 0,
    /// Receiver/member method call (`obj.method()`).
    Method = 1,
    /// Object/class/struct construction (`new Foo()`, `Foo::__init__`).
    Constructor = 2,
    /// Higher-order callback, JSX component render, or event listener reference.
    Callback = 3,
    /// Dynamic dispatch, interface/virtual call, or reflection boundary.
    DynamicDispatch = 4,
    /// Decorator, attribute, or macro-expanded invocation.
    MacroOrDecorator = 5,
    /// Cross-tier HTTP/RPC/WS/SQL/env/queue contract hop.
    CrossTier = 6,
    /// Module import, barrel re-export, or type reference.
    ImportOrReexport = 7,
}

impl CallKind {
    /// Decode from a 3-bit integer (`0..=7`).
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b111 {
            0 => Self::Direct,
            1 => Self::Method,
            2 => Self::Constructor,
            3 => Self::Callback,
            4 => Self::DynamicDispatch,
            5 => Self::MacroOrDecorator,
            6 => Self::CrossTier,
            _ => Self::ImportOrReexport,
        }
    }

    /// Canonical snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Method => "method",
            Self::Constructor => "constructor",
            Self::Callback => "callback",
            Self::DynamicDispatch => "dynamic_dispatch",
            Self::MacroOrDecorator => "macro_or_decorator",
            Self::CrossTier => "cross_tier",
            Self::ImportOrReexport => "import_or_reexport",
        }
    }
}

/// Bitflags annotating graph edges (`u16`, low 12 bits packed into CSR v2 `kind_flags`).
///
/// Bit layout:
/// - `0`: `OBSERVED` (`[OBS]`, orthogonal runtime/coverage evidence)
/// - `1`: `SYNTHESIZED`
/// - `2`: `DYNAMIC`
/// - `3`: `GUARDED`
/// - `4`: `CROSS_TIER`
/// - `5..=6`: 2-bit [`ProvenanceTier`] (`Extracted=0`, `Inferred=1`, `Ambiguous=2`)
/// - `7..=9`: 3-bit [`CallKind`] (`0..=7`)
/// - `10`: `VALIDATED_MUST` (dominating-predicate return-path validation)
/// - `11`: `VALIDATED_MAY` (conditional branch validation)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct EdgeFlags(pub u16);

impl EdgeFlags {
    /// Empty bitset (no flags set; `ProvenanceTier::Extracted`, `CallKind::Direct`).
    pub const NONE: Self = Self(0);

    /// Edge observed at runtime or via test trace execution (orthogonal to static provenance).
    pub const OBSERVED: Self = Self(1 << 0);

    /// Edge synthesized by a framework/callback/resolver pass rather than direct AST call.
    pub const SYNTHESIZED: Self = Self(1 << 1);

    /// Edge traversing a dynamic dispatch or runtime-resolved boundary.
    pub const DYNAMIC: Self = Self(1 << 2);

    /// Edge conditioned by a control-flow branch guard (`via` / `when`).
    pub const GUARDED: Self = Self(1 << 3);

    /// Edge crossing a service/network/queue/process tier boundary.
    pub const CROSS_TIER: Self = Self(1 << 4);

    /// Bit shift for the 2-bit [`ProvenanceTier`] field (bits `5..=6`).
    pub const PROVENANCE_SHIFT: u32 = 5;
    /// Bitmask for the 2-bit [`ProvenanceTier`] field (`0b11 << 5`).
    pub const PROVENANCE_MASK: u16 = 0b11 << Self::PROVENANCE_SHIFT;

    /// Bit shift for the 3-bit [`CallKind`] field (bits `7..=9`).
    pub const CALL_KIND_SHIFT: u32 = 7;
    /// Bitmask for the 3-bit [`CallKind`] field (`0b111 << 7`).
    pub const CALL_KIND_MASK: u16 = 0b111 << Self::CALL_KIND_SHIFT;

    /// Target/return path is dominated by an input/auth validation guard on all normal exits.
    pub const VALIDATED_MUST: Self = Self(1 << 10);

    /// Target/return path has conditional validation on at least one branch.
    pub const VALIDATED_MAY: Self = Self(1 << 11);

    /// Mask of all currently defined flag bits (bits `0..=11`, 12 bits total).
    pub const ALL: Self = Self(0x0FFF);

    /// Return an empty [`EdgeFlags`].
    #[must_use]
    pub const fn empty() -> Self {
        Self::NONE
    }

    /// Return the raw `u16` bitmask.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Construct from raw bits, discarding unknown bits above bit 11.
    #[must_use]
    pub const fn from_bits_truncate(bits: u16) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Set the 2-bit [`ProvenanceTier`] without disturbing any other flag (incl. `OBSERVED`).
    #[must_use]
    pub const fn with_provenance(self, tier: ProvenanceTier) -> Self {
        let cleared = self.0 & !Self::PROVENANCE_MASK;
        Self(cleared | (((tier as u16) & 0b11) << Self::PROVENANCE_SHIFT))
    }

    /// Extract the 2-bit [`ProvenanceTier`].
    #[must_use]
    pub const fn provenance(self) -> ProvenanceTier {
        ProvenanceTier::from_bits(((self.0 & Self::PROVENANCE_MASK) >> Self::PROVENANCE_SHIFT) as u8)
    }

    /// Set the 3-bit [`CallKind`] without disturbing any other flag.
    #[must_use]
    pub const fn with_call_kind(self, kind: CallKind) -> Self {
        let cleared = self.0 & !Self::CALL_KIND_MASK;
        Self(cleared | (((kind as u16) & 0b111) << Self::CALL_KIND_SHIFT))
    }

    /// Extract the 3-bit [`CallKind`].
    #[must_use]
    pub const fn call_kind(self) -> CallKind {
        CallKind::from_bits(((self.0 & Self::CALL_KIND_MASK) >> Self::CALL_KIND_SHIFT) as u8)
    }

    /// True if no bits are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// True if all bits in `other` are set in `self`.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Bitwise union (`self | other`).
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection (`self & other`).
    #[must_use]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Set all bits in `other`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// Clear all bits in `other`.
    pub fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for EdgeFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

impl BitOrAssign for EdgeFlags {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for EdgeFlags {
    type Output = Self;

    fn bitand(self, rhs: Self) -> Self::Output {
        Self(self.0 & rhs.0)
    }
}

impl BitAndAssign for EdgeFlags {
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

/// Error (`E302`) enforcing the canonical repo-relative POSIX path portability invariant.
///
/// Portable snapshots (`graph.cg`, `panograph.db`) MUST NEVER contain absolute host paths,
/// Windows drive prefixes, backslashes, `..` traversal segments, or non-canonical separators.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PathValidationError {
    #[error("E302: path cannot be empty")]
    EmptyPath,

    #[error("E302: path contains NUL byte: '{path}'")]
    NullByte { path: String },

    #[error("E302: Windows backslash separator is forbidden in canonical POSIX path: '{path}'")]
    BackslashNotAllowed { path: String },

    #[error("E302: absolute filesystem path is forbidden in portable graph artifact: '{path}'")]
    AbsolutePathNotAllowed { path: String },

    #[error("E302: Windows drive prefix is forbidden in portable graph artifact: '{path}'")]
    DrivePrefixNotAllowed { path: String },

    #[error("E302: parent directory traversal ('..') is forbidden in canonical repo path: '{path}'")]
    ParentTraversalNotAllowed { path: String },

    #[error("E302: non-canonical path segment ('.', leading/trailing '/', or '//'): '{path}'")]
    NonCanonicalPath { path: String },
}

impl PathValidationError {
    /// Stable diagnostic error code (`E302`).
    pub const CODE: &'static str = "E302";

    /// Return the stable error code (`"E302"`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        Self::CODE
    }
}

/// Validate that `path` is a canonical non-empty repo-relative POSIX path.
///
/// Rejects (`E302`):
/// - Empty strings
/// - NUL bytes
/// - Backslashes (`\`)
/// - Leading `/` (POSIX absolute paths)
/// - Windows drive prefixes (`C:...`, `c:...`)
/// - `..` parent traversal segments
/// - `.` segments, trailing `/`, or duplicate `//`
pub fn validate_repo_rel_path(path: &str) -> Result<&str, PathValidationError> {
    if path.is_empty() {
        return Err(PathValidationError::EmptyPath);
    }
    if path.as_bytes().contains(&0) {
        return Err(PathValidationError::NullByte {
            path: path.to_string(),
        });
    }
    if path.contains('\\') {
        return Err(PathValidationError::BackslashNotAllowed {
            path: path.to_string(),
        });
    }
    if path.starts_with('/') {
        return Err(PathValidationError::AbsolutePathNotAllowed {
            path: path.to_string(),
        });
    }
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(PathValidationError::DrivePrefixNotAllowed {
            path: path.to_string(),
        });
    }
    if path.ends_with('/') {
        return Err(PathValidationError::NonCanonicalPath {
            path: path.to_string(),
        });
    }

    for segment in path.split('/') {
        if segment.is_empty() || segment == "." {
            return Err(PathValidationError::NonCanonicalPath {
                path: path.to_string(),
            });
        }
        if segment == ".." {
            return Err(PathValidationError::ParentTraversalNotAllowed {
                path: path.to_string(),
            });
        }
    }

    Ok(path)
}

/// Validate a monorepo package root path: allows `""` for the repository root,
/// otherwise enforces [`validate_repo_rel_path`].
pub fn validate_package_root_path(path: &str) -> Result<&str, PathValidationError> {
    if path.is_empty() {
        return Ok(path);
    }
    validate_repo_rel_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn node_id_bit31_partitioning() {
        assert!(!NodeId(0).is_valid());
        assert!(!NodeId(0).is_base());
        assert!(!NodeId(0).is_overlay());

        assert!(!NodeId::INVALID.is_valid());
        assert!(!NodeId::INVALID.is_base());
        assert!(!NodeId::INVALID.is_overlay());

        let base_lo = NodeId(1);
        assert!(base_lo.is_valid());
        assert!(base_lo.is_base());
        assert!(!base_lo.is_overlay());

        let base_hi = NodeId(NodeId::BASE_MAX);
        assert!(base_hi.is_valid());
        assert!(base_hi.is_base());
        assert!(!base_hi.is_overlay());

        let ov_lo = NodeId(NodeId::OVERLAY_BIT);
        assert!(ov_lo.is_valid());
        assert!(!ov_lo.is_base());
        assert!(ov_lo.is_overlay());

        let ov_hi = NodeId(NodeId::OVERLAY_MAX);
        assert!(ov_hi.is_valid());
        assert!(!ov_hi.is_base());
        assert!(ov_hi.is_overlay());

        assert_eq!(NodeId::from_base(0), None);
        assert_eq!(NodeId::from_base(NodeId::OVERLAY_BIT), None);
        assert_eq!(NodeId::from_base(1), Some(base_lo));
        assert_eq!(NodeId::from_overlay(NodeId::BASE_MAX), None);
        assert_eq!(NodeId::from_overlay(NodeId::INVALID.0), None);
        assert_eq!(NodeId::from_overlay(NodeId::OVERLAY_BIT), Some(ov_lo));
    }

    #[test]
    fn canonical_kind_counts_and_roundtrips() {
        assert_eq!(NodeKind::ALL.len(), 23);
        for (i, kind) in NodeKind::ALL.iter().enumerate() {
            assert_eq!(*kind as u8, i as u8);
            assert_eq!(NodeKind::from_u8(i as u8), Some(*kind));
            assert_eq!(NodeKind::from_str(kind.as_str()).unwrap(), *kind);
        }
        assert_eq!(NodeKind::from_u8(23), None);

        assert_eq!(EdgeKind::ALL.len(), 12);
        for (i, kind) in EdgeKind::ALL.iter().enumerate() {
            assert_eq!(*kind as u8, i as u8);
            assert_eq!(EdgeKind::from_u8(i as u8), Some(*kind));
            assert_eq!(EdgeKind::from_str(kind.as_str()).unwrap(), *kind);
        }
        assert_eq!(EdgeKind::from_u8(12), None);

        assert_eq!(ContractKind::ALL.len(), 10);
        for (i, kind) in ContractKind::ALL.iter().enumerate() {
            assert_eq!(*kind as u8, i as u8);
            assert_eq!(ContractKind::from_u8(i as u8), Some(*kind));
            assert_eq!(ContractKind::from_str(kind.as_str()).unwrap(), *kind);
        }
        assert_eq!(ContractKind::from_u8(10), None);
    }

    #[test]
    fn edge_flags_operations() {
        let mut flags = EdgeFlags::OBSERVED | EdgeFlags::CROSS_TIER;
        assert!(flags.contains(EdgeFlags::OBSERVED));
        assert!(flags.contains(EdgeFlags::CROSS_TIER));
        assert!(!flags.contains(EdgeFlags::SYNTHESIZED));

        flags.insert(EdgeFlags::GUARDED);
        assert!(flags.contains(EdgeFlags::GUARDED));
        flags.remove(EdgeFlags::OBSERVED);
        assert!(!flags.contains(EdgeFlags::OBSERVED));
        assert_eq!(
            flags.intersection(EdgeFlags::GUARDED | EdgeFlags::DYNAMIC),
            EdgeFlags::GUARDED
        );
    }

    #[test]
    fn path_validation_rejects_e302_violations() {
        assert_eq!(validate_repo_rel_path("src/main.rs"), Ok("src/main.rs"));
        assert_eq!(
            validate_repo_rel_path("crates/pano-core/src/lib.rs"),
            Ok("crates/pano-core/src/lib.rs")
        );
        assert_eq!(validate_package_root_path(""), Ok(""));

        let rejected = [
            "",
            "/etc/passwd",
            "/Users/alice/repo/src/lib.rs",
            "C:\\Users\\alice\\repo\\lib.rs",
            "C:/Users/alice/repo/lib.rs",
            "src\\main.rs",
            "../secret.txt",
            "src/../../etc/passwd",
            "src/..",
            "..",
            ".",
            "./src/lib.rs",
            "src/./lib.rs",
            "src//lib.rs",
            "src/lib.rs/",
            "src/\0bad.rs",
        ];

        for bad in rejected {
            let err = validate_repo_rel_path(bad).expect_err(&format!("must reject: {bad:?}"));
            assert_eq!(err.code(), "E302");
            assert!(err.to_string().contains("E302"));
        }
    }

    proptest! {
        #[test]
        fn prop_node_id_partition_disjoint(raw in any::<u32>()) {
            let id = NodeId(raw);
            // A NodeId can never be both base and overlay.
            prop_assert!(!(id.is_base() && id.is_overlay()));
            // Valid iff exactly one of base or overlay.
            prop_assert_eq!(id.is_valid(), id.is_base() ^ id.is_overlay());
        }

        #[test]
        fn prop_absolute_and_backslash_paths_always_rejected(
            suffix in "[a-zA-Z0-9._/-]{0,40}"
        ) {
            let abs = format!("/{suffix}");
            prop_assert!(validate_repo_rel_path(&abs).is_err());

            let win = format!("src\\{suffix}");
            prop_assert!(validate_repo_rel_path(&win).is_err());

            let trav = format!("a/../{suffix}");
            prop_assert!(validate_repo_rel_path(&trav).is_err());
        }

        #[test]
        fn prop_valid_posix_segments_accepted(
            segments in proptest::collection::vec("[a-zA-Z0-9_-]{1,12}", 1..6)
        ) {
            let path = segments.join("/");
            prop_assert_eq!(validate_repo_rel_path(&path), Ok(path.as_str()));
        }
    }
}
