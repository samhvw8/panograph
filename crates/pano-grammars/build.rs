use std::path::PathBuf;

/// Build every vendored C grammar with signed `char`, matching WebAssembly ABI
/// semantics. Where `char` is unsigned by platform ABI (AArch64/ARM Linux,
/// Android, BSDs, PowerPC, s390x, RISC-V), external scanners storing bytes in
/// `char` behave differently from the signed-char reference.
///
/// Warnings are enabled explicitly because `cc` omits `-Wall -Wextra` when a
/// `CFLAGS` environment variable is set (`.cargo/config.toml` sets one).
fn c_build() -> cc::Build {
    let mut b = cc::Build::new();
    b.warnings(true);
    b.extra_warnings(true);
    b.flag_if_supported("-fsigned-char");
    if b.get_compiler().is_like_msvc() {
        b.flag("/utf-8");
    }
    b
}

/// Probe the C compiler with the ambient `CFLAGS*` environment (without
/// `c_build`'s flags) to guarantee that external grammar crates and
/// `tree-sitter`'s own C code compile with signed `char`.
fn require_signed_char() {
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let probe = out_dir.join("pano_char_sign_probe.c");
    std::fs::write(
        &probe,
        "#if defined(__CHAR_UNSIGNED__) || defined(_CHAR_UNSIGNED)\n\
         pano_char_is_unsigned\n\
         #else\n\
         pano_char_is_signed\n\
         #endif\n",
    )
    .expect("write the char-sign probe");

    let expanded = match cc::Build::new()
        .file(&probe)
        .cargo_warnings(false)
        .try_expand()
    {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) => match cc::Build::new().file(&probe).try_expand() {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                panic!("pano-grammars: could not ask the C compiler whether `char` is signed: {e}")
            }
        },
    };
    if expanded.contains("pano_char_is_signed") {
        return;
    }

    let target = std::env::var("TARGET").unwrap_or_default();
    let target_u = target.replace(['-', '.'], "_");
    panic!(
        "\n\npano-grammars: the C of this build would have an unsigned `char` (target {target}).\n\
         Every C file must compile with a signed `char`; with an unsigned `char` grammar scanners\n\
         read non-ASCII bytes differently.\n\
         Run cargo inside the workspace so `.cargo/config.toml` applies, or set:\n\
         \n    CFLAGS_{target_u}=-fsigned-char\n\n\
         and remove any `-funsigned-char` from CFLAGS, TARGET_CFLAGS, HOST_CFLAGS, and CFLAGS_{target}.\n"
    );
}

fn main() {
    require_signed_char();

    // Kotlin — fwcd/tree-sitter-kotlin @ d6af96d2 (no tree-sitter 0.25 crate).
    let mut kotlin = c_build();
    kotlin.std("c11");
    kotlin.include("grammars/kotlin");
    kotlin.file("grammars/kotlin/parser.c");
    kotlin.file("grammars/kotlin/scanner.c");
    kotlin.flag_if_supported("-Wno-unused-parameter");
    kotlin.flag_if_supported("-Wno-unused-but-set-variable");
    kotlin.flag_if_supported("-Wno-trigraphs");
    kotlin.compile("tree-sitter-kotlin");
    println!("cargo:rerun-if-changed=grammars/kotlin");

    // Lua — tree-sitter-grammars/tree-sitter-lua v0.4.1 (not on crates.io).
    let mut lua = c_build();
    lua.include("grammars/lua");
    lua.file("grammars/lua/parser.c");
    lua.file("grammars/lua/scanner.c");
    lua.flag_if_supported("-Wno-unused-parameter");
    lua.flag_if_supported("-Wno-unused-but-set-variable");
    lua.flag_if_supported("-Wno-trigraphs");
    lua.compile("tree-sitter-lua");
    println!("cargo:rerun-if-changed=grammars/lua");

    // Scala — tree-sitter/tree-sitter-scala v0.26.2.
    let mut scala = c_build();
    scala.include("grammars/scala");
    scala.file("grammars/scala/parser.c");
    scala.file("grammars/scala/scanner.c");
    scala.flag_if_supported("-Wno-unused-parameter");
    scala.flag_if_supported("-Wno-unused-but-set-variable");
    scala.flag_if_supported("-Wno-trigraphs");
    scala.flag_if_supported("-Wno-unused-function");
    scala.compile("tree-sitter-scala");
    println!("cargo:rerun-if-changed=grammars/scala");

    // Dart — UserNobody14/tree-sitter-dart @ 0038280b (Dart 3.13 primary constructors).
    let mut dart = c_build();
    dart.include("grammars/dart");
    dart.file("grammars/dart/parser.c");
    dart.file("grammars/dart/scanner.c");
    dart.flag_if_supported("-Wno-unused-parameter");
    dart.flag_if_supported("-Wno-unused-but-set-variable");
    dart.flag_if_supported("-Wno-trigraphs");
    dart.flag_if_supported("-Wno-unused-function");
    dart.compile("tree-sitter-dart");
    println!("cargo:rerun-if-changed=grammars/dart");

    // Swift — tree-sitter-swift 0.7.4 with patched scanner (EOF/NUL directive fix + no stdio OOM).
    let mut swift = c_build();
    swift.std("c11");
    swift.include("grammars/swift");
    swift.file("grammars/swift/parser.c");
    swift.file("grammars/swift/scanner.c");
    swift.flag_if_supported("-Wno-unused-parameter");
    swift.flag_if_supported("-Wno-unused-but-set-variable");
    swift.flag_if_supported("-Wno-trigraphs");
    swift.compile("tree-sitter-swift");
    println!("cargo:rerun-if-changed=grammars/swift");

    // Ruby — tree-sitter-ruby 0.23.1 with patched scanner (ad907a69: >=256-char heredoc fix).
    let mut ruby = c_build();
    ruby.std("c11");
    ruby.include("grammars/ruby");
    ruby.file("grammars/ruby/parser.c");
    ruby.file("grammars/ruby/scanner.c");
    ruby.flag_if_supported("-Wno-unused-value");
    ruby.flag_if_supported("-Wno-unused-parameter");
    ruby.flag_if_supported("-Wno-unused-but-set-variable");
    ruby.flag_if_supported("-Wno-trigraphs");
    ruby.compile("tree-sitter-ruby");
    println!("cargo:rerun-if-changed=grammars/ruby");

    // Nix — nix-community/tree-sitter-nix @ 3d0173d9 regenerated at ABI 15.
    let mut nix = c_build();
    nix.include("grammars/nix");
    nix.file("grammars/nix/parser.c");
    nix.file("grammars/nix/scanner.c");
    nix.flag_if_supported("-Wno-unused-parameter");
    nix.flag_if_supported("-Wno-unused-but-set-variable");
    nix.flag_if_supported("-Wno-trigraphs");
    nix.compile("tree-sitter-nix");
    println!("cargo:rerun-if-changed=grammars/nix");

    // VB.NET — govindbanura/tree-sitter-vbnet @ 538b7087 with patched grammar + external scanner.
    let mut vbnet = c_build();
    vbnet.include("grammars/vbnet");
    vbnet.file("grammars/vbnet/parser.c");
    vbnet.file("grammars/vbnet/scanner.c");
    vbnet.flag_if_supported("-Wno-unused-parameter");
    vbnet.flag_if_supported("-Wno-unused-but-set-variable");
    vbnet.flag_if_supported("-Wno-trigraphs");
    vbnet.compile("tree-sitter-vbnet");
    println!("cargo:rerun-if-changed=grammars/vbnet");

    // Terraform — tree-sitter-hcl v1.2.0 terraform dialect.
    let mut terraform = c_build();
    terraform.std("c11");
    terraform.include("grammars/terraform");
    terraform.file("grammars/terraform/parser.c");
    terraform.file("grammars/terraform/scanner.c");
    terraform.flag_if_supported("-Wno-unused-parameter");
    terraform.flag_if_supported("-Wno-unused-but-set-variable");
    terraform.flag_if_supported("-Wno-trigraphs");
    terraform.flag_if_supported("-Wno-unused-function");
    terraform.compile("tree-sitter-terraform");
    println!("cargo:rerun-if-changed=grammars/terraform");

    // Solidity — JoranHonig/tree-sitter-solidity @ b239a95f (no external scanner).
    let mut solidity = c_build();
    solidity.include("grammars/solidity");
    solidity.file("grammars/solidity/parser.c");
    solidity.flag_if_supported("-Wno-unused-parameter");
    solidity.flag_if_supported("-Wno-unused-but-set-variable");
    solidity.flag_if_supported("-Wno-trigraphs");
    solidity.compile("tree-sitter-solidity");
    println!("cargo:rerun-if-changed=grammars/solidity");

    // Objective-C — tree-sitter-objc 2.1.0 parser.c (no external scanner).
    let mut objc = c_build();
    objc.include("grammars/objc");
    objc.file("grammars/objc/parser.c");
    objc.flag_if_supported("-Wno-unused-parameter");
    objc.flag_if_supported("-Wno-unused-but-set-variable");
    objc.flag_if_supported("-Wno-trigraphs");
    objc.compile("tree-sitter-objc");
    println!("cargo:rerun-if-changed=grammars/objc");

    // COBOL — yutaro-sakamoto/tree-sitter-cobol @ e99dbdc3 with patched grammar,
    // deterministic wctype tables (`cg_wctype.h`), and fixed-bound buffers.
    let mut cobol = c_build();
    cobol.include("grammars/cobol");
    cobol.file("grammars/cobol/parser.c");
    cobol.file("grammars/cobol/scanner.c");
    cobol.flag_if_supported("-Wno-unused-parameter");
    cobol.flag_if_supported("-Wno-unused-but-set-variable");
    cobol.flag_if_supported("-Wno-trigraphs");
    cobol.flag_if_supported("-Wno-sign-compare");
    cobol.compile("tree-sitter-cobol");
    println!("cargo:rerun-if-changed=grammars/cobol");

    // CFML family (cfscript, cfquery, cfml tag grammar) — cfmleditor/tree-sitter-cfml v0.26.46
    // with patched cfquery scanner and deterministic wctype wrapper headers.
    for (lang, scanner) in [
        ("cfscript", "grammars/cfml/cg_cfscript_scanner.c"),
        ("cfquery", "grammars/cfml/cg_cfquery_scanner.c"),
        ("cfml", "grammars/cfml/cg_cfml_scanner.c"),
    ] {
        let mut cf = c_build();
        cf.include(format!("grammars/cfml/{lang}/src"));
        cf.file(format!("grammars/cfml/{lang}/src/parser.c"));
        cf.file(scanner);
        cf.flag_if_supported("-std=c11");
        cf.flag_if_supported("-Wno-unused-parameter");
        cf.flag_if_supported("-Wno-unused-value");
        cf.flag_if_supported("-Wno-unused-function");
        cf.flag_if_supported("-Wno-implicit-fallthrough");
        cf.compile(&format!("tree-sitter-{lang}"));
    }
    println!("cargo:rerun-if-changed=grammars/cfml");

    // Spock — leostera/spock @ a742328f (editors/tree-sitter-spock, ABI 15).
    let mut spock = c_build();
    spock.std("c11");
    spock.include("grammars/spock");
    spock.file("grammars/spock/parser.c");
    spock.file("grammars/spock/scanner.c");
    spock.flag_if_supported("-Wno-unused-parameter");
    spock.flag_if_supported("-Wno-unused-but-set-variable");
    spock.flag_if_supported("-Wno-trigraphs");
    spock.flag_if_supported("-Wno-unused-function");
    spock.compile("tree-sitter-spock");
    println!("cargo:rerun-if-changed=grammars/spock");

    // TLA+ & PlusCal — tlaplus-community/tree-sitter-tlaplus @ add40814 (ABI 14).
    let mut tlaplus = c_build();
    tlaplus.std("c11");
    tlaplus.include("grammars/tlaplus");
    tlaplus.file("grammars/tlaplus/parser.c");
    tlaplus.file("grammars/tlaplus/scanner.c");
    tlaplus.flag_if_supported("-Wno-unused-parameter");
    tlaplus.flag_if_supported("-Wno-unused-but-set-variable");
    tlaplus.flag_if_supported("-Wno-trigraphs");
    tlaplus.flag_if_supported("-Wno-unused-function");
    tlaplus.flag_if_supported("-Wno-sign-compare");
    tlaplus.compile("tree-sitter-tlaplus");
    println!("cargo:rerun-if-changed=grammars/tlaplus");

    // Lean 4 — Julian/tree-sitter-lean @ c7642ea8 (ABI 15).
    let mut lean = c_build();
    lean.std("c11");
    lean.include("grammars/lean");
    lean.file("grammars/lean/parser.c");
    lean.file("grammars/lean/scanner.c");
    lean.flag_if_supported("-Wno-unused-parameter");
    lean.flag_if_supported("-Wno-unused-but-set-variable");
    lean.flag_if_supported("-Wno-trigraphs");
    lean.flag_if_supported("-Wno-unused-function");
    lean.flag_if_supported("-Wno-sign-compare");
    lean.compile("tree-sitter-lean");
    println!("cargo:rerun-if-changed=grammars/lean");
}
