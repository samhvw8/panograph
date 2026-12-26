#!/bin/sh
# Install Panograph (pano) from a GitHub release, and optionally its agent skill & hooks.
#
#   curl -fsSL https://raw.githubusercontent.com/samhvw8/panograph/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/samhvw8/panograph/main/install.sh | sh -s -- --skill ~/.claude/skills
#
# Options (or env): --version vX.Y.Z (PANO_VERSION, default: latest)
#                   --bin-dir DIR    (PANO_BIN_DIR, default: ~/.local/bin)
#                   --skill DIR      (PANO_SKILL_DIR: also unpack skills/panograph into DIR/panograph)
#                   --force          (PANO_FORCE=1: replace an existing DIR/panograph)
# PANO_BASE_URL overrides the download base (for tests): <base>/<tag>/<asset>.
# Every archive is verified against the release SHA256SUMS before unpacking.
set -eu

repo=samhvw8/panograph
version=${PANO_VERSION:-}
bin_dir=${PANO_BIN_DIR:-$HOME/.local/bin}
skill_dir=${PANO_SKILL_DIR:-}
force=${PANO_FORCE:-}
while [ $# -gt 0 ]; do
  case $1 in
    --version) version=$2; shift 2 ;;
    --bin-dir) bin_dir=$2; shift 2 ;;
    --skill) skill_dir=$2; shift 2 ;;
    --force) force=1; shift ;;
    -h|--help) sed -n '2,12p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "pano install: unknown option $1" >&2; exit 2 ;;
  esac
done

die() { echo "pano install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || die "needs $1"; }
need curl; need tar; need uname

case $(uname -s) in
  Darwin)
    case $(uname -m) in
      arm64|aarch64) target=aarch64-apple-darwin ;;
      x86_64|amd64) target=x86_64-apple-darwin ;;
      *) die "unsupported macOS CPU $(uname -m)" ;;
    esac
    ;;
  Linux)
    case $(uname -m) in
      arm64|aarch64) target=aarch64-unknown-linux-musl ;;
      x86_64|amd64) target=x86_64-unknown-linux-musl ;;
      *) die "unsupported Linux CPU $(uname -m)" ;;
    esac
    ;;
  *) die "unsupported OS $(uname -s); build from source: cargo install --git https://github.com/$repo --locked" ;;
esac

if [ -z "$version" ]; then
  version=$(curl -fsSL "https://api.github.com/repos/$repo/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n 1)
  [ -n "$version" ] || die "could not read the latest release tag"
fi
base=${PANO_BASE_URL:-https://github.com/$repo/releases/download}

if command -v sha256sum >/dev/null 2>&1; then sha() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then sha() { shasum -a 256 "$1" | cut -d' ' -f1; }
else die "needs sha256sum or shasum"; fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$base/$version/SHA256SUMS" -o "$tmp/SHA256SUMS" || die "no SHA256SUMS for $version"

fetch() {
  curl -fsSL "$base/$version/$1" -o "$tmp/$1" || die "download failed: $1"
  want=$(grep " \*\{0,1\}$1\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
  [ -n "$want" ] || die "$1 is not in SHA256SUMS"
  [ "$(sha "$tmp/$1")" = "$want" ] || die "checksum mismatch for $1"
}

asset="panograph-$version-$target.tar.gz"
fetch "$asset"
mkdir -p "$tmp/bin" "$bin_dir"
tar -xzf "$tmp/$asset" -C "$tmp/bin"
pano_bin="$tmp/bin/pano"
if [ ! -f "$pano_bin" ]; then
  pano_bin=$(find "$tmp/bin" -maxdepth 2 -type f -name pano | head -n 1)
fi
[ -f "$pano_bin" ] || die "archive did not contain pano binary"
install -m 0755 "$pano_bin" "$bin_dir/pano" 2>/dev/null || { cp "$pano_bin" "$bin_dir/pano"; chmod 0755 "$bin_dir/pano"; }
echo "pano $version -> $bin_dir/pano"
case ":$PATH:" in *":$bin_dir:"*) ;; *) echo "note: $bin_dir is not on PATH" ;; esac
echo "next: pano setup --dry-run   # preview MCP + hook setup across your agent harnesses"

if [ -n "$skill_dir" ]; then
  sasset="panograph-skill-$version.tar.gz"
  fetch "$sasset"
  mkdir -p "$tmp/skill" "$skill_dir"
  tar -xzf "$tmp/$sasset" -C "$tmp/skill"
  if [ -e "$skill_dir/panograph" ] || [ -L "$skill_dir/panograph" ]; then
    [ -n "$force" ] || die "$skill_dir/panograph exists; pass --force to replace it"
    rm -rf "$skill_dir/panograph"
  fi
  cp -R "$tmp/skill/skills/panograph" "$skill_dir/panograph"
  echo "skill -> $skill_dir/panograph"
fi
