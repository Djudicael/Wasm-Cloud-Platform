#!/usr/bin/env bash
# Shared helper for resolving published OpenID-Connect-WASI-Hub artifacts
# (GitHub Release WASI Preview 3 components, GHCR OCI packages, or an explicit
# local source checkout).
#
# Source repository: https://github.com/Djudicael/OpenID-Connect-WASI-Hub
# Default release:   v0.1.0 (wasm32-wasip3 + Post-Quantum Cryptography)

OIDC_HUB_REPO="${OIDC_HUB_REPO:-Djudicael/OpenID-Connect-WASI-Hub}"
OIDC_HUB_GHCR_PREFIX="${OIDC_HUB_GHCR_PREFIX:-ghcr.io/djudicael}"
OIDC_HUB_DEFAULT_VERSION="${OIDC_HUB_DEFAULT_VERSION:-v0.1.0}"
OIDC_HUB_DEFAULT_SOURCE="${OIDC_HUB_DEFAULT_SOURCE:-release}"
OIDC_HUB_CACHE_ROOT="${OIDC_HUB_CACHE_ROOT:-${XDG_CACHE_HOME:-/tmp}/wasm-cloud-platform-oidc-hub}"

oidc_hub_download_file() {
  local url=$1 dest=$2
  local tmp="${dest}.tmp.$$"
  curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 15 --max-time 300 -o "$tmp" "$url"
  mv -f "$tmp" "$dest"
}

# Resolve frontend (`oidc_admin_wasi.wasm`) and backend (`openid_connect_wasi.wasm`)
# component paths into `OIDC_FRONTEND_WASM` and `OIDC_BACKEND_WASM`.
#
# Args:
#   $1: source ("release" | "ghcr" | "local")
#   $2: version/tag (e.g. "v0.1.0")
#   $3: local app_dir (used only when source=="local")
#   $4: build_local ("true" | "false", default "true" for deploy, "false" for reuse)
oidc_hub_resolve_artifacts() {
  local source=$1
  local version=$2
  local app_dir=${3:-}
  local build_local=${4:-false}

  case "$source" in
    release)
      local release_dir="$OIDC_HUB_CACHE_ROOT/release/$version"
      local base_url="https://github.com/${OIDC_HUB_REPO}/releases/download/${version}"
      mkdir -p "$release_dir"

      local sums_file="$release_dir/SHA256SUMS.txt"
      if [[ ! -s "$sums_file" ]]; then
        echo "Downloading OpenID-Connect-WASI-Hub $version checksums..."
        oidc_hub_download_file "${base_url}/SHA256SUMS.txt" "$sums_file"
      fi

      for asset in oidc_admin_wasi.wasm openid_connect_wasi.wasm; do
        local dest="$release_dir/$asset"
        if [[ ! -s "$dest" ]]; then
          echo "Downloading OpenID-Connect-WASI-Hub $version asset: $asset..."
          oidc_hub_download_file "${base_url}/${asset}" "$dest"
        fi
        local expected_line
        expected_line=$(awk -v name="$asset" '$2 == name { print; exit }' "$sums_file")
        if [[ -z "$expected_line" ]]; then
          echo "Missing SHA256SUMS entry for $asset in $sums_file" >&2
          return 1
        fi
        (cd "$release_dir" && printf '%s\n' "$expected_line" | sha256sum -c --status -) || {
          echo "SHA-256 verification failed for $dest; removing corrupted cache entry." >&2
          rm -f -- "$dest"
          return 1
        }
      done

      OIDC_FRONTEND_WASM="$release_dir/oidc_admin_wasi.wasm"
      OIDC_BACKEND_WASM="$release_dir/openid_connect_wasi.wasm"
      ;;

    ghcr)
      local ghcr_dir="$OIDC_HUB_CACHE_ROOT/ghcr/$version"
      mkdir -p "$ghcr_dir/frontend" "$ghcr_dir/backend"
      local front_ref="${OIDC_HUB_GHCR_PREFIX}/oidc-admin-wasi:${version}"
      local back_ref="${OIDC_HUB_GHCR_PREFIX}/openid-connect-wasi:${version}"

      if [[ ! -s "$ghcr_dir/frontend/oidc_admin_wasi.wasm" ]]; then
        oidc_hub_pull_ghcr_wasm "$front_ref" "$ghcr_dir/frontend" "oidc_admin_wasi.wasm"
      fi
      if [[ ! -s "$ghcr_dir/backend/openid_connect_wasi.wasm" ]]; then
        oidc_hub_pull_ghcr_wasm "$back_ref" "$ghcr_dir/backend" "openid_connect_wasi.wasm"
      fi

      OIDC_FRONTEND_WASM="$ghcr_dir/frontend/oidc_admin_wasi.wasm"
      OIDC_BACKEND_WASM="$ghcr_dir/backend/openid_connect_wasi.wasm"
      ;;

    local)
      [[ -n "$app_dir" && -f "$app_dir/Cargo.toml" ]] || {
        echo "OpenID-Connect-WASI-Hub local checkout missing or incomplete: ${app_dir:-<unset>}" >&2
        return 1
      }
      local app_target_dir="${OIDC_CARGO_TARGET_DIR:-/tmp/openid-connect-wasi-target}"
      if [[ "$build_local" == true ]]; then
        [[ -f "$app_dir/front/admin/package-lock.json" ]] || {
          echo "OpenID-Connect-WASI-Hub frontend missing: $app_dir/front/admin/package-lock.json" >&2
          return 1
        }
        echo "Building admin frontend from local checkout ($app_dir)..."
        (cd "$app_dir" && npm --prefix front/admin ci && npm --prefix front/admin run build)
        echo "Building WASI Preview 3 components from local checkout ($app_dir)..."
        (cd "$app_dir" && CARGO_TARGET_DIR="$app_target_dir" cargo build \
          -p oidc-admin-wasi -p openid-connect-wasi --target wasm32-wasip3 --release)
      fi

      if [[ -f "$app_target_dir/wasm32-wasip3/release/oidc_admin_wasi.wasm" && -f "$app_target_dir/wasm32-wasip3/release/openid_connect_wasi.wasm" ]]; then
        OIDC_FRONTEND_WASM="$app_target_dir/wasm32-wasip3/release/oidc_admin_wasi.wasm"
        OIDC_BACKEND_WASM="$app_target_dir/wasm32-wasip3/release/openid_connect_wasi.wasm"
      elif [[ -f "$app_target_dir/wasm32-wasip2/release/oidc_admin_wasi.wasm" && -f "$app_target_dir/wasm32-wasip2/release/openid_connect_wasi.wasm" ]]; then
        OIDC_FRONTEND_WASM="$app_target_dir/wasm32-wasip2/release/oidc_admin_wasi.wasm"
        OIDC_BACKEND_WASM="$app_target_dir/wasm32-wasip2/release/openid_connect_wasi.wasm"
      else
        echo "Missing locally built OIDC WASI artifacts under $app_target_dir." >&2
        return 1
      fi
      ;;

    *)
      echo "Unsupported --oidc-source '$source' (expected: release, ghcr, or local)." >&2
      return 2
      ;;
  esac

  export OIDC_FRONTEND_WASM OIDC_BACKEND_WASM
}

oidc_hub_pull_ghcr_wasm() {
  local ref=$1 out_dir=$2 expected_filename=$3
  echo "Pulling OCI WASI package from GHCR: $ref..."
  if command -v oras >/dev/null 2>&1; then
    oras pull --output "$out_dir" "$ref"
    if [[ ! -s "$out_dir/$expected_filename" ]]; then
      local found
      found=$(find "$out_dir" -maxdepth 3 -type f -name '*.wasm' | head -n 1 || true)
      [[ -n "$found" ]] || { echo "No .wasm payload extracted from $ref" >&2; return 1; }
      cp -f "$found" "$out_dir/$expected_filename"
    fi
  elif command -v skopeo >/dev/null 2>&1; then
    local oci_dir="$out_dir/oci-layout"
    rm -rf -- "$oci_dir"
    skopeo copy "docker://$ref" "oci:${oci_dir}:latest"
    local found
    found=$(python3 - "$oci_dir" "$out_dir/$expected_filename" <<'PY'
import json, os, shutil, sys
oci_dir, dest = sys.argv[1], sys.argv[2]
with open(os.path.join(oci_dir, "index.json"), encoding="utf-8") as f:
    idx = json.load(f)
manifest_digest = idx["manifests"][0]["digest"].split(":", 1)[1]
with open(os.path.join(oci_dir, "blobs", "sha256", manifest_digest), encoding="utf-8") as f:
    manifest = json.load(f)
for layer in manifest.get("layers", []):
    mt = layer.get("mediaType", "")
    digest = layer["digest"].split(":", 1)[1]
    blob = os.path.join(oci_dir, "blobs", "sha256", digest)
    with open(blob, "rb") as bf:
        magic = bf.read(4)
    if magic == b"\x00asm" or "wasm" in mt:
        shutil.copyfile(blob, dest)
        print(dest)
        sys.exit(0)
sys.exit(1)
PY
    )
    [[ -n "$found" && -s "$out_dir/$expected_filename" ]] || {
      echo "Could not locate Wasm layer in GHCR image $ref" >&2
      return 1
    }
  else
    echo "Pulling from GHCR requires 'oras' or 'skopeo' on PATH (or use --oidc-source release)." >&2
    return 1
  fi
}

# Ensure a source tree for the matching OpenID-Connect-WASI-Hub tag is available
# (used for running `oidc-wasm-dev seed` / `oidc-migrate` when no local checkout
# is provided). Sets `OIDC_SOURCE_DIR`.
oidc_hub_ensure_source_dir() {
  local source=$1
  local version=$2
  local app_dir=${3:-}

  if [[ "$source" == local || -n "$app_dir" ]]; then
    [[ -n "$app_dir" && -f "$app_dir/Cargo.toml" ]] || {
      echo "OpenID-Connect-WASI-Hub source directory is incomplete: ${app_dir:-<unset>}" >&2
      return 1
    }
    OIDC_SOURCE_DIR="$app_dir"
    export OIDC_SOURCE_DIR
    return 0
  fi

  local src_cache="$OIDC_HUB_CACHE_ROOT/src/$version"
  local tag_bare="${version#v}"
  local extracted="$src_cache/OpenID-Connect-WASI-Hub-${tag_bare}"
  if [[ ! -f "$extracted/Cargo.toml" ]]; then
    mkdir -p "$src_cache"
    local tarball="$src_cache/source.tar.gz"
    local archive_url="https://github.com/${OIDC_HUB_REPO}/archive/refs/tags/${version}.tar.gz"
    echo "Downloading OpenID-Connect-WASI-Hub $version source archive for migrations/seeding..."
    oidc_hub_download_file "$archive_url" "$tarball"
    tar -xzf "$tarball" -C "$src_cache"
    rm -f -- "$tarball"
  fi
  if [[ ! -f "$extracted/Cargo.toml" ]]; then
    extracted=$(find "$src_cache" -mindepth 1 -maxdepth 2 -name Cargo.toml -printf '%h\n' | head -n 1 || true)
  fi
  [[ -n "$extracted" && -f "$extracted/Cargo.toml" ]] || {
    echo "Failed to unpack OpenID-Connect-WASI-Hub $version source tree under $src_cache" >&2
    return 1
  }
  OIDC_SOURCE_DIR="$extracted"
  export OIDC_SOURCE_DIR
}
