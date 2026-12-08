#!/usr/bin/env bash
# =============================================================================
#  tools/modules_update.sh
#  Cross-Platform Go Workspace & Vue 3 / Node.js Dependency Updater
# =============================================================================
#  Objectives:
#    Keep all six Go modules in this repository and all Vue 3 / Node.js
#    frontend dependencies synchronized to the latest upstream releases without
#    locking patch versions unnecessarily.
#
#  Core Components:
#    - Environment & Configuration (Section 1): Normalizes paths (MSYS2/Cygwin/POSIX),
#      defines minimum Go 1.27 target, topological Go module order, and held JS pkgs.
#    - Helpers & Argument Parser (Sections 2-3): Provides fail-fast error/subshell
#      wrappers (`die`, `require_cmd`, `run_in`) and parses `--all|--go|--js` flags.
#    - Go Module Pipeline (Section 4): Discovers leaf-to-root `go.mod` files, strips
#      pinned patch toolchains, upgrades deps, runs `go work sync`, and audits.
#    - JS / Vue 3 Pipeline (Section 5): Converts static `x.y.z` versions in
#      `package.json` to `^x.y.z` caret ranges, upgrades via `pnpm`, and audits.
#
#  Data Flow:
#    CLI flags -> [Collect & order go.mod tree] -> (dry-run | go edit/get/tidy/verify -> govulncheck)
#              -> [Unpin package.json ^ ranges] -> (dry-run | pnpm up --latest -> install -> audit)
#
#  Use --help for full CLI usage details.
# =============================================================================
set -euo pipefail

# -----------------------------------------------------------------------------
# Section 1: Environment Initialization & Global Constants
# -----------------------------------------------------------------------------
# Resolve script location and repository root cleanly regardless of caller CWD.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
# On Windows MSYS2/Cygwin/Git Bash, convert POSIX mount paths to mixed Windows paths
# (e.g. e:/data/...) so native Windows go.exe/node.exe receive native-compatible paths.
if command -v cygpath &> /dev/null; then
  ROOT_DIR="$(cygpath -m "${ROOT_DIR}")"
fi

# Policy constants governing unpinned Go toolchain and held npm packages.
GO_MIN_VERSION="1.27"
JS_HELD_PACKAGES=("!typescript") # Held until @typescript-eslint supports TS >= 7.0 (<6.1.0 today)

# CLI runtime mode switches populated during Section 3 flag parsing.
RUN_GO="false"
RUN_JS="false"
DRY_RUN="false"
VERIFY="false"

# Topological order (leaf internal libraries first, consumers/root last)
GO_ORDERED_MODULES=(
  "pkg/customization"
  "pkg/tplfunc"
  "pkg/client"
  "cmd/ots-cli"
  "ci/translate"
  "."
)

# -----------------------------------------------------------------------------
# Section 2: Logging, Validation & Subshell Execution Helpers
# -----------------------------------------------------------------------------
# Print an informational status line with a consistent prefix.
log() {
  echo "[modules_update] $*"
}

# Print an error to stderr and terminate with optional numeric exit code (default: 1).
die() {
  local code=1
  if [[ $# -gt 1 && "$1" =~ ^[0-9]+$ ]]; then
    code="$1"
    shift
  fi
  echo "ERROR: $*" >&2
  exit "${code}"
}

# Render canonical CLI help output (single source of truth for usage text).
usage() {
  cat << 'EOF'
tools/modules_update.sh
Cross-platform updater for all Go workspace modules (root + submodules)
and Vue 3 / Node.js frontend dependencies.

Usage:
  bash ./tools/modules_update.sh --all [--dry-run] [--verify]
  bash ./tools/modules_update.sh --go  [--dry-run] [--verify]
  bash ./tools/modules_update.sh --js  [--dry-run] [--verify]

Options:
  --all       Update both Go modules and JS/Vue 3 packages
  --go        Update root Go module and all internal Go submodules
  --js        Update JS/Vue 3 packages via pnpm (using ^ caret ranges)
  --dry-run   Report available updates without modifying lockfiles/manifests
  --verify    Run post-update sanity checks (go vet/test, frontend build/ui tests)
  -h, --help  Show this help message
EOF
}

# Abort execution if a required external CLI binary is missing from PATH.
require_cmd() {
  command -v "$1" &> /dev/null || die 1 "'$1' binary not found in PATH"
}

# Execute a command inside a repository-relative directory within an isolated subshell
# so working-directory changes never leak across sequential module operations.
run_in() {
  local rel="$1"
  shift
  local target="${ROOT_DIR}"
  if [[ "${rel}" != "." ]]; then
    target="${ROOT_DIR}/${rel}"
  fi
  (cd "${target}" && "$@")
}

# -----------------------------------------------------------------------------
# Section 3: CLI Argument Parsing & Mode Validation
# -----------------------------------------------------------------------------
if [[ $# -eq 0 ]]; then
  usage
  exit 2
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      RUN_GO="true"
      RUN_JS="true"
      ;;
    --go)
      RUN_GO="true"
      ;;
    --js)
      RUN_JS="true"
      ;;
    --dry-run)
      DRY_RUN="true"
      ;;
    --verify)
      VERIFY="true"
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    *)
      usage >&2
      die 2 "Unknown option: $1"
      ;;
  esac
  shift
done

if [[ "${RUN_GO}" != "true" && "${RUN_JS}" != "true" ]]; then
  die 2 "Specify at least one mode: --all, --go, or --js"
fi

# -----------------------------------------------------------------------------
# Section 4: Go Module Discovery & Upgrade Workflow
# -----------------------------------------------------------------------------
# Emit repository-relative directories containing a `go.mod`, honoring topological
# priority first and appending any newly added modules while avoiding duplicates.
collect_go_modules() {
  local seen="|"
  local rel mod

  for rel in "${GO_ORDERED_MODULES[@]}"; do
    if [[ -f "${ROOT_DIR}/${rel}/go.mod" && "${seen}" != *"|${rel}|"* ]]; then
      seen="${seen}${rel}|"
      printf '%s\n' "${rel}"
    fi
  done

  # Run `find` from ROOT_DIR so paths stay relative and drive-letter casing on
  # Windows never breaks string normalization.
  while IFS= read -r mod; do
    mod="${mod%$'\r'}" # Strip Windows CR when running under MSYS2/Cygwin find
    rel="$(dirname "${mod}")"
    rel="${rel#./}"
    [[ -z "${rel}" ]] && rel="."
    if [[ "${seen}" != *"|${rel}|"* ]]; then
      seen="${seen}${rel}|"
      printf '%s\n' "${rel}"
    fi
  done < <(cd "${ROOT_DIR}" && find . -name "go.mod" -not -path "*/vendor/*" -not -path "*/node_modules/*" | sort)
}

# Upgrade Go modules to latest upstream compatible versions, normalize `go 1.27`
# without a patch-level `toolchain` pin, sync `go.work`, and optionally test/audit.
update_go_modules() {
  require_cmd go
  log "Go toolchain: $(go version)"

  # Populate array with a POSIX while-read loop (Bash 3.2+ safe, avoids `mapfile`).
  local modules=()
  local rel out
  while IFS= read -r rel; do
    [[ -n "${rel}" ]] && modules+=("${rel}")
  done < <(collect_go_modules)

  # Dry-run: inspect upgradable modules without touching go.mod or go.sum.
  if [[ "${DRY_RUN}" == "true" ]]; then
    for rel in "${modules[@]}"; do
      log "[dry-run] Checking Go module updates in ${rel}..."
      if out="$(run_in "${rel}" go list -u -m all 2>&1)"; then
        printf '%s\n' "${out}" | grep '\[' || echo "  (all modules up to date)"
      else
        echo "  WARN: go list failed in ${rel}:" >&2
        printf '  %s\n' "${out}" >&2
      fi
    done
    return 0
  fi

  # Live update: align language directive, pull latest deps, clean graph, verify hashes.
  for rel in "${modules[@]}"; do
    log "Updating Go module: ${rel} (go ${GO_MIN_VERSION}, unpinned toolchain)"
    run_in "${rel}" go mod edit -go="${GO_MIN_VERSION}" -toolchain=none
    run_in "${rel}" go get -u -t ./...
    run_in "${rel}" go mod tidy
    run_in "${rel}" go mod verify
  done

  # Synchronize multi-module Go workspace graph when go.work is present.
  if [[ -f "${ROOT_DIR}/go.work" ]]; then
    log "Syncing go.work workspace..."
    run_in "." go work sync
  fi

  # Optional post-update build & test verification across every module.
  if [[ "${VERIFY}" == "true" ]]; then
    for rel in "${modules[@]}"; do
      log "Verifying Go module build/tests: ${rel}"
      run_in "${rel}" go vet ./...
      run_in "${rel}" go test ./...
    done
  fi

  # Run vulnerability scan across every module if govulncheck is installed (non-fatal warnings).
  if command -v govulncheck &> /dev/null; then
    for rel in "${modules[@]}"; do
      log "Running govulncheck in module: ${rel}..."
      if ! run_in "${rel}" govulncheck ./...; then
        log "WARN: govulncheck reported findings in ${rel}"
      fi
    done
  fi
}

# -----------------------------------------------------------------------------
# Section 5: Vue 3 & Node.js Dependency Upgrade Workflow
# -----------------------------------------------------------------------------
# Convert stable exact pins (x.y.z) in dependencies/devDependencies to ^x.y.z
# so pnpm up --latest tracks newer minor/patch versions, leaving prereleases,
# packageManager, and JS_HELD_PACKAGES untouched.
unpin_package_json_ranges() {
  node - "${ROOT_DIR}/package.json" "${JS_HELD_PACKAGES[*]}" << 'EOF'
const fs = require("fs");
const [pkgPath, heldRaw] = process.argv.slice(2);
const held = new Set(heldRaw.split(/\s+/).filter(Boolean).map((p) => p.replace(/^!/, "")));
const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
let changed = false;

for (const section of ["dependencies", "devDependencies"]) {
  const deps = pkg[section];
  if (!deps) continue;
  for (const [name, ver] of Object.entries(deps)) {
    if (held.has(name)) continue;
    // Match strictly stable x.y.z pins so prereleases or workspace/tilde specs are left intact.
    if (typeof ver === "string" && /^\d+\.\d+\.\d+$/.test(ver)) {
      deps[name] = `^${ver}`;
      changed = true;
    }
  }
}

if (changed) {
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, "\t") + "\n", "utf8");
}
EOF
}

# Upgrade Vue 3 & frontend packages via pnpm (`pnpm-lock.yaml` remains source of truth).
update_js_packages() {
  require_cmd pnpm
  require_cmd node
  log "Node: $(node -v) | pnpm: $(pnpm -v)"

  if [[ "${DRY_RUN}" == "true" ]]; then
    log "[dry-run] Checking outdated JS/Vue 3 packages..."
    run_in "." pnpm outdated || true
    return 0
  fi

  # Unpin exact versions once upfront so pnpm writes caret ranges cleanly on upgrade.
  unpin_package_json_ranges
  log "Upgrading JS/Vue 3 dependencies to latest (held: ${JS_HELD_PACKAGES[*]})..."
  run_in "." pnpm up --latest "${JS_HELD_PACKAGES[@]}"
  run_in "." pnpm audit --fix || true
  run_in "." pnpm install --no-frozen-lockfile

  # Optional bundle compilation & Vitest verification after dependency upgrades.
  if [[ "${VERIFY}" == "true" ]]; then
    log "Rebuilding frontend bundle and running UI unit tests..."
    run_in "." pnpm node ci/build.mjs
    run_in "." pnpm test:ui
  fi

  log "Running pnpm security audit..."
  if ! run_in "." pnpm audit --prod; then
    log "WARN: pnpm audit reported advisories"
  fi
}

# -----------------------------------------------------------------------------
# Section 6: Pipeline Execution Entrypoint
# -----------------------------------------------------------------------------
if [[ "${RUN_GO}" == "true" ]]; then
  update_go_modules
fi

if [[ "${RUN_JS}" == "true" ]]; then
  update_js_packages
fi

log "Done. Review changes with: git status -s && git diff --stat"
