#!/bin/bash
# Builds stand artifacts on Debian 13, not the Debian 12 release baseline.
# These binaries validate Debian 13 only; use release CI for portable packages.
# Never run it as root and never cross-build from Windows: the stand accepts only
# an x86-64 ELF made here, together with provenance.json describing the build.
#
#   tools/vm/linux/build-artifacts.sh [--l3 | --l4 | --proxy | --deb PREVIOUS_DEB | --reboot-smoke] OUTPUT_DIR
#
# Without an option: the L2 artifacts (transport fixture and unit test binaries). With
# --l3: the release helper and CLI that the L3 matrix installs as the real service.
# --l4: the same programs as --l3, recorded as the build of the L4 job (the job that reboots the guest twice).
# --proxy: the same, and the tool that changes the desktop's proxy as the GUI does.
# With --deb: the package of this commit, beside the published PREVIOUS_DEB to upgrade
# from, which must be the one tools/vm/matrix/src/artifacts.py pins; it needs what
# installer/linux/build-deb.sh needs. With --reboot-smoke: no program at all, only the
# record of the build (provenance.json) for the job that reboots the guest once.
# OUTPUT_DIR must not exist yet. Needs Rust 1.99.1 (the project toolchain) and a C linker.
# CARGO_TARGET_DIR may point at a Linux filesystem directory to keep the build fast.

set -eu
export LC_ALL=C

stage=l2
previous=
if [ "${1-}" = --l3 ]; then
    stage=l3
    shift
elif [ "${1-}" = --l4 ]; then
    stage=l4
    shift
elif [ "${1-}" = --proxy ]; then
    stage=proxy
    shift
elif [ "${1-}" = --deb ]; then
    stage=l5
    previous=${2-}
    [ $# -eq 3 ] || { echo "usage: build-artifacts.sh --deb PREVIOUS_DEB OUTPUT_DIR" >&2; exit 64; }
    [ -f "$previous" ] || { echo "build-artifacts.sh: the previous package is missing" >&2; exit 1; }
    previous=$(readlink -f -- "$previous")
    shift 2
elif [ "${1-}" = --reboot-smoke ]; then
    stage=reboot-smoke
    shift
fi
out=${1-}
[ -n "$out" ] || { echo "usage: build-artifacts.sh [--l3 | --l4 | --proxy | --deb PREVIOUS_DEB | --reboot-smoke] OUTPUT_DIR" >&2; exit 64; }
[ "$(id -u)" -ne 0 ] || { echo "build-artifacts.sh: do not build as root" >&2; exit 1; }
if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
    echo "build-artifacts.sh: needs an x86_64 Linux host" >&2
    exit 1
fi
[ ! -e "$out" ] || { echo "build-artifacts.sh: $out already exists" >&2; exit 1; }

repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd -P)
cd -- "$repo"
# shellcheck source=/dev/null
. /etc/os-release
if [ "$ID" != debian ] || [ "$VERSION_ID" != 13 ]; then
    echo 'build-artifacts.sh: the stand requires Debian 13; release builds use Debian 12' >&2
    exit 1
fi

if sha=$(git rev-parse HEAD 2>/dev/null) && [[ $sha =~ ^[0-9a-f]{40}$ ]]; then
    if [ -n "$(git status --porcelain=v1 -uall --no-renames)" ]; then dirty=true; else dirty=false; fi
    # Same bytes the host hashes: raw status, a separator line, then the binary diff.
    # Untracked files count by name only; their content is not part of the digest.
    digest=$( { git status --porcelain=v1 -uall --no-renames; printf '\n--\n'; git diff HEAD --binary --no-ext-diff; } | sha256sum | cut -d' ' -f1)
else
    sha=unknown dirty=unknown digest=unknown
fi

hash_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# provenance NAME...: provenance.json for these files of OUTPUT_DIR.
provenance() {
    local name last=${!#}
    printf '{\n  "schema": 1,\n  "stage": "%s",\n  "target": "x86_64-unknown-linux-gnu",\n' "$stage"
    printf '  "source_sha": "%s",\n  "source_dirty": %s,\n  "source_dirty_digest": "%s",\n' "$sha" "$dirty" "$digest"
    printf '  "toolchain": {"rustc": "%s", "cargo": "%s"},\n' \
        "$(rustc +1.99.1 --version | tr -d '"')" "$(cargo +1.99.1 --version | tr -d '"')"
    printf '  "built_on": {"os": "%s", "kernel": "%s", "arch": "%s"},\n' \
        "$(printf '%s' "${PRETTY_NAME-unknown}" | tr -d '"')" "$(uname -r | tr -d '"')" "$(uname -m)"
    printf '  "artifacts": {\n'
    for name in "$@"; do
        printf '    "%s": {"sha256": "%s"}' "$name" "$(hash_of "$out/$name")"
        if [ "$name" = "$last" ]; then printf '\n'; else printf ',\n'; fi
    done
    printf '  }\n}\n'
}

target_dir=$(cargo +1.99.1 metadata --locked --format-version 1 --no-deps | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')

if [ "$stage" = reboot-smoke ]; then
    mkdir -p -- "$out"
    provenance >"$out/provenance.json"
elif [ "$stage" = l5 ]; then
    # build_deb DESTINATION ARGS...: one package, under the name the stand expects.
    build_deb() {
        local destination=$1 built
        shift
        built=$(bash installer/linux/build-deb.sh --stand-debian13 "$@" | sed -n 's/^Package: //p')
        if [ -z "$built" ] || [ ! -f "$built" ]; then
            echo "build-artifacts.sh: the package was not built" >&2
            exit 1
        fi
        install -m 0644 -- "$built" "$out/$destination"
    }
    read -r previous_version previous_sha256 <<<"$(python3 -B -c \
        'from tools.vm.matrix.artifacts import PREVIOUS_DEB_SHA256, PREVIOUS_VERSION; print(PREVIOUS_VERSION, PREVIOUS_DEB_SHA256)')"
    if [ -z "$previous_sha256" ] || [ "$(hash_of "$previous")" != "$previous_sha256" ]; then
        echo "build-artifacts.sh: $previous is not the published package of $previous_version" >&2
        exit 1
    fi
    # Until the version is raised the commit has the number of the published release.
    version=()
    if grep -qxF "version = \"$previous_version\"" Cargo.toml; then version=(--package-version "$previous_version+stand"); fi
    mkdir -p -- "$out"
    install -m 0644 -- "$previous" "$out/rosetun-old.deb"
    build_deb rosetun-new.deb "${version[@]}"
    provenance rosetun-old.deb rosetun-new.deb >"$out/provenance.json"
elif [ "$stage" = proxy ]; then
    cargo +1.99.1 build -q --locked --release -p rosetun-helper -p rosetun-cli
    cargo +1.99.1 build -q --locked --release -p rosetun-shell --example desktop_proxy
    for name in rosetun-helper rosetun examples/desktop_proxy; do
        [ -f "$target_dir/release/$name" ] || { echo "build-artifacts.sh: a build product was not found" >&2; exit 1; }
    done
    mkdir -p -- "$out"
    install -m 0755 -- "$target_dir/release/rosetun-helper" "$out/rosetun-helper"
    install -m 0755 -- "$target_dir/release/rosetun" "$out/rosetun"
    install -m 0755 -- "$target_dir/release/examples/desktop_proxy" "$out/desktop_proxy"
    provenance rosetun-helper rosetun desktop_proxy >"$out/provenance.json"
elif [ "$stage" = l3 ] || [ "$stage" = l4 ]; then
    cargo +1.99.1 build -q --locked --release -p rosetun-helper -p rosetun-cli
    for name in rosetun-helper rosetun; do
        [ -f "$target_dir/release/$name" ] || { echo "build-artifacts.sh: a build product was not found" >&2; exit 1; }
    done
    mkdir -p -- "$out"
    install -m 0755 -- "$target_dir/release/rosetun-helper" "$out/rosetun-helper"
    install -m 0755 -- "$target_dir/release/rosetun" "$out/rosetun"
    provenance rosetun-helper rosetun >"$out/provenance.json"
else
    json=$(mktemp)
    trap 'rm -f -- "$json"' EXIT
    cargo +1.99.1 build -q --locked -p rosetun-ipc --example l2_transport_fixture
    cargo +1.99.1 test -q --locked --no-run --message-format=json -p rosetun-ipc -p rosetun-helper >"$json"

    # target.test also appears on ordinary binaries; only profile.test selects
    # the test harness. Verify its scenario names before creating the payload.
    fixture=$target_dir/debug/examples/l2_transport_fixture
    ipc_tests=$(python3 tools/vm/linux/l2_test_artifacts.py "$json" lib rosetun_ipc \
        tools/vm/linux/scenarios.tsv unit_ipc)
    helper_tests=$(python3 tools/vm/linux/l2_test_artifacts.py "$json" bin rosetun-helper \
        tools/vm/linux/scenarios.tsv unit_helper)
    for file in "$fixture" "$ipc_tests" "$helper_tests"; do
        if [ -z "$file" ] || [ ! -f "$file" ]; then
            echo "build-artifacts.sh: a build product was not found" >&2
            exit 1
        fi
    done

    mkdir -p -- "$out"
    install -m 0755 -- "$fixture" "$out/l2_transport_fixture"
    install -m 0755 -- "$helper_tests" "$out/rosetun_helper_tests"
    install -m 0755 -- "$ipc_tests" "$out/rosetun_ipc_tests"
    provenance l2_transport_fixture rosetun_helper_tests rosetun_ipc_tests >"$out/provenance.json"
fi
chmod 0644 "$out/provenance.json"

echo "artifacts written to $out"
echo "source: $sha dirty=$dirty"
