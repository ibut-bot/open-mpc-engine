#!/bin/sh
# Builds Charon and Aeneas from source, at the commits named below.
#
#   tools/aeneas/build-from-source.sh <work directory>
#
# STATUS: written, NOT YET RUN. The translation in this repository was made with
# the official release programs instead (docs/phase6-report.md, section 3). This
# script is for whoever prefers to build the two tools from their source.
# It follows the build instructions in the two projects' READMEs.
#
# Needs: git, rustup, opam (macOS: `brew install opam`). Expect 20 to 40 minutes
# the first time: it compiles OCaml and builds against the Rust compiler's own
# libraries. Nothing is installed outside <work directory>, ~/.opam and ~/.rustup.
set -eu

WORK="${1:?usage: build-from-source.sh <work directory>}"
AENEAS_COMMIT=0a8562fa5bf989a4ecfd7d89af51f6b70509142b
CHARON_COMMIT=3f69bd9f4c823f77943875ae377a43b7e2c3117a
SWITCH=ome-aeneas
OCAML=5.3.0

mkdir -p "$WORK"
cd "$WORK"

[ -d aeneas ] || git clone https://github.com/AeneasVerif/aeneas.git
git -C aeneas checkout --quiet "$AENEAS_COMMIT"
[ -d aeneas/charon ] || git clone https://github.com/AeneasVerif/charon.git aeneas/charon
git -C aeneas/charon checkout --quiet "$CHARON_COMMIT"
git -C aeneas/charon submodule update --init --recursive

echo "== Charon (Rust)"
# The rust-toolchain file in the Charon repository selects the nightly it is written against.
(cd aeneas/charon/charon && cargo build --release)
mkdir -p aeneas/charon/bin
cp -f aeneas/charon/charon/target/release/charon aeneas/charon/charon/target/release/charon-driver aeneas/charon/bin/

echo "== OCaml"
[ -d "$HOME/.opam" ] || opam init --bare --no-setup -y
opam switch list --short | grep -qx "$SWITCH" || opam switch create "$SWITCH" "$OCAML" -y
eval "$(opam env --switch="$SWITCH" --set-switch)"
opam install -y --deps-only ./aeneas/charon/name_matcher_parser.opam ./aeneas/charon/charon.opam ./aeneas/src/aeneas.opam

echo "== Aeneas (OCaml)"
(cd aeneas/charon && make build-charon-ml)
(cd aeneas/src && dune build)
mkdir -p aeneas/bin
cp -f aeneas/src/_build/default/main.exe aeneas/bin/aeneas

echo "== done"
aeneas/charon/bin/charon version
ls -la aeneas/bin/aeneas
