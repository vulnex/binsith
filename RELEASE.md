# Release procedure

Version **0.5.0** introduced native folder scanning. Historical 0.4.2-rc.1,
0.4.2 and 0.5.0 native archives and checksums were withdrawn on 2026-09-30
because they embedded identifying build paths. Keep those originals private;
do not re-upload them. The v0.5.0 archives have since been rebuilt from the
unchanged tagged source with build-path remapping and new checksums. Versions
0.4.2-rc.1 and 0.4.2 remain source-only.
Publish replacement binaries only after their final committed inputs and
packages pass the gates below, with accurate source and version identity.
The supported role remains static triage with analyst review. See CHANGELOG.md
for consumer-visible behavior changes.

## 0.6.0 qualification

The release source is **0.6.0**, following the published **0.6.0-rc.1** prerelease.
It includes folder include/exclude rules,
depth/size limits, and completed-batch indicator export and summary rankings.
The version bump alone does not qualify or publish native archives. Promote
v0.6.0 only after final-commit runtime, sanitizer and package checks pass.
Do not relabel or reuse the RC archives.

Before promotion, run all local checks below and the hosted runtime, sanitizer
and packaging jobs on the final committed candidate. Exercise completed-batch
export with the released v0.5.0 fixture and duplicate-heavy, high-cardinality and
large-finding synthetic workloads on each supported native platform. Record peak
RSS and deterministic output checks; unavailable memory counters are inconclusive.
The hosted runtime matrix runs 1,000 duplicate-heavy entries, 5,000 high-cardinality
entries and 100 large-finding entries (1,000 repeated details), each twice. It
requires deterministic output and a measured RSS gate pass. These are bounded
qualification cases, not a throughput guarantee. Run extended sanitizer campaigns
separately from the short CI smoke tests.

Selection manifests use version 2 with `selection_v1`; ordinary folder manifests
remain version 1. Preserve the released v0.5.0 compatibility fixture unchanged.
Single-file and journal/report schema versions are unchanged. Batch export rejects
incomplete batches and does not implement automatic scan resume.

The storage, interruption and unsigned-package limitations below still apply.
Do not infer v0.6 qualification from the historical v0.5 results. Candidate and
final releases must each use their own exact version, committed source identity,
checksums and successful post-merge package run.

## 0.5.0 scope and qualification

Versioned candidate `5f16ff0` passed all six hosted runtime, sanitizer and package
jobs, with verified native archives for all three platforms. Final release
wording is committed separately; packages must embed that final commit and pass
the same checks before publication. Do not relabel older archives.

Retain these limitations in the release notes:

- Physical FAT32 performance is unqualified. The tested USB encountered substantial
  metadata latency and many-file timeouts. Prefer local APFS output and scratch.
- Direct output on the tested macOS SMB mount is unsupported because safe atomic
  no-replace publication is unavailable. Use local output or server-side scanning.
- A second interrupt may wait for kernel-blocked filesystem I/O; immediate process
  disappearance is not guaranteed. Completed reports remain useful, but interruption
  can leave an incomplete batch and a stale output claim.
- Packages are unsigned; checksums detect corruption, not publisher authenticity.

The release retains this limited storage scope; incomplete physical-storage
measurements are not passing results.

## Local verification

From a clean committed checkout:

```sh
cargo fmt --check
cargo fmt --manifest-path fuzz/Cargo.toml --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo test --release --locked
cargo build --release --locked
python3 tools/check_fuzz_alignment.py
python3 tools/check_export_compatibility.py
python3 tools/quality_checks.py --cases 64 --mib 1 --runs 2 --output target/quality-rc.json
```

Run the bounded AddressSanitizer campaign documented in fuzz/README.md using only
curated synthetic seeds. Never run malware samples as executables, scripts, or
loaded libraries. Static corpus evaluation is separate and remains local.

The export check compares JSON with CSV parsed by Python's standard libraries,
including quoted Unicode values, empty exports, validation filters, and limited
analysis. It does not replace testing your downstream application's importer.

## Folder-scanning candidate checks

After building the candidate, run the POSIX documentation examples on macOS/Linux:

```sh
python3 tools/check_folder_examples.py --output target/folder-examples.json
python3 tools/check_folder_filesystems.py --output target/folder-filesystems.json
python3 tools/check_folder_progress.py --binary target/debug/binsith
python3 tools/check_folder_progress.py --binary target/release/binsith
python3 -m unittest discover -s tools -p 'test_folder*.py'
```

Evidence paths must be new. Run the prepared Windows-specific filesystem and
console checks in a native Windows environment before qualifying that platform.
A cross-compile is insufficient. Retain build/source identity and log hashes for
each platform; the final candidate must include the tested scanner source.

Keep the folder performance thresholds frozen. Retain the warm and controlled
write-latency matrices, and test physical-storage performance on an appropriate
data volume using synthetic input and a dedicated writable test directory. Synthetic sleeps do not close physical-storage coverage.
Do not promote an inconclusive noisy case as a pass; preserve original and repeated
observations. If physical coverage cannot be completed, explicitly accept and
document that release scope before promotion. Hosted Windows checks pass on the versioned candidate; rerun them on the final
release commit.

Development notes, raw logs and qualification evidence are private local material.
Keep them outside Git and release/source packages. Publish only reviewed summaries;
local evidence is not a substitute for final-commit CI and package verification.

## Package

```sh
python3 tools/build_release.py
python3 tools/package_release.py
```

The release build remaps local home, Cargo, toolchain and checkout paths before
compilation. Ordinary Cargo release builds can embed usernames in panic locations.
The packager rejects identifying paths in UTF-8/UTF-16 content and archive owner
metadata before writing checksums. Existing archives can be checked without
extracting or executing them using `python3 tools/check_package_privacy.py ARCHIVE`.
This targeted gate does not prove absence of every kind of PII: review documents,
intentional copyright attribution and image metadata before publication. Previously
published binaries need rebuilding; changing the packager does not sanitize them.

The packager supports native macOS ARM64 (`aarch64-apple-darwin`), Linux x86-64
(`x86_64-unknown-linux-gnu`), and Windows x86-64 (`x86_64-pc-windows-msvc`).
Windows packages use ZIP; macOS and Linux packages use tar.gz. Each package is
read back and its extracted binary is smoke-tested before checksums are written.
macOS/Linux packages also execute the folder examples from the archived README
against the extracted binary. Their build and content hashes and check results
are saved as `dist/folder-examples-<target>.json` locally. Raw qualification
reports can contain machine paths and are not uploaded as CI artifacts.

The `Release packages` workflow builds macOS ARM64, Linux and Windows artifacts from the
immutable workflow commit (`github.sha`), using the packaging script from that
same commit. For a historical rebuild, dispatch the current workflow with
`source_commit` set to the full commit SHA resolved from the release tag. It
verifies the checkout identity and applies the current privacy-safe build and
packaging tools externally, without changing the tagged source or tag. The
embedded revision and source fingerprint must match that historical source.
It uploads CI artifacts only; publishing
them to GitHub Releases is a separate step. Linux is built on Ubuntu 22.04.
For publication, use the successful post-merge run whose commit matches the
release tag; PR runs package their temporary merge commit and must not be published.

The packager requires a clean checkout and a binary whose reported version,
revision, and source fingerprint match it. It includes only the trusted binary,
README.md, CHANGELOG.md, RELEASE.md, LICENSE, the selected README logo, and generated
BUILD-INFO.json. Alternative branding concepts are excluded. It validates
archive membership and binary digest before producing SHA256SUMS in `dist/`.
No recursive workspace archive is used. Local `devnotes/`, `evaluations/`, and `private-packages/` content
must never be committed, uploaded, or added to release/source packages or issues.

The archive is unsigned. SHA256SUMS detects corruption but is not proof of
publisher authenticity. This procedure does not claim reproducible compilation.

## Promotion gates

1. Run the configured Linux, macOS, and Windows CI matrix on the final candidate
   commit, including strict Clippy, debug/release tests, release builds and the
   folder-specific filesystem/console checks. Close or explicitly accept any
   remaining platform/storage scope limitations before qualification.
2. Pass the Linux sanitizer fuzz job and bounded stress job on that commit.
3. Exercise downstream JSON/CSV consumers when an application is in scope.
   For 0.4.2, the project owner confirmed no downstream application is in scope;
   application-specific testing is not applicable. Standard-parser checks remain
   required. Future integrations must qualify their importers. Additive fields
   retain schema version 1, but stricter validation can alter filtered results and
   match exit codes. Review omissions when analysis or export is limited.
4. Accept the documented evidence/context overhead, or benchmark representative
   workloads before establishing an operational latency requirement.
5. Build and checksum artifacts for each platform being distributed, then publish
   the candidate with its release notes. Do not describe untested platforms as
   verified or promote to a final version before the above gates pass.

A Git remote is required to run hosted CI and publish a release. Local successful
checks do not substitute for the other operating systems.
