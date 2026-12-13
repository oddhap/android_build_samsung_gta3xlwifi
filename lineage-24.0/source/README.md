# Sources of the current LineageOS 24.0 release (SM-T510)

Written automatically by `lineage-24.0/tools/spl-auto/source-sync24.py` after each published
release. Do not edit by hand; the Git history of this directory holds the earlier releases.

- `RELEASE.json`: release file, hashes and the matching kernel and device commits
- `port-manifest.xml`: `repo` manifest with every project pinned to the revision that was built
- `patches/`: the port's changes, one patch per project; `source-lock.json` maps each patch to
  its project, base revision and SHA-256
- `kernel.config`: exact configuration of the shipped kernel

The manifest pins the device repository to its base revision, and the device patch is included
here. The `lineage-24.0-arm64` device branch contains the same result with that patch applied.
Build the kernel from the commit in `RELEASE.json`, not from the base revision in the manifest.
Proprietary vendor files and the signing keys are not included.
