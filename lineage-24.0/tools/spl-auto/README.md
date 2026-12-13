# spl-auto: unattended security-patch builds for LineageOS 24.0 and 21.0 (SM-T510)

Owner decision 2026-12-05: when LineageOS publishes a new Android security patch level (SPL),
the build server syncs, builds, checks, release-signs **and publishes** the update by itself.
Everything runs on the build server as user `builder`, started daily by a systemd timer.

## Flow

`spl-watch.sh` (timer `spl-watch.timer`, daily) for each port:

1. reads the upstream SPL (`vendor/lineage` cp2a flag for 24.0, `build/release` ap2a.scl for 21.0)
   and the local one; nothing happens unless upstream is newer and that level was not attempted;
2. refuses to start while another build runs or with less than 100 GB free;
3. runs the port pipeline; every step has its own label, log and exit file and stops the chain;
4. if `publish.enabled` exists in the automation directory, publishes with `spl-publish.sh`;
5. before each run, `spl-prune.py` keeps the two newest automatic builds of each port complete and
   deletes only large regenerable binaries (target-files, OTA zips, images, extracted trees, copies of
   published assets) from older automatic builds; reports, logs, hashes and patches stay, and nothing
   from before the automation is touched (log `state/prune.jsonl`);
6. writes `state/notifications.log` and calls `notify.sh LEVEL TITLE` with the body on stdin.

## Notifications

`notify.sh` sends a push message through [ntfy](https://ntfy.sh) to the topic in `ntfy.topic`
(server only, mode 0600, never committed; an optional `ntfy.server` overrides `https://ntfy.sh`).
Without `ntfy.topic` nothing is sent. Messages: a new security patch found (low priority), a build
published or release-signed (default), and any stop or failure (high priority). Days with no new
patch send nothing. `spl-watch-failed.sh` runs as `ExecStopPost` of `spl-watch.service` and reports
failures of the service itself (crash, kill, timeout) that the scripts could not report. Bodies are
short status text and log tails; the full logs stay on the server.

A level that failed is never retried automatically: the state keeps `attempted_spl`; a person
reviews the logs, fixes the cause and re-runs the pipeline (steps that already passed are reused).

### LineageOS 24.0 (`los24-pipeline.sh`)

Generalises the reviewed build 54 (sync) and build 60 (build/checks) chains:
fetch only (`repo sync -n`), dry-run of every parent-snapshot patch on the fetched revisions
(all must apply cleanly), reverse patches -> local checkout -> re-apply unchanged patches ->
new snapshot `port-YYYYMMDD-N` (any failure restores the parent snapshot and audits it), carry
the kernel/vendor/dtbo selection over unchanged, full product build with host tests, the full
product check list of build 60 (file set must equal the previous build; SELinux strict report,
vendor policy and all assertions unchanged), VINTF, guarded test OTA, OTA container/block checks
and candidate summary, then `run-release-ota24.sh` (owner keys stay in
`/srv/android/keys/lineage-24.0-gta3xlwifi`). Publishing: GitHub release (not marked latest) plus
the Updater index on branch `ota` of `oddhap/android_build_samsung_gta3xlwifi`, as builds 54–58.

### LineageOS 21.0 (`los21-pipeline.sh`)

Generalises the 2026-11-12 source refresh and the issue #6 build/sign chain: preflight (tree
equals the pinned patches byte for byte), save every project HEAD and local delta, refresh only
the official LineageOS refs (stops on any change to pinned AOSP refs or the project list), export
the patches again (the changed lines must be identical; hunk offsets may move), full build, file
set equal to the current release, release signing with the LineageOS 21 keys and all release
checks (13 offline checks, vendor policy/VINTF, GApps capacity, fixes, e2fsck, recovery helper,
Updater metadata). A failed refresh restores the saved tree; a failed signing restores the
previous release directory. Publishing (`los21-publish.py`): commits pinned manifest, patches,
reports and these tools to the integration repository, updates the download repository, tags
both, creates the release in `oddhap/lineageos21_gta3xlwifi` with every asset verified and adds
it to the Updater index.

## Source upload for LineageOS 24.0 (`source-sync24.py`)

Owner decision 2026-12-13: source changes are uploaded automatically. The `builder` crontab runs
`source-sync24.py --push` every 15 minutes. When `los24-base.json` names a published release whose
package hash is in the public Updater index, it uploads the sources of exactly that release, for
automatic and manual publications alike:

- the kernel source of the shipped Image to `android_kernel_samsung_gta3xlwifi` (`lineage-24.0`);
- the locked device tree plus its patch to `android_device_samsung_gta3xlwifi` (`lineage-24.0-arm64`);
- the pinned manifest, all project patches, `kernel.config` and `RELEASE.json` to
  `lineage-24.0/source/` on this branch.

Everything is checked against the build's recorded hashes before the first push. Pushes are
fast-forward only. It stops, and notifies once per problem, on a hash mismatch, a branch head it
does not know, large files, key-like file names or text that looks private. The
owner's own private values are listed in `private-literals.txt` (server only, mode 0600, never
committed); without that list nothing is uploaded. Unpublished and
withdrawn builds, vendor blobs, build tools, logs and keys are never uploaded. Without `--push` it
is a dry run. LineageOS 21.0 sources are already committed by `los21-publish.py`.

## Files on the server

    /srv/android/automation/spl/            these scripts
    /srv/android/automation/spl/state/      los24-base.json, los21-base.json, los24.json, los21.json,
                                            *-pipeline.log, *-publish.log, notifications.log
    /srv/android/automation/spl/publish.enabled   present = publish automatically
    /srv/android/automation/spl/state/source-sync24.{json,log}   last synced release and branch heads
    /srv/android/automation/source-sync/    bare clones used by source-sync24.py
    /etc/systemd/system/spl-watch.{service,timer}

Manual use: `spl-watch.sh --check-only`, `spl-publish.sh los24|los21 --dry-run`.

Never done here: SELinux or neverallow changes, device operations, copying or printing keys.
