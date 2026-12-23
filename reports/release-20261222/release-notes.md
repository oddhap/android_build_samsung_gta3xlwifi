LineageOS 21 / Android 14, **ARM64**, for **SM-T510 / gta3xlwifi**.

- **Fixed: Wi-Fi Direct** ([issue 7](https://github.com/oddhap/android_build_samsung_gta3xlwifi/issues/7)): the tablet restarted its system process when a client joined a Wi-Fi Direct group it had created, for example a phone starting wireless Android Auto. Confirmed fixed on a tablet by the reporter, including a second session and normal Wi-Fi afterwards.
- Sources synced with the official LineageOS 21 branches (17 projects updated); one root certificate removed by LineageOS (emSign Root CA - G1). Security patch level 2026-12-01, unchanged. No device, kernel, vendor or TWRP changes.
- Release-signed and passed the same offline checks as the earlier releases. This is the same ROM file as the test build `lineage-21.0-arm64-20261222-test1`; if you already installed that one, there is nothing to update.

On a 27 November 2026 or newer build, this update is offered in the Updater. Older builds: install it once manually (see **INSTALL.md**). Verify **SHA256SUMS**. TWRP and rollback files are unchanged from the previous release.
