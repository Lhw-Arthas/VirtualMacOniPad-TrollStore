# Embedded USBMux sources

The standalone Install/install-usbmuxd executable contains a subset of
[Henge](https://github.com/Leviidev/Henge/tree/86c81d05745541f23ee6d1bc8c253d2c689aa5ba/third_party)
at 86c81d05745541f23ee6d1bc8c253d2c689aa5ba. The original project revisions
are recorded in each UPSTREAM_COMMIT file.

| Source | Revision | License files |
| --- | --- | --- |
| usbmuxd | 3ded00c9985a5108cfc7591a309f9a23d57a8cba | usbmuxd/COPYING.GPLv2 and COPYING.GPLv3 |
| libplist | fe3dc34dc3484006e12b403f7ceb06f0ad40b6f4 | libplist/COPYING and COPYING.LESSER, libcnary/COPYING |
| libimobiledevice-glue | 10ddafa16458a012bcbd3e83a6ab36a032dc84d8 | libimobiledevice-glue/COPYING |

The individual copyright and license notices remain in each source. The
usbmuxd utilities also reference LGPL 2.1, included with libplist. Keep the
license files and provide the corresponding source, including the adapter,
build settings and local modifications, with distributions of the helper.

The local changes dated 2026-12-31 are confined to three imported files.

- usbmuxd-proto.h removes the upstream global socket and TCP defaults.
- client.c accepts binary and XML plist requests, checks binary connect length
  and BUID allocation, and handles client teardown during a command or connect.
- device.c checks incoming header length, uses the negotiated control header
  size, releases a rejected device's packet buffer and skips empty header copies.

The VMM adapter, local configuration backend and foreground entry point live
in VirtualMac/vz/install/mux. They replace upstream hardware discovery,
system configuration, preflight and daemon management. The USB MTU is Henge's
16 KiB. The cnary demo executable is excluded.

sources.json records SHA-256 after LF normalization. A single digest covers
an unchanged file. Modified files have both Henge and local digests. Run
`python3 VirtualMac/scripts/restore-deps.py --check` offline. Adding
`--henge PATH_TO_CHECKOUT` verifies every upstream input too. The manual or
reusable restore-deps.yml workflow performs the sparse checkout in build/henge.
The Xcode target always uses the verified local copies.
