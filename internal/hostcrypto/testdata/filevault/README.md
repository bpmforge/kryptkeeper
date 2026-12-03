# FileVault fixtures (W44-05)

`applesilicon-fv-off` is real output from an Apple silicon Mac (macOS 27,
2026-12-02): `fdesetup status`, `diskutil apfs list -plist`, and
`diskutil info -plist` for each volume the reader asks about, plus one for
`/` (`info-root.plist`). Disk names were replaced with generic ones
("External Disk"); the info documents keep only the keys the reader uses.
Volume UUIDs are public and left as captured.

Every other directory is derived from it by changing the flags a real Mac
would change, and is **synthetic**: no Intel or FileVault-on Mac was
available, so these shapes follow the documented keys (`FileVault`,
`Encryption`, `AESHardware`, `Internal`) and need a lab check on real
hardware (W44-16).

- `applesilicon-fv-on`: FileVault on for the System and Data volumes.
- `intel-fv-off-unknown`: no `AESHardware` key, so hardware is not known.
- `intel-nohw-fv-off`: `AESHardware` false on internal volumes.
- `intel-t2-fv-off`: `AESHardware` true on internal volumes.
- `intel-fv-on`: FileVault on, hardware not known.
- `external-encrypted`: the external APFS disk is encrypted.
