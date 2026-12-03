# LUKS header fixtures

Real headers written by `cryptsetup 2.7.5` (Debian stable, in podman), kept to
the header region only. No key slot area, no data.

| File | Bytes | Source image |
|---|---|---|
| `luks1.hdr` | 592 (the LUKS1 phdr) | `--type luks1`, PBKDF2, slots 0 and 1 (1000 and 2000 iterations) |
| `luks2-pbkdf2.hdr` | 32768 (primary and secondary header, 2 x hdr_size) | `--type luks2 --pbkdf pbkdf2`, one slot, 1000 iterations |
| `luks2-argon2id.hdr` | 32768 | `--type luks2 --pbkdf argon2id --pbkdf-memory 65536`, 4 KiB sectors, a second PBKDF2 slot, and two imported tokens (`systemd-tpm2` with PCRs 7, 11 and a PIN, and `clevis`) |

`make-images.sh` is the script that made them (run in a Debian container with a
scratch directory mounted at `/w`); the headers were cut with
`head -c 592` and `head -c 32768`. Expected values in `luks_test.go` are the
output of `cryptsetup luksDump` on the same images.

Every secret here is a throwaway test value: the passphrases
(`kk-test-throwaway-passphrase`, `second-throwaway`) protect empty 32 MiB files
that no longer exist, and the token blobs, policy hash and JWE are made-up
strings. The salts and digests are what cryptsetup generated for those files.
