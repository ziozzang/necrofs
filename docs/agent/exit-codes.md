# Exit codes

0 means inspection finished. Read warnings and bad_ranges. 1 reports an I/O, format or unsupported-layout error, or a source that changed while it was read. Check the image and diagnostic. 2 is a usage error; consult inspect --help. 20 means a checked output is unsafe or an encrypted volume failed to unlock (`UNLOCK_FAILED`); select another destination or supply the right key/passphrase/recovery password. 22 means the source is writable or its state cannot be determined; follow the message, or use the unmounted disk or an image.

For disk export, 1 also covers a readback hash or metadata mismatch. Treat the destination as incomplete. For code 20, inspect the diagnostic for overlap, a mounted device, confirmation, or insufficient working or target capacity.

23 (SOURCE_GONE) means the source device was unplugged or stopped answering. Nothing from the missing part is reported as recovered and nothing is recorded as a bad sector. Reconnect the same disk and run the command again; an interrupted full scan continues from its last checkpoint when the bytes are the same. A whole disk given without a region ends with 2 and code REGION_REQUIRED; list the regions with `necrofs devices --source disk.img`.

doctor is a diagnosis and exits 0 even when the source is in use: read `ready` and `not_ready` in its report before going on.

Agent safety overrides also exit 22. Read needs_human and error.remedy in the final result.
