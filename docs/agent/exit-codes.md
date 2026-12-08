# Exit codes

0 means inspection finished. Read warnings and bad_ranges. 1 reports an I/O, format or unsupported-layout error. Check the image and diagnostic. 2 is a usage error; consult inspect --help. 20 means a checked output is unsafe; select another destination. 22 identifies a mounted source, including a read-only mount; inspect an unmounted copy.

For disk export, 1 also covers a readback hash or metadata mismatch. Treat the destination as incomplete. For code 20, inspect the diagnostic for overlap, a mounted device, confirmation, or insufficient working or target capacity.

Agent safety overrides also exit 22. Read needs_human and error.remedy in the final result.
