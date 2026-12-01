# Recovery engines

A selects historical inode maps by generation. B locates directory entries from the same lifetime. Missing journal copies may leave a file unnamed or unmapped. C uses orphan blocks. D carves remaining free space, marking contiguous placement assumptions. E looks for copies in editor and development artifacts. Stage 4 runs A and B. C, D and E are later stages.
