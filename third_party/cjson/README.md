# cJSON

cJSON **v1.7.18**, MIT (`LICENSE`), from https://github.com/DaveGamble/cJSON.

Used by `src/ingest_json.hpp` to read `release/release_vNNNN.json`, replacing a hand-written
recursive-descent reader. **Offline only**: it is compiled into `casvfs_static`, the CLI and the
tests, never into `casvfs_shared`. A game client reads release indexes with whatever JSON parser its
own platform already provides.

## What the wrapper must keep doing

cJSON is permissive where the previous reader was strict, so `ingest_json.hpp` re-imposes the four
rules that matter, and each one has a test:

1. **No trailing garbage, no embedded NUL.** Parse with `cJSON_ParseWithLengthOpts(..., 1)` and
   require the end pointer to reach the end of the buffer after trailing whitespace.
2. **No duplicate keys.** cJSON keeps the last of a repeated key silently; the wrapper walks each
   object's child list and rejects a repeat. A duplicated `patches` array would otherwise hide
   objects from `retain`'s reachability walk.
3. **Strict unsigned integers.** cJSON stores every number as a `double`. The wrapper requires
   `cJSON_IsNumber`, finite, `>= 0`, integral (`floor(v) == v`), and in range — a value like `1.5`
   or `"100"` must be refused rather than silently truncated.
4. **RAII ownership.** `cJSON*` is held in a `unique_ptr` with `cJSON_Delete`, so every error path
   frees.

## Visibility

Compiled with hidden visibility and its upstream warnings suppressed; this project's own C++ stays
under `-Wall -Wextra` / `/W4` with zero warnings. No `cJSON_*` symbol may appear in
`libcasvfs.so`'s dynamic symbol table.
