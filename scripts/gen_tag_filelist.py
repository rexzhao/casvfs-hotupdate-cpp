#!/usr/bin/env python3
"""
Generates the tag file list this project needs from a packagelist.txt.

`packagelist.txt` (produced by the game's VFS packer) maps every *tag* to the
files it contains:

    {
      "action_suit_1024": {
        ".size": 3415531,
        "i6/live2d/action_suit_1024/....png": ["aabcf4bf...", 2599789, 0],
        ...
      },
      ...
    }

A tag is a download unit ("package"). This script turns a selection of tags into
a deterministic file list that can drive ingestion, auditing or a CDN sweep.

Examples
--------
  # every tag
  python3 scripts/gen_tag_filelist.py -i D:/vfs/update/261119/packagelist.txt -o tags.txt

  # only what this project ships
  python3 scripts/gen_tag_filelist.py -i packagelist.txt -o tags.txt \\
      --tags pet,fitness --tag-prefix anniversary

  # just the two synthesized packages
  python3 scripts/gen_tag_filelist.py -i packagelist.txt --tags dynamic,download

  # the list a pack run consumes, without the separately-managed packages
  python3 scripts/gen_tag_filelist.py -i packagelist.txt -o tag.txt --exclude-tags dynamic,download

  # review the selection without writing anything
  python3 scripts/gen_tag_filelist.py -i packagelist.txt --tags-file build/tags.txt --list-tags

Output defaults to `path = tag` lines, which is what `pack --file-list` reads (use
--emit path for bare paths, --emit tags for the tag names).

Every manifest file carries its digest as `path = tag @<md5>`. That digest is what lets
incremental `pack` runs skip a file entirely when its content did not change: without it the
packer must read, chunk, compress and encrypt every file just to discover the result is the
same as last time. Files from the download list have no digest (the list publishes only a
size) and are written without one; the packer treats that as "compare the content" and
takes the normal path.
"""

import argparse
import collections
import fnmatch
import json
import sys
from pathlib import Path

SIZE_KEY = ".size"  # per-tag metadata entries (".size", ".tag", ...) are not files
_AUTO = "__auto__"  # sentinel: resolve the download list next to --input


def split_globs(raw: str) -> list:
    """'a, b ,c' -> ['a', 'b', 'c']; empty entries are dropped."""
    return [part.strip() for part in raw.split(",") if part.strip()]


def is_meta_key(key: str) -> bool:
    """Tag-level metadata (".size", ".tag") — never a file path."""
    return key.startswith(".")


class PackagelistError(RuntimeError):
    pass


def load_packagelist(path: Path) -> dict:
    """Loads packagelist.txt, raising on anything that is not the expected shape."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise PackagelistError(f"packagelist not found: {path}")
    except json.JSONDecodeError as exc:
        raise PackagelistError(f"packagelist is not valid JSON ({path}): {exc}")
    if not isinstance(data, dict):
        raise PackagelistError(f"packagelist must be an object of tag -> files ({path})")
    return data


def normalize_relpath(raw: str) -> str:
    """Normalizes a game-relative path to forward slashes without a leading ./ or /."""
    path = raw.replace("\\", "/").strip()
    while path.startswith("./"):
        path = path[2:]
    return path.lstrip("/")


def select_tags(tags: dict, names, prefixes, patterns, excludes) -> list:
    """Applies exact names, prefixes, globs and exclusions; returns sorted tag names."""
    all_tags = sorted(t for t in tags.keys())

    if not names and not prefixes and not patterns:
        selected = set(all_tags)
    else:
        selected = set()
        for name in names:
            # Allow "pet" and "pet.json"-style typos to fail loudly instead of
            # silently producing an empty list.
            if name not in tags:
                raise PackagelistError(
                    f"unknown tag: {name} (use --list-tags to see what is available)")
            selected.add(name)
        for prefix in prefixes:
            matches = [t for t in all_tags if t.startswith(prefix)]
            if not matches:
                raise PackagelistError(f"no tag starts with the prefix: {prefix}")
            selected.update(matches)
        for pattern in patterns:
            matches = [t for t in all_tags if fnmatch.fnmatchcase(t, pattern)]
            if not matches:
                raise PackagelistError(f"no tag matches the pattern: {pattern}")
            selected.update(matches)

    for pattern in excludes:
        selected = {t for t in selected if not fnmatch.fnmatchcase(t, pattern)}
    return sorted(selected)


def retag_dynamic(tags: dict, selected, dynamic_name: str) -> tuple:
    """Moves every member whose third field is 1 into `dynamic_name`.

    The packer marks those files as dynamic (independently updatable), so keeping
    them inside a static tag would pin them to that tag's update cadence.
    Returns (retagged entries in tag order, moved count, moved bytes).
    """
    retagged = collections.OrderedDict()
    dynamic = collections.OrderedDict()
    moved = 0
    moved_bytes = 0
    for tag in selected:
        entry = tags[tag]
        if not isinstance(entry, dict):
            raise PackagelistError(f"tag '{tag}' is not an object of files")
        kept = collections.OrderedDict()
        size = 0
        for member, meta in entry.items():
            if is_meta_key(member):
                kept[member] = meta          # .tag and friends survive as-is
                continue
            flag = meta[2] if isinstance(meta, list) and len(meta) >= 3 else 0
            if flag == 1:
                # The same file can be claimed by several static tags. It belongs in the
                # dynamic tag once, so the counters must only follow the first sighting.
                if member not in dynamic:
                    dynamic[member] = meta
                    moved += 1
                    if isinstance(meta, list) and len(meta) >= 2 and isinstance(meta[1], int):
                        moved_bytes += meta[1]
                continue
            kept[member] = meta
            if isinstance(meta, list) and len(meta) >= 2 and isinstance(meta[1], int):
                size += meta[1]
        if not any(not is_meta_key(k) for k in kept):
            continue                          # tag became empty: drop it
        kept[SIZE_KEY] = size                 # recomputed after the move
        retagged[tag] = kept
    if dynamic:
        # A real tag may already be called `dynamic_name`; merge into it instead of
        # discarding what it already lists.
        target = retagged.get(dynamic_name, collections.OrderedDict())
        for member, meta in dynamic.items():
            target[member] = meta
        # Sum in one pass over the merged tag: a member that the original tag already
        # listed would otherwise be counted once per source dict.
        size = 0
        for member, meta in target.items():
            if is_meta_key(member):
                continue
            if isinstance(meta, list) and len(meta) >= 2 and isinstance(meta[1], int):
                size += meta[1]
        target[SIZE_KEY] = size
        retagged[dynamic_name] = target
    return retagged, moved, moved_bytes


def collect_files(tags: dict, selected) -> tuple:
    """Returns (sorted paths, per-tag stats, owners map, files claimed by >1 tag, digests).

    `digests` maps path -> the md5 the packagelist recorded. A path claimed by several tags
    keeps the first digest seen for it: two tags disagreeing about one file's digest would
    mean the packagelist is inconsistent, and re-pack is the safe answer either way.
    """
    owners = collections.defaultdict(set)   # path -> tags
    digests = {}                            # path -> md5 (lowercase hex)
    stats = []                              # (tag, files, bytes, declared size)
    for tag in selected:
        entry = tags[tag]
        if not isinstance(entry, dict):
            raise PackagelistError(f"tag '{tag}' is not an object of files")
        files = 0
        size = 0
        for member, meta in entry.items():
            if is_meta_key(member):
                continue
            path = normalize_relpath(member)
            if not path:
                continue
            owners[path].add(tag)
            files += 1
            if isinstance(meta, list) and len(meta) >= 2 and isinstance(meta[1], int):
                size += meta[1]
            if isinstance(meta, list) and meta and isinstance(meta[0], str):
                digest = meta[0].strip().lower()
                # The packagelist format is '<md5>', <size>, <flag>. Anything that is not 32
                # hex characters is not a digest we can hand to the packer, so it is dropped
                # rather than emitted as a value the packer would reject at load time.
                if len(digest) == 32 and all(c in "0123456789abcdef" for c in digest):
                    digests.setdefault(path, digest)
        declared = entry.get(SIZE_KEY)
        stats.append((tag, files, size, declared))
    owners = {p: sorted(t) for p, t in owners.items()}
    return (sorted(owners.keys()), stats, owners,
            {p: t for p, t in owners.items() if len(t) > 1}, digests)


def load_download_list(path: Path) -> dict:
    """Loads a download list: JSON object {path: size} or one path per line.

    The files are on-demand assets that are *not* part of the tag manifest, so they
    are tagged here to keep them in their own package.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise PackagelistError(f"download list not found: {path}")
    except UnicodeDecodeError as exc:
        raise PackagelistError(f"download list is not UTF-8 ({path}): {exc}")
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise PackagelistError(f"download list is not valid JSON ({path}): {exc}")
        if not isinstance(data, dict):
            raise PackagelistError(f"download list must map path -> size ({path})")
        out = {}
        for key, value in data.items():
            size = 0
            if isinstance(value, int):
                size = value
            elif isinstance(value, list) and len(value) >= 2 and isinstance(value[1], int):
                size = value[1]
            out[key] = size
        return out
    # Plain text: one path per line, '#' comments.
    out = {}
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out[line] = 0
    return out


def read_tag_names(path: Path) -> list:
    """Reads one tag per line; '#' comments and blank lines are ignored."""
    names = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.split("#", 1)[0].strip()
                if line:
                    names.append(line)
    except FileNotFoundError:
        raise PackagelistError(f"tags file not found: {path}")
    return names


def write_list(path: Path, lines, newline: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline=newline) as handle:
        for line in lines:
            handle.write(line + "\n")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate the tag file list a project needs from packagelist.txt",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__.split("Examples")[-1] if __doc__ else None)
    parser.add_argument("-i", "--input", required=True, type=Path,
                        help="packagelist.txt to read")
    parser.add_argument("-o", "--output", type=Path,
                        help="file list to write (default: stdout). "
                             "Each line is one game-relative path.")
    # Rejected on purpose, like --exclude-tag: argparse would otherwise take it as a
    # prefix of --tags and keep old command lines working silently.
    parser.add_argument("--tag", action="append", default=[], help=argparse.SUPPRESS)
    parser.add_argument("-t", "--tags", default="", metavar="NAME[,NAME...]",
                        help="tags to include, comma separated (e.g. `--tags pet,fitness`); "
                             "without it every tag is selected. Synthesized tags such as "
                             "`dynamic` and `download` are selectable too")
    parser.add_argument("--tag-prefix", action="append", default=[],
                        help="include every tag starting with this text (repeatable)")
    parser.add_argument("--tag-glob", action="append", default=[],
                        help="include tags matching this glob, e.g. 'anniversary*' (repeatable)")
    # Rejected on purpose. argparse would otherwise accept `--exclude-tag` as an
    # abbreviation of `--exclude-tags` and quietly keep old command lines working; the
    # stub below makes the old spelling fail with the replacement spelled out.
    parser.add_argument("--exclude-tag", action="append", default=[],
                        help=argparse.SUPPRESS)
    parser.add_argument("--exclude-tags", default="", metavar="GLOB[,GLOB...]",
                        help="drop tags matching any of these globs, comma separated "
                             "(e.g. `--exclude-tags dynamic,download`); also applies to the "
                             "synthesized --dynamic-tag / --download-tag tags")
    parser.add_argument("--tags-file", type=Path,
                        help="read tag names from a file (one per line, '#' comments)")
    parser.add_argument("--download-list", type=Path, metavar="PATH", default=_AUTO,
                        help="on-demand download list to merge (default: downloadlist.txt.txt "
                             "next to --input when present)")
    parser.add_argument("--no-download-list", dest="download_list",
                        action="store_const", const=None,
                        help="ignore any download list")
    parser.add_argument("--download-root", default="download", metavar="DIR",
                        help="prefix added to each download-list path, since those files "
                             "live under <root>/download/ (default: download; '' to disable)")
    parser.add_argument("--download-tag", default="download", metavar="NAME",
                        help="tag assigned to download-list files (default: download)")
    parser.add_argument("--verify", action="store_true",
                        help="check that every selected path exists under --verify-root")
    parser.add_argument("--verify-root", metavar="DIR",
                        help="root used by --verify (default: the directory of --input)")
    dynamic = parser.add_mutually_exclusive_group()
    dynamic.add_argument("--dynamic-tag", metavar="NAME", default="dynamic",
                         help="tag that receives every file whose packagelist flag is 1 "
                              "(default: dynamic); those assets are updated separately, so "
                              "leaving them inside a static tag pins their cadence")
    dynamic.add_argument("--no-dynamic-tag", dest="dynamic_tag", action="store_const",
                         const=None,
                         help="keep flag-1 files inside their original tags")
    parser.add_argument("--emit", choices=["path", "paths", "tagged", "tags", "packagelist"],
                        default="tagged",
                        help="'path = tag' lines (default), plain paths (--emit path), the "
                             "selected tag names, or a rewritten packagelist JSON (honours "
                             "--dynamic-tag)")
    parser.add_argument("--list-tags", action="store_true",
                        help="print the selected tags with file/byte counts instead of paths")
    parser.add_argument("--list-all-tags", action="store_true",
                        help="print every selectable tag and exit (includes the "
                             "synthesized download/dynamic packages)")
    parser.add_argument("--dedupe", action="store_true",
                        help="keep a file only under the first tag that claims it "
                             "(combine with --emit tagged to see the surviving owner)")
    parser.add_argument("--crlf", action="store_true",
                        help="write CRLF line endings (Windows tooling)")
    parser.add_argument("--report", choices=["none", "summary", "duplicates"],
                        default="summary",
                        help="extra information on stdout after writing (default: summary)")
    args = parser.parse_args(argv)

    try:
        tags = load_packagelist(args.input)
        # Default: the on-demand list that ships next to packagelist.txt. argparse
        # converts the string default into a Path, hence the string comparison.
        if str(args.download_list) == _AUTO:
            candidate = args.input.parent / "downloadlist.txt.txt"
            args.download_list = candidate if candidate.is_file() else None

        if args.exclude_tag:
            raise PackagelistError(
                "--exclude-tag is gone; use --exclude-tags aaa,bbb "
                "(comma separated instead of repeated)")
        if args.tag:
            raise PackagelistError(
                "--tag is gone; use --tags aaa,bbb (comma separated instead of repeated)")
        names = split_globs(args.tags)
        if args.tags_file:
            names.extend(read_tag_names(args.tags_file))
        exclude_patterns = split_globs(args.exclude_tags)

        # Synthesize both extra packages *before* selecting. `download` (from the download
        # list) and `dynamic` (from the flag-1 retag) do not exist in the input table, so
        # selecting first made them unreachable: `--tags dynamic` reported an unknown tag
        # and `--tag-prefix dyn` found nothing.
        download_paths = set()
        if args.download_list:
            listed = load_download_list(args.download_list)
            prefix = args.download_root.strip("/\\")
            entry = collections.OrderedDict()
            total = 0
            for raw in sorted(listed):
                path = normalize_relpath(raw)
                if not path:
                    continue
                if prefix:
                    path = f"{prefix}/{path}"
                size = listed[raw] or 0
                entry[path] = [None, size, 0]   # no md5: these never come from a manifest
                download_paths.add(path)
                total += size
            entry[SIZE_KEY] = total
            existing = tags.get(args.download_tag)
            if isinstance(existing, dict):      # merge into a real tag of the same name
                merged = collections.OrderedDict(existing)
                for path, meta in entry.items():
                    if path != SIZE_KEY:
                        merged[path] = meta
                merged[SIZE_KEY] = sum(
                    m[1] for k, m in merged.items()
                    if k != SIZE_KEY and isinstance(m, list) and len(m) >= 2
                    and isinstance(m[1], int))
                entry = merged
            tags = dict(tags)
            tags[args.download_tag] = entry

        moved_files = moved_bytes = 0
        if args.dynamic_tag:
            # Retag over the whole table: the dynamic package is a tag of its own, so it has
            # to exist before selection can name it.
            retagged, moved_files, moved_bytes = retag_dynamic(
                tags, list(tags.keys()), args.dynamic_tag)
            tags = retagged

        # --list-all-tags is the discovery aid for --tags, so it lists the tags that can
        # actually be selected: the synthesized `download` and `dynamic` included.
        if args.list_all_tags:
            for tag in sorted(tags):
                print(tag)
            return 0

        selected = select_tags(tags, names, args.tag_prefix, args.tag_glob,
                               exclude_patterns)
        # The download package belongs to every build unless it was excluded: it is the only
        # place those on-demand files are listed. An explicit selection does not have to
        # remember to include it.
        if (args.download_list and args.download_tag in tags
                and args.download_tag not in selected
                and not any(fnmatch.fnmatchcase(args.download_tag, p)
                            for p in exclude_patterns)):
            selected = sorted(selected + [args.download_tag])
        if not selected:
            raise PackagelistError("the selection is empty; check --tags/--tag-prefix")

        paths, stats, owners, duplicates, digests = collect_files(tags, selected)

        if args.dedupe:
            # First tag in sorted order keeps the file, so the result stays
            # deterministic regardless of how the selection was spelled.
            owner_of = {}
            for tag in selected:
                for member in tags[tag]:
                    if is_meta_key(member):
                        continue
                    path = normalize_relpath(member)
                    if path and path not in owner_of:
                        owner_of[path] = tag
            paths = sorted(owner_of)
            owners = {p: [owner_of[p]] for p in paths}

        if args.list_tags:
            for tag, files, size, declared in stats:
                note = ""
                if isinstance(declared, int) and declared != size:
                    note = f"  (packagelist .size={declared})"
                print(f"{tag}\t{files} files\t{size} B{note}")
            print(f"-- {len(stats)} tags, {len(paths)} unique files, "
                  f"{sum(s[2] for s in stats)} B before dedupe")
            return 0

        # --emit tags writes the selection itself, so the file can be committed and
        # reused with --tags-file without re-deciding which tags the project needs.
        # --emit packagelist writes the (optionally re-tagged) JSON structure.
        if args.emit == "path":
            args.emit = "paths"
        lines = selected if args.emit == "tags" else paths
        if args.emit == "packagelist":
            if download_paths:
                print(f"warning: {len(download_paths)} download-list entries omitted from the "
                      "packagelist output (they carry no md5)", file=sys.stderr)
            emit_tags = {}
            for tag in selected:
                entry = tags[tag]
                if tag != args.download_tag:
                    emit_tags[tag] = {k: v for k, v in entry.items() if k not in download_paths}
                    continue
                # The download tag mixes manifest members with download-list entries that
                # carry no md5. Only the manifest members can go back into a packagelist,
                # so filter them out and keep the tag if anything survives instead of
                # dropping the whole tag (which would lose its legitimate members).
                kept = {k: v for k, v in entry.items() if k not in download_paths}
                if SIZE_KEY in kept:
                    kept[SIZE_KEY] = sum(
                        m[1] for k, m in kept.items()
                        if k != SIZE_KEY and isinstance(m, list) and len(m) >= 2
                        and isinstance(m[1], int))
                if any(not is_meta_key(k) for k in kept):
                    emit_tags[tag] = kept
            payload = json.dumps(emit_tags, indent=2, ensure_ascii=False)
            if args.output:
                args.output.parent.mkdir(parents=True, exist_ok=True)
                with open(args.output, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(payload + "\n")
                print(f"written:         {args.output}", file=sys.stderr)
                return 0
            print(payload)
            return 0

        if args.emit == "tagged":
            # "path = tag @md5" lines; --dedupe leaves the single surviving owner. The digest
            # is appended only when the packagelist recorded one - a download-list entry has
            # none, and inventing a placeholder would make the packer compare against a
            # digest that never matches.
            lines = []
            for path in paths:
                digest = digests.get(path)
                suffix = f" @{digest}" if digest else ""
                lines.append(f"{path} = {','.join(owners[path])}{suffix}")

        if args.verify:
            root = Path(args.verify_root) if args.verify_root else args.input.parent
            missing = [p for p in paths if not (root / p).is_file()]
            print(f"verified {len(paths) - len(missing)}/{len(paths)} paths under {root}",
                  file=sys.stderr)
            for p in missing[:10]:
                print(f"  missing: {p}", file=sys.stderr)
            if missing:
                raise PackagelistError(f"{len(missing)} selected paths do not exist")

        if args.output:
            write_list(args.output, lines, "\r\n" if args.crlf else "\n")
        else:
            for line in lines:
                print(line)

        if args.report != "none":
            # Keep the path stream clean: summary goes to stderr when the list is on stdout.
            sink = sys.stderr if args.output is None else sys.stdout
            total_bytes = sum(s[2] for s in stats)
            print(f"tags:            {len(stats)}", file=sink)
            print(f"unique files:    {len(paths)}", file=sink)
            print(f"bytes (per-tag): {total_bytes}", file=sink)
            # How much of this list can skip a re-pack. Only --emit tagged carries the digests,
            # so the number is informational for the other formats.
            with_digest = sum(1 for p in paths if p in digests)
            if args.emit == "tagged":
                print(f"with digest:     {with_digest}/{len(paths)} (the rest are re-packed "
                      f"every run)", file=sink)
            elif with_digest:
                print(f"note: {with_digest} file(s) have a digest, but --emit {args.emit} "
                      f"does not write it; use --emit tagged", file=sink)
            if args.dynamic_tag and moved_files:
                if any(stat[0] == args.dynamic_tag for stat in stats):
                    print(f"moved to {args.dynamic_tag}: {moved_files} files, {moved_bytes} B",
                          file=sink)
                else:
                    # The retag ran but --exclude-tags removed its target, so those files
                    # are gone from the output. Say so instead of implying they survived.
                    print(f"dropped with {args.dynamic_tag}: {moved_files} files, "
                          f"{moved_bytes} B (tag excluded)", file=sink)
            if args.report == "duplicates" and duplicates:
                print(f"files claimed by >1 tag: {len(duplicates)}", file=sink)
                for path, owners in list(duplicates.items())[:20]:
                    print(f"  {path}  <- {', '.join(sorted(owners))}", file=sink)
                if len(duplicates) > 20:
                    print(f"  ... {len(duplicates) - 20} more", file=sink)
            if args.output:
                print(f"written:         {args.output}", file=sink)
        return 0
    except PackagelistError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())