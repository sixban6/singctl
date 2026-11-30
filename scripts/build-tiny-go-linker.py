#!/usr/bin/env python3
"""Builds a tiny Go linker wrapper (-toolexec) matching a target module's GOROOT.

Compacts non-essential panic/debug tables in .gopclntab (funcnametab, filetab,
pcfile, pcline) while strictly preserving runtime GC stackmaps, pcsp, pcinline,
PCDATA, and async-preemption/traceback function prefix invariants.
"""

import os
import shutil
import stat
import subprocess
import sys


CANONICAL_FUNCNAME_BLOCK = '''func canonicalTinyFuncName(raw string) string {
\tif raw == "runtime.gopanic" {
\t\treturn raw
\t}
\tif strings.HasPrefix(raw, "runtime.") {
\t\trest := raw[len("runtime."):]
\t\tif len(rest) > 0 && rest[0] >= 'A' && rest[0] <= 'Z' {
\t\t\treturn "runtime.X"
\t\t}
\t\treturn "runtime.x"
\t}
\tif strings.HasPrefix(raw, "internal/runtime/") {
\t\treturn "runtime.x"
\t}
\tif strings.HasPrefix(raw, "reflect.") {
\t\treturn "reflect.x"
\t}
\tif strings.IndexByte(raw, '.') >= 0 {
\t\treturn "p.f"
\t}
\treturn ""
}

func (state *pclntab) generateFuncnametab(ctxt *Link, funcs []loader.Sym) map[loader.Sym]uint32 {
\tnameOffsets := make(map[loader.Sym]uint32, state.nfunc)
\tcanonOffsets := make(map[string]uint32, 8)
\tvar size int64
\twalkFuncs(ctxt, funcs, func(s loader.Sym) {
\t\tc := canonicalTinyFuncName(ctxt.loader.SymName(s))
\t\toff, ok := canonOffsets[c]
\t\tif !ok {
\t\t\toff = uint32(size)
\t\t\tcanonOffsets[c] = off
\t\t\tsize += int64(len(c) + 1)
\t\t}
\t\tnameOffsets[s] = off
\t})
\twriteFuncNameTab := func(ctxt *Link, s loader.Sym) {
\t\tsymtab := ctxt.loader.MakeSymbolUpdater(s)
\t\tfor c, off := range canonOffsets {
\t\t\tsymtab.AddCStringAt(int64(off), c)
\t\t}
\t}
\tstate.funcnametab = state.addGeneratedSym(ctxt, "runtime.funcnametab", size, 1, writeFuncNameTab)
\treturn nameOffsets
}'''


def make_tree_writable(root: str) -> None:
    for dirpath, dirnames, filenames in os.walk(root):
        try:
            os.chmod(dirpath, os.stat(dirpath).st_mode | stat.S_IWUSR)
        except OSError:
            pass
        for name in filenames:
            fp = os.path.join(dirpath, name)
            if not os.path.islink(fp):
                try:
                    os.chmod(fp, os.stat(fp).st_mode | stat.S_IWUSR)
                except OSError:
                    pass


def patch_pcln_go(path: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        src = f.read()

    fn_start_marker = "func (state *pclntab) generateFuncnametab(ctxt *Link, funcs []loader.Sym) map[loader.Sym]uint32 {"
    fn_end_marker = "// walkFilenames walks funcs"
    if fn_start_marker not in src or fn_end_marker not in src:
        raise RuntimeError(f"unexpected generateFuncnametab structure in {path}")
    s_idx = src.index(fn_start_marker)
    e_idx = src.index(fn_end_marker, s_idx)
    src = src[:s_idx] + CANONICAL_FUNCNAME_BLOCK + "\n\n" + src[e_idx:]

    replacements = [
        (
            'filename := cu.FileTable[i]\n'
            '\t\tif _, ok := fileOffsets[filename]; !ok {\n'
            '\t\t\tfileOffsets[filename] = uint32(fileSize)\n'
            '\t\t\tfileSize += int64(len(expandFile(filename)) + 1) // NULL terminate\n'
            '\t\t}',
            'filename := "?"\n'
            '\t\tif _, ok := fileOffsets[filename]; !ok {\n'
            '\t\t\tfileOffsets[filename] = uint32(fileSize)\n'
            '\t\t\tfileSize += 2\n'
            '\t\t}',
            "fileOffsets filename collapse",
        ),
        (
            "cu := compUnits[i]",
            "_ = compUnits[i]",
            "unused cu suppression",
        ),
        (
            "fileOffset, ok := fileOffsets[cu.FileTable[j]]",
            "fileOffset, ok := uint32(0), len(fileOffsets) > 0",
            "cutab single-entry offset",
        ),
        (
            "sb.AddStringAt(int64(loc), expandFile(filename))",
            "sb.AddCStringAt(int64(loc), filename)",
            "filetab write",
        ),
        (
            "\t\tpcSyms := []loader.Sym{pcsp, pcfile, pcline}\n"
            "\t\tfor _, pcSym := range pcSyms {\n"
            "\t\t\tsaveOffset(pcSym)\n"
            "\t\t}",
            "\t\t_ = pcfile\n"
            "\t\t_ = pcline\n"
            "\t\tsaveOffset(pcsp)",
            "pctab omit pcfile/pcline",
        ),
        (
            "\t\tif fi.Valid() {\n"
            "\t\t\toff = sb.SetUint32(ctxt.Arch, off, uint32(ldr.SymValue(pcsp)))\n"
            "\t\t\toff = sb.SetUint32(ctxt.Arch, off, uint32(ldr.SymValue(pcfile)))\n"
            "\t\t\toff = sb.SetUint32(ctxt.Arch, off, uint32(ldr.SymValue(pcline)))\n"
            "\t\t}",
            "\t\tif fi.Valid() {\n"
            "\t\t\t_ = pcfile\n"
            "\t\t\t_ = pcline\n"
            "\t\t\toff = sb.SetUint32(ctxt.Arch, off, uint32(ldr.SymValue(pcsp)))\n"
            "\t\t\toff = sb.SetUint32(ctxt.Arch, off, 0)\n"
            "\t\t\toff = sb.SetUint32(ctxt.Arch, off, 0)\n"
            "\t\t}",
            "writeFuncs zero pcfile/pcline offsets",
        ),
    ]

    for old, new, desc in replacements:
        if old not in src:
            raise RuntimeError(f"failed to match patch anchor ({desc}) in {path}")
        src = src.replace(old, new, 1)

    with open(path, "w", encoding="utf-8") as f:
        f.write(src)


def main() -> int:
    if len(sys.argv) != 3 or not sys.argv[1].strip() or not sys.argv[2].strip():
        print(f"usage: {sys.argv[0]} <target-go-module-dir> <work-out-dir>", file=sys.stderr)
        return 2

    target_dir = os.path.abspath(sys.argv[1])
    out_dir = os.path.abspath(sys.argv[2])

    if not os.path.isdir(target_dir):
        print(f"error: target directory does not exist: {target_dir}", file=sys.stderr)
        return 1
    if not os.path.isfile(os.path.join(target_dir, "go.mod")):
        print(f"error: missing go.mod in target directory: {target_dir}", file=sys.stderr)
        return 1

    orig_goroot = subprocess.check_output(
        ["go", "env", "GOROOT"], cwd=target_dir, text=True
    ).strip()
    if not orig_goroot or not os.path.isdir(os.path.join(orig_goroot, "src", "cmd", "link")):
        print(f"error: invalid GOROOT resolved from {target_dir}: {orig_goroot}", file=sys.stderr)
        return 1

    os.makedirs(out_dir, exist_ok=True)
    tiny_goroot = os.path.join(out_dir, "tiny-goroot")
    if os.path.exists(tiny_goroot):
        make_tree_writable(tiny_goroot)
        shutil.rmtree(tiny_goroot)

    os.makedirs(os.path.join(tiny_goroot, "src"), exist_ok=True)
    for entry in os.listdir(orig_goroot):
        if entry == "src":
            continue
        os.symlink(os.path.join(orig_goroot, entry), os.path.join(tiny_goroot, entry))

    orig_src = os.path.join(orig_goroot, "src")
    for entry in os.listdir(orig_src):
        src_entry = os.path.join(orig_src, entry)
        dst_entry = os.path.join(tiny_goroot, "src", entry)
        if entry == "cmd":
            shutil.copytree(src_entry, dst_entry)
        else:
            os.symlink(src_entry, dst_entry)

    make_tree_writable(os.path.join(tiny_goroot, "src", "cmd"))

    pcln_path = os.path.join(tiny_goroot, "src", "cmd", "link", "internal", "ld", "pcln.go")
    patch_pcln_go(pcln_path)

    tiny_link_bin = os.path.join(out_dir, "tiny-link")
    go_bin = os.path.join(tiny_goroot, "bin", "go")
    build_env = os.environ.copy()
    build_env["GOROOT"] = tiny_goroot
    subprocess.check_call(
        [go_bin, "build", "-o", tiny_link_bin, "cmd/link"],
        cwd=os.path.join(tiny_goroot, "src", "cmd"),
        env=build_env,
        stdout=sys.stderr,
    )

    toolexec_path = os.path.join(out_dir, "toolexec.sh")
    with open(toolexec_path, "w", encoding="utf-8") as f:
        f.write(
            "#!/bin/sh\n"
            "case \"$1\" in\n"
            "  */link|*/link.exe)\n"
            "    if [ \"${2:-}\" = \"-V=full\" ]; then\n"
            "      exec \"$@\"\n"
            "    fi\n"
            "    shift\n"
            f"    exec \"{tiny_link_bin}\" \"$@\"\n"
            "    ;;\n"
            "  *)\n"
            "    exec \"$@\"\n"
            "    ;;\n"
            "esac\n"
        )
    os.chmod(toolexec_path, 0o755)
    print(toolexec_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
