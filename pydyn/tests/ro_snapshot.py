"""List (path, size, mtime_ns) under read-only trees; used before/after test runs (DESIGN.md §9.4.7)."""
import os, sys
def snap(roots):
    out = []
    for root in roots:
        for d, dirs, files in os.walk(root):
            dirs.sort()
            for n in sorted(files + [x for x in dirs if os.path.islink(os.path.join(d, x))]):
                p = os.path.join(d, n)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                out.append("%s\t%d\t%d" % (p, st.st_size, st.st_mtime_ns))
    return out
if __name__ == "__main__":
    sys.stdout.write("\n".join(snap(sys.argv[1:])) + "\n")
