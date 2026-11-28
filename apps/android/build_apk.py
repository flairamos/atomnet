"""Assemble an APK from the aapt2 output plus classes.dex and native libraries.

Usage:
  python build_apk.py base.apk out.apk "classes.dex=classes.dex" \
      "path/to/libatomnet.so=lib/arm64-v8a/libatomnet.so"
"""
import sys
import zipfile


def main() -> int:
    if len(sys.argv) < 3:
        print(__doc__)
        return 2

    base, out = sys.argv[1], sys.argv[2]
    extras = []
    for spec in sys.argv[3:]:
        src, _, dst = spec.partition("=")
        if not dst:
            print(f"bad extra spec: {spec}")
            return 2
        extras.append((src, dst))

    with zipfile.ZipFile(base) as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))

        for src, dst in extras:
            # Native libraries must stay uncompressed so zipalign can page align
            # them and the loader can map them directly.
            compress = zipfile.ZIP_DEFLATED
            if dst.startswith("lib/") or dst.endswith(".so"):
                compress = zipfile.ZIP_STORED
            with open(src, "rb") as fh:
                zout.writestr(dst, fh.read(), compress_type=compress)

    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
