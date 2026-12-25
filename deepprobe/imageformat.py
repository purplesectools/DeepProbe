"""
Identify a memory image's container format before a scan, so an unsupported
file fails in a second with a clear fix instead of after minutes of plugin errors.

What Volatility 3 (v2.28) can read directly:
  raw / padded dumps (.raw .mem .bin .img, DumpIt, WinPmem, osxpmem raw), LiME, AVML
  (compressed LiME, needs libsnappy), ELF core dumps (VirtualBox dumpguestcore, QEMU
  dump-guest-memory, Xen), QEMU savevm state, VMware .vmem (+ .vmss/.vmsn metadata
  next to it), Windows full/kernel crash dumps (.dmp).

What it cannot read (DeepProbe says how to convert):
  hibernation files (hiberfil.sys), Hyper-V saved state (.vmrs/.bin+.vsv), EWF/E01,
  AFF4, process minidumps, archives (unpacked by DeepProbe: .zip .gz .tar .bz2 .xz).
"""

from __future__ import annotations

import bz2
import gzip
import lzma
import shutil
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

ARCHIVE_SUFFIXES = (".zip", ".gz", ".tgz", ".tar", ".bz2", ".xz", ".7z", ".rar")
METADATA_SUFFIXES = (".vmss", ".vmsn", ".vmsd", ".vmx", ".vmxf", ".nvram", ".vsv", ".vmgs", ".sha256", ".md5",
                     ".sha1", ".txt", ".md", ".json", ".log", ".csv", ".tmp", ".part")


@dataclass
class ImageFormat:
    kind: str                      # short id, e.g. "lime", "crashdump", "hibernation"
    label: str                     # what to show the user
    supported: bool                # Volatility can read it as is
    advice: str = ""               # what to do when not supported (or a caveat when supported)
    archive: bool = False          # DeepProbe can unpack it
    notes: List[str] = field(default_factory=list)


def _head(path: Path, n: int = 4096) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(n)


def sniff(path: Path) -> ImageFormat:
    """Container format of ``path`` from its first bytes (and its neighbours for VMware)."""
    path = Path(path)
    try:
        size = path.stat().st_size
        h = _head(path)
    except OSError as e:
        return ImageFormat("unreadable", "unreadable file", False, f"Cannot read the file: {e}")
    if size == 0:
        return ImageFormat("empty", "empty file", False, "The file is empty: the capture failed or was not copied.")

    m4 = h[:4]
    # --- archives (DeepProbe unpacks the ones Python can read) --------------------
    if h[:2] == b"\x1f\x8b":
        return ImageFormat("gzip", "gzip archive", False, "Unpack it first (DeepProbe can do this).", archive=True)
    if m4 == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
        except zipfile.BadZipFile:
            names = []
        if any(n.endswith(("information.turtle", "container.description")) for n in names):
            return ImageFormat("aff4", "AFF4 image", False,
                               "AFF4 is not readable by Volatility 3. Export a raw image first: "
                               "aff4imager --export <stream> -D out/ image.aff4 (or use the tool that "
                               "captured it, e.g. osxpmem/winpmem with the raw output option).")
        return ImageFormat("zip", "zip archive", False, "Unpack it first (DeepProbe can do this).", archive=True)
    if h[:6] == b"7z\xbc\xaf\x27\x1c":
        return ImageFormat("7z", "7-Zip archive", False,
                           "Unpack it first with 7-Zip (7z x file.7z); DeepProbe cannot unpack .7z itself.")
    if h[:6] == b"\xfd7zXZ\x00":
        return ImageFormat("xz", "xz archive", False, "Unpack it first (DeepProbe can do this).", archive=True)
    if h[:3] == b"BZh":
        return ImageFormat("bzip2", "bzip2 archive", False, "Unpack it first (DeepProbe can do this).", archive=True)
    if h[:4] == b"Rar!":
        return ImageFormat("rar", "RAR archive", False, "Unpack it first (unrar x file.rar).")
    if len(h) > 262 and h[257:262] == b"ustar":
        return ImageFormat("tar", "tar archive", False, "Unpack it first (DeepProbe can do this).", archive=True)

    # --- memory formats Volatility reads ----------------------------------------
    if m4 == struct.pack("<I", 0x4C694D45):
        return ImageFormat("lime", "LiME (Linux)", True)
    if m4 == struct.pack("<I", 0x4C4D5641):
        return ImageFormat("avml", "AVML compressed (Linux)", True,
                           "Needs the snappy library (included in the DeepProbe Docker image; on a Mac: "
                           "brew install snappy).")
    if h[:8] in (b"PAGEDUMP", b"PAGEDU64"):
        return ImageFormat("crashdump", "Windows crash dump", True,
                           "Full or kernel crash dumps work; kernel-only dumps contain no user-mode "
                           "process memory, so injection checks see less.")
    if m4 == b"MDMP":
        return ImageFormat("minidump", "process minidump", False,
                           "This is a single-process minidump (e.g. procdump/Task Manager), not a memory image. "
                           "Capture the whole system's memory with DumpIt or WinPmem.")
    if m4.lower() in (b"hibr", b"wake", b"rstr"):
        return ImageFormat("hibernation", "Windows hibernation file (hiberfil.sys)", False,
                           "Volatility 3 v2.28 cannot read hibernation files. Convert it to a raw image first, "
                           "for example with Hibr2Bin (Magnet/Comae): Hibr2Bin.exe /PLATFORM X64 /MAJOR 10 "
                           "/MINOR 0 /INPUT hiberfil.sys /OUTPUT memory.raw, or MemProcFS, then scan the .raw.")
    if m4 == b"\x7fELF":
        e_type = struct.unpack("<H", h[16:18])[0] if len(h) >= 18 else 0
        if e_type == 4:
            return ImageFormat("elfcore", "ELF core dump (VirtualBox / QEMU / Xen)", True)
        return ImageFormat("elf-program", "ELF program (not a memory image)", False,
                           "This is a Linux executable or library, not a memory capture. To analyse a Linux "
                           "host, capture memory with AVML or LiME.")
    if m4 == b"QEVM":
        return ImageFormat("qemu", "QEMU saved VM state", True)
    if h[:8] == b"EVF\x09\x0d\x0a\xff\x00":
        return ImageFormat("ewf", "EWF / E01 forensic image", False,
                           "E01 is a container. Mount or export the raw data first (ewfmount image.E01 /mnt/ewf "
                           "or ewfexport), then scan the raw file. If the E01 holds a disk, look for "
                           "hiberfil.sys/pagefile.sys inside it instead.")
    if m4 in (struct.pack("<I", 0xBED2BED0), struct.pack("<I", 0xBAD1BAD1), struct.pack("<I", 0xBED2BED2),
              struct.pack("<I", 0xBED3BED3)):
        vmem = path.with_suffix(".vmem")
        return ImageFormat("vmware-meta", "VMware state metadata (.vmss/.vmsn)", False,
                           f"Pick the matching .vmem file instead ({vmem.name}); this file only describes it."
                           if vmem.exists() else "This file only describes VM memory. Copy the matching .vmem "
                                                 "file (same name) into the memory folder and pick it.")
    if path.suffix.lower() in (".vmrs", ".vsv", ".vmgs") or (path.suffix.lower() == ".bin" and
                                                             path.with_suffix(".vsv").exists()):
        return ImageFormat("hyperv", "Hyper-V saved state", False,
                           "Hyper-V saved state is not readable by Volatility 3. Convert it with Microsoft's "
                           "vm2dmp or LiveCloudKd/MemProcFS to a crash dump or raw image first.")

    # --- raw ----------------------------------------------------------------------
    fmt = ImageFormat("raw", "raw memory image", True)
    if path.suffix.lower() == ".vmem":
        fmt.label = "VMware memory (.vmem)"
        meta = [p.name for p in (path.with_suffix(".vmss"), path.with_suffix(".vmsn")) if p.exists()]
        if meta:
            fmt.notes.append(f"VMware metadata found: {', '.join(meta)}.")
        else:
            fmt.notes.append("No .vmss/.vmsn next to it: most Windows images still work; copy the metadata file "
                             "too if the OS is not detected.")
    if size < 64 * 1024 * 1024:
        fmt.notes.append(f"Only {size // (1024 * 1024)} MB: smaller than any full memory capture. Check that the "
                         "file was copied completely.")
    if not any(h):
        fmt.notes.append("The file starts with zeros, which is normal for raw captures.")
    return fmt


def is_candidate(path: Path) -> bool:
    """Files the New scan picker should offer (archives and VM metadata are listed separately)."""
    if not path.is_file() or path.name.startswith("."):
        return False
    suf = path.suffix.lower()
    return suf not in METADATA_SUFFIXES and suf not in ARCHIVE_SUFFIXES and not path.name.lower().endswith(".tar.gz")


def is_archive(path: Path) -> bool:
    return path.is_file() and (path.suffix.lower() in ARCHIVE_SUFFIXES or path.name.lower().endswith(".tar.gz"))


def _safe_target(dest: Path, name: str) -> Optional[Path]:
    """Path inside ``dest`` for an archive member; None for anything that would escape it."""
    name = name.replace("\\", "/")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts) or name.startswith("/"):
        return None
    target = (dest / Path(*parts)).resolve()
    return target if str(target).startswith(str(dest.resolve()) + "/") or target == dest.resolve() else None


def unpack(path: Path, dest: Optional[Path] = None) -> List[Path]:
    """
    Unpack a .zip, .gz, .tar(.gz/.bz2/.xz), .bz2 or .xz next to it (or into ``dest``).
    Members that would escape the folder, links and devices are skipped.  Returns the files written.
    """
    path = Path(path)
    dest = Path(dest or path.parent)
    dest.mkdir(parents=True, exist_ok=True)
    written: List[Path] = []
    name = path.name.lower()
    if tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if not m.isfile():
                    continue
                target = _safe_target(dest, m.name)
                if not target:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with t.extractfile(m) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out, 16 * 1024 * 1024)
                written.append(target)
        return written
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                target = _safe_target(dest, info.filename)
                if not target:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out, 16 * 1024 * 1024)
                written.append(target)
        return written
    opener = {".gz": gzip.open, ".bz2": bz2.open, ".xz": lzma.open}.get(path.suffix.lower())
    if opener:
        target = dest / path.name[: -len(path.suffix)]
        if target.exists():
            raise FileExistsError(f"{target.name} already exists")
        with opener(path, "rb") as src, open(target, "wb") as out:
            shutil.copyfileobj(src, out, 16 * 1024 * 1024)
        return [target]
    raise ValueError(f"cannot unpack {name}: use 7-Zip or unrar")
