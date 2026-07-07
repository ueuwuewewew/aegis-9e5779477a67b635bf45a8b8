import asyncio
import mimetypes
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from utils.logging_setup import get_logger

logger = get_logger("scanner.file")

# Magic byte signatures: (bytes_to_match, offset, type_name)
# Format: (signature_bytes, byte_offset, human_readable_name)
MAGIC_SIGNATURES: list[tuple[bytes, int, str]] = [
    # Executables
    (b"\x4d\x5a", 0, "PE Executable"),
    (b"\x7f\x45\x4c\x46", 0, "ELF Executable"),
    (b"\xca\xfe\xba\xbe", 0, "Mach-O Universal Binary"),
    (b"\xfe\xed\xfa\xce", 0, "Mach-O 32-bit"),
    (b"\xfe\xed\xfa\xcf", 0, "Mach-O 64-bit"),
    (b"\xce\xfa\xed\xfe", 0, "Mach-O 32-bit LE"),
    (b"\xcf\xfa\xed\xfe", 0, "Mach-O 64-bit LE"),
    # Archives
    (b"\x50\x4b\x03\x04", 0, "ZIP Archive"),
    (b"\x50\x4b\x05\x06", 0, "ZIP Archive (empty)"),
    (b"\x50\x4b\x07\x08", 0, "ZIP Archive (spanned)"),
    (b"\x52\x61\x72\x21\x1a\x07\x00", 0, "RAR Archive"),
    (b"\x52\x61\x72\x21\x1a\x07\x01", 0, "RAR5 Archive"),
    (b"\x37\x7a\xbc\xaf\x27\x1c", 0, "7-Zip Archive"),
    (b"\x1f\x8b", 0, "GZIP Archive"),
    (b"\x42\x5a\x68", 0, "BZIP2 Archive"),
    (b"\xfd\x37\x7a\x58\x5a\x00", 0, "XZ Archive"),
    (b"\x75\x73\x74\x61\x72\x00", 257, "TAR Archive (POSIX)"),
    (b"\x75\x73\x74\x61\x72\x20\x20\x00", 257, "TAR Archive (GNU)"),
    (b"\x4c\x5a\x49\x50", 0, "LZ4 Archive"),
    (b"\x28\xb5\x2f\xfd", 0, "Zstandard Archive"),
    (b"\x60\xea", 0, "ARJ Archive"),
    (b"\x1a\x0b", 0, "LZH Archive"),
    (b"\x4c\x5a\x48", 0, "LZH Archive"),
    (b"\x21\x3c\x61\x72\x63\x68\x3e", 0, "AR/Debian Package"),
    (b"\x43\x44\x30\x30\x31", 32769, "ISO 9660 CD Image"),
    (b"\x4d\x53\x43\x46", 0, "Microsoft Cabinet"),
    # Documents
    (b"\x25\x50\x44\x46", 0, "PDF Document"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", 0, "OLE Compound Document"),
    (b"\x7b\x5c\x72\x74\x66", 0, "RTF Document"),
    # Images
    (b"\x89\x50\x4e\x47\x0d\x0a\x1a\x0a", 0, "PNG Image"),
    (b"\xff\xd8\xff", 0, "JPEG Image"),
    (b"\x47\x49\x46\x38\x37\x61", 0, "GIF87a Image"),
    (b"\x47\x49\x46\x38\x39\x61", 0, "GIF89a Image"),
    (b"\x52\x49\x46\x46", 0, "RIFF Container"),
    (b"\x42\x4d", 0, "BMP Image"),
    (b"\x00\x00\x01\x00", 0, "ICO Image"),
    (b"\x00\x00\x02\x00", 0, "CUR Image"),
    (b"\x49\x49\x2a\x00", 0, "TIFF Image (LE)"),
    (b"\x4d\x4d\x00\x2a", 0, "TIFF Image (BE)"),
    (b"\x38\x42\x50\x53", 0, "PSD Image"),
    (b"\x00\x00\x00", 4, "HEIC/MP4 Container"),  # ftyp box
    # Scripts/Text signatures
    (b"\x23\x21", 0, "Unix Script (shebang)"),
    (b"\xef\xbb\xbf", 0, "UTF-8 BOM Text"),
    (b"\xff\xfe", 0, "UTF-16 LE Text"),
    (b"\xfe\xff", 0, "UTF-16 BE Text"),
    # Misc
    (b"\x53\x51\x4c\x69\x74\x65\x20\x66\x6f\x72\x6d\x61\x74\x20\x33\x00", 0, "SQLite Database"),
    (b"\x43\x57\x53", 0, "SWF Flash File"),
    (b"\x46\x57\x53", 0, "SWF Flash File (uncompressed)"),
    (b"\x4a\x41\x52\x43\x53\x00", 0, "JARC Archive"),
    (b"\xca\xfe\xba\xbe", 0, "Java Class File"),
    (b"\x4f\x67\x67\x53", 0, "OGG Audio/Video"),
    (b"\x49\x44\x33", 0, "MP3 Audio"),
    (b"\x66\x74\x79\x70", 4, "MP4/M4A/MOV Container"),
    (b"\x4d\x5a\x90\x00", 0, "PE Executable (MZ NE)"),
    (b"\x58\x50\x43\x4f\x4d\x20\x43\x4f\x4d", 0, "XPCom TypeLib"),
    (b"\x50\x4b", 0, "ZIP-Based Format (DOCX/XLSX/APK)"),
]

SCRIPT_EXTENSIONS: dict[str, str] = {
    ".py": "Python Script",
    ".pyw": "Python Script (windowed)",
    ".js": "JavaScript",
    ".mjs": "JavaScript Module",
    ".cjs": "CommonJS Module",
    ".ts": "TypeScript",
    ".ps1": "PowerShell Script",
    ".psm1": "PowerShell Module",
    ".psd1": "PowerShell Data",
    ".ps1xml": "PowerShell XML",
    ".bat": "Batch Script",
    ".cmd": "Command Script",
    ".sh": "Shell Script",
    ".bash": "Bash Script",
    ".zsh": "Zsh Script",
    ".ksh": "Ksh Script",
    ".fish": "Fish Script",
    ".lua": "Lua Script",
    ".vbs": "VBScript",
    ".vbe": "VBScript Encoded",
    ".wsf": "Windows Script File",
    ".wsh": "Windows Script Host",
    ".rb": "Ruby Script",
    ".pl": "Perl Script",
    ".php": "PHP Script",
    ".php3": "PHP Script",
    ".php4": "PHP Script",
    ".php5": "PHP Script",
    ".php7": "PHP Script",
    ".phtml": "PHP Template",
    ".asp": "ASP Script",
    ".aspx": "ASP.NET Script",
    ".jsx": "React JSX",
    ".tsx": "React TSX",
    ".coffee": "CoffeeScript",
    ".r": "R Script",
    ".tcl": "Tcl Script",
    ".awk": "AWK Script",
    ".sed": "Sed Script",
    ".groovy": "Groovy Script",
    ".scala": "Scala Source",
    ".swift": "Swift Source",
    ".go": "Go Source",
    ".jl": "Julia Script",
    ".m": "MATLAB/Objective-C",
    ".applescript": "AppleScript",
    ".scpt": "AppleScript Binary",
    ".hta": "HTML Application",
    ".html": "HTML Document",
    ".htm": "HTML Document",
    ".xml": "XML Document",
    ".xsl": "XSL Stylesheet",
    ".xslt": "XSLT Stylesheet",
    ".jar": "Java Archive",
    ".war": "Web Application Archive",
    ".ear": "Enterprise Archive",
}

EXECUTABLE_EXTENSIONS: dict[str, str] = {
    ".exe": "Windows PE Executable",
    ".dll": "Windows DLL",
    ".sys": "Windows Driver",
    ".drv": "Windows Driver",
    ".ocx": "ActiveX Control",
    ".scr": "Windows Screensaver",
    ".cpl": "Control Panel Applet",
    ".com": "DOS Executable",
    ".elf": "ELF Executable",
    ".so": "Shared Library",
    ".dylib": "macOS Dynamic Library",
    ".apk": "Android Package",
    ".dex": "Dalvik Executable",
    ".msi": "Windows Installer",
    ".msp": "Windows Patch",
    ".mst": "Windows Transform",
    ".appimage": "AppImage Linux App",
    ".deb": "Debian Package",
    ".rpm": "RPM Package",
    ".dmg": "macOS Disk Image",
    ".pkg": "macOS Package",
    ".snap": "Snap Package",
    ".flatpak": "Flatpak App",
    ".xpi": "Firefox Extension",
    ".crx": "Chrome Extension",
    ".class": "Java Class File",
    ".jar": "Java Archive",
    ".war": "Web Application Archive",
    ".pyc": "Python Bytecode",
    ".pyo": "Python Optimized Bytecode",
}

ARCHIVE_EXTENSIONS: dict[str, str] = {
    ".zip": "ZIP Archive",
    ".rar": "RAR Archive",
    ".7z": "7-Zip Archive",
    ".tar": "TAR Archive",
    ".gz": "GZIP Archive",
    ".tgz": "GZIP TAR Archive",
    ".tar.gz": "GZIP TAR Archive",
    ".bz2": "BZIP2 Archive",
    ".tar.bz2": "BZIP2 TAR Archive",
    ".xz": "XZ Archive",
    ".tar.xz": "XZ TAR Archive",
    ".lz4": "LZ4 Archive",
    ".zst": "Zstandard Archive",
    ".iso": "ISO 9660 CD Image",
    ".img": "Disk Image",
    ".cab": "Cabinet Archive",
    ".lzh": "LZH Archive",
    ".arj": "ARJ Archive",
    ".deb": "Debian Package",
}

DOCUMENT_EXTENSIONS: dict[str, str] = {
    ".pdf": "PDF Document",
    ".doc": "Word Document (OLE)",
    ".docx": "Word Document (OOXML)",
    ".docm": "Word Document with Macros",
    ".dot": "Word Template",
    ".dotm": "Word Template with Macros",
    ".xls": "Excel Spreadsheet (OLE)",
    ".xlsx": "Excel Spreadsheet (OOXML)",
    ".xlsm": "Excel Spreadsheet with Macros",
    ".xlam": "Excel Add-in",
    ".xltm": "Excel Template with Macros",
    ".ppt": "PowerPoint Presentation (OLE)",
    ".pptx": "PowerPoint Presentation (OOXML)",
    ".pptm": "PowerPoint with Macros",
    ".ppam": "PowerPoint Add-in",
    ".ppsm": "PowerPoint Show with Macros",
    ".rtf": "Rich Text Format",
    ".odt": "OpenDocument Text",
    ".ods": "OpenDocument Spreadsheet",
    ".odp": "OpenDocument Presentation",
    ".odg": "OpenDocument Drawing",
    ".odf": "OpenDocument Formula",
    ".csv": "CSV File",
    ".txt": "Plain Text",
    ".md": "Markdown",
}

IMAGE_EXTENSIONS: dict[str, str] = {
    ".png": "PNG Image",
    ".jpg": "JPEG Image",
    ".jpeg": "JPEG Image",
    ".gif": "GIF Image",
    ".bmp": "BMP Image",
    ".tif": "TIFF Image",
    ".tiff": "TIFF Image",
    ".webp": "WebP Image",
    ".ico": "ICO Image",
    ".heic": "HEIC Image",
    ".heif": "HEIF Image",
    ".avif": "AVIF Image",
    ".svg": "SVG Image",
    ".psd": "Photoshop Image",
    ".raw": "RAW Image",
    ".cr2": "Canon RAW Image",
    ".nef": "Nikon RAW Image",
}


@dataclass
class FileIdentification:
    """Result of file type identification."""

    extension: str
    mime_type: str
    magic_type: Optional[str]
    detected_type: str
    file_size: int
    is_supported: bool
    rejection_reason: Optional[str]
    is_script: bool = False
    is_executable: bool = False
    is_archive: bool = False
    is_document: bool = False
    is_image: bool = False


async def identify_file(path: Path, max_size: int) -> FileIdentification:
    """Asynchronously identify a file's type using magic bytes, MIME detection, and extension.

    Args:
        path: Path to the file to identify.
        max_size: Maximum allowed file size in bytes. Files exceeding this
            limit will be rejected with an appropriate reason.

    Returns:
        A :class:`FileIdentification` dataclass populated with all detected
        metadata. ``is_supported`` is ``False`` when the file cannot be
        processed (missing, empty, or oversized).
    """
    return await asyncio.to_thread(_identify_sync, path, max_size)


def _identify_sync(path: Path, max_size: int) -> FileIdentification:
    """Synchronously identify a file's type.

    This is the blocking implementation called by :func:`identify_file` via
    ``asyncio.to_thread``.  It performs the following steps in order:

    1. Validates that the file exists and is a regular file.
    2. Rejects empty files and files exceeding *max_size*.
    3. Resolves compound extensions (e.g. ``.tar.gz``).
    4. Obtains a MIME type via ``mimetypes`` and optionally ``python-magic``.
    5. Delegates type-string detection to :func:`_detect_type`.
    6. Computes convenience boolean flags (``is_script``, ``is_executable``,
       ``is_archive``, ``is_document``, ``is_image``).

    Args:
        path: Path to the file.
        max_size: Maximum allowed file size in bytes.

    Returns:
        Populated :class:`FileIdentification` instance.
    """
    if not path.exists() or not path.is_file():
        return FileIdentification(
            extension="",
            mime_type="",
            magic_type=None,
            detected_type="unknown",
            file_size=0,
            is_supported=False,
            rejection_reason="File not found",
        )

    file_size = path.stat().st_size

    if file_size == 0:
        return FileIdentification(
            extension=path.suffix.lower(),
            mime_type="",
            magic_type=None,
            detected_type="unknown",
            file_size=0,
            is_supported=False,
            rejection_reason="File is empty",
        )

    if file_size > max_size:
        return FileIdentification(
            extension=path.suffix.lower(),
            mime_type="",
            magic_type=None,
            detected_type="unknown",
            file_size=file_size,
            is_supported=False,
            rejection_reason=f"File exceeds size limit ({file_size:,} > {max_size:,} bytes)",
        )

    extension = path.suffix.lower()
    # Handle compound extensions like .tar.gz
    name_lower = path.name.lower()
    for compound in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.lz4", ".tar.zst"):
        if name_lower.endswith(compound):
            extension = compound
            break

    mime_type = mimetypes.guess_type(str(path))[0] or "application/octet-stream"

    magic_type: Optional[str] = None
    try:
        import magic  # python-magic; optional dependency

        magic_type = magic.from_file(str(path), mime=False)
        detected_mime = magic.from_file(str(path), mime=True)
        if detected_mime:
            mime_type = detected_mime
    except Exception:
        # python-magic unavailable or failed — continue with mimetypes result
        pass

    detected_type = _detect_type(path, extension, magic_type)

    is_script = extension in SCRIPT_EXTENSIONS or bool(
        magic_type
        and any(
            kw in (magic_type or "").lower()
            for kw in ("script", "python", "ruby", "perl", "shell", "text/")
        )
    )
    is_executable = extension in EXECUTABLE_EXTENSIONS or any(
        t in detected_type for t in ("PE ", "ELF ", "Mach-O", "Java Class")
    )
    is_archive = extension in ARCHIVE_EXTENSIONS or any(
        t in detected_type
        for t in ("Archive", "ZIP", "RAR", "7-Zip", "GZIP", "BZIP2", "XZ", "TAR", "ISO", "Cabinet")
    )
    is_document = extension in DOCUMENT_EXTENSIONS or any(
        t in detected_type for t in ("PDF", "OLE", "RTF", "OpenDocument", "OOXML")
    )
    is_image = extension in IMAGE_EXTENSIONS or any(
        t in detected_type
        for t in ("PNG ", "JPEG ", "GIF", "BMP ", "TIFF", "WebP", "ICO ", "HEIC", "SVG", "PSD")
    )

    return FileIdentification(
        extension=extension,
        mime_type=mime_type,
        magic_type=magic_type,
        detected_type=detected_type,
        file_size=file_size,
        is_supported=True,
        rejection_reason=None,
        is_script=is_script,
        is_executable=is_executable,
        is_archive=is_archive,
        is_document=is_document,
        is_image=is_image,
    )


def _detect_type(path: Path, extension: str, magic_type: Optional[str]) -> str:
    """Detect the file type by checking magic bytes first, then extension, then libmagic.

    Detection priority:
    1. **Magic bytes** — read up to 512 bytes and compare against
       :data:`MAGIC_SIGNATURES`.  Ambiguous signatures (RIFF, ZIP, PE/Java)
       are disambiguated using the file extension.
    2. **Extension maps** — checked in the order: scripts → executables →
       archives → documents → images.
    3. **libmagic output** — the raw string returned by ``python-magic`` if
       available.
    4. **Fallback** — ``"Unknown (<extension>)"`` string.

    Args:
        path: Path to the file (used for reading the header).
        extension: Lower-cased file extension, possibly a compound one such
            as ``.tar.gz``.
        magic_type: Optional raw description string from ``python-magic``.

    Returns:
        Human-readable type string (e.g. ``"ELF Executable"``,
        ``"PDF Document"``, ``"Python Script"``).
    """
    try:
        with open(path, "rb") as fh:
            header = fh.read(512)  # Read enough bytes to cover offset-based signatures

        for sig, offset, type_name in MAGIC_SIGNATURES:
            if len(header) >= offset + len(sig) and header[offset : offset + len(sig)] == sig:
                # --- Disambiguation: PE vs Java Class ---
                if sig == b"\xca\xfe\xba\xbe" and extension == ".class":
                    return "Java Class File"

                # --- Disambiguation: RIFF container sub-types ---
                if sig == b"\x52\x49\x46\x46" and len(header) >= 12:
                    riff_type = header[8:12]
                    if riff_type == b"WEBP":
                        return "WebP Image"
                    elif riff_type == b"AVI ":
                        return "AVI Video"
                    elif riff_type == b"WAVE":
                        return "WAV Audio"

                # --- Disambiguation: ZIP-based office / app formats ---
                if sig in (b"\x50\x4b\x03\x04", b"\x50\x4b"):
                    if extension in (".docx", ".docm"):
                        return "Word Document (OOXML)"
                    if extension in (".xlsx", ".xlsm"):
                        return "Excel Spreadsheet (OOXML)"
                    if extension in (".pptx", ".pptm"):
                        return "PowerPoint Presentation (OOXML)"
                    if extension == ".apk":
                        return "Android Package (APK)"
                    if extension == ".jar":
                        return "Java Archive (JAR)"
                    if extension == ".odt":
                        return "OpenDocument Text"
                    if extension == ".ods":
                        return "OpenDocument Spreadsheet"
                    if extension == ".odp":
                        return "OpenDocument Presentation"

                # --- Disambiguation: MP4 / HEIC / M4A ftyp box ---
                if type_name == "HEIC/MP4 Container" or (sig == b"\x66\x74\x79\x70" and offset == 4):
                    if extension in (".heic", ".heif"):
                        return "HEIC Image"
                    if extension == ".m4a":
                        return "M4A Audio"
                    return "MP4/MOV Video"

                return type_name
    except Exception:
        pass

    # Fall back to extension-based lookup
    for ext_map in (
        SCRIPT_EXTENSIONS,
        EXECUTABLE_EXTENSIONS,
        ARCHIVE_EXTENSIONS,
        DOCUMENT_EXTENSIONS,
        IMAGE_EXTENSIONS,
    ):
        if extension in ext_map:
            return ext_map[extension]

    # Last resort: raw libmagic description
    if magic_type:
        return magic_type

    return f"Unknown ({extension or 'no extension'})"
