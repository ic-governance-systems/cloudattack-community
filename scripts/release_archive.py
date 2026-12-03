"""Safe extraction of one root executable from a verified release archive."""
import shutil
import stat
import tarfile
import zipfile
from pathlib import Path, PurePosixPath


def _safe_names(names: list[str]) -> None:
    normalized = set()
    for name in names:
        path = PurePosixPath(name.replace("\\", "/"))
        if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
            raise ValueError("release archive contains an unsafe path")
        normalized_name = path.as_posix()
        if normalized_name in normalized:
            raise ValueError("release archive contains a duplicate path")
        normalized.add(normalized_name)


def _copy_member(source, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with source, output.open("xb") as destination:
        shutil.copyfileobj(source, destination)
    output.chmod(0o555)


def extract_executable(archive: Path, output: Path, executable_name: str = "cloudattack") -> None:
    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as package:
            members = package.infolist()
            _safe_names([item.filename for item in members])
            for item in members:
                mode = item.external_attr >> 16
                file_type = stat.S_IFMT(mode)
                if file_type not in {0, stat.S_IFREG, stat.S_IFDIR}:
                    raise ValueError("release archive contains a link or special file")
            executables = [item for item in members if item.filename == executable_name and not item.is_dir()]
            if len(executables) != 1:
                raise ValueError("release archive must contain exactly one root executable")
            _copy_member(package.open(executables[0], "r"), output)
        return

    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        _safe_names([item.name for item in members])
        if any(not item.isfile() and not item.isdir() for item in members):
            raise ValueError("release archive contains a link or special file")
        executables = [item for item in members if item.name == executable_name and item.isfile()]
        if len(executables) != 1:
            raise ValueError("release archive must contain exactly one root executable")
        source = package.extractfile(executables[0])
        if source is None:
            raise ValueError("release executable could not be read")
        _copy_member(source, output)
