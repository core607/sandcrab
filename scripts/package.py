"""Package the native installer and write release checksums for public distribution."""
import hashlib
from pathlib import Path
import sys
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo


def package(directory, entrypoint, arch='x86_64'):
    if arch not in ('x86_64', 'aarch64'):
        raise ValueError(f'Unsupported release architecture: {arch}')
    files = ['sandcrab', 'sandcrab-native', 'sandcrab-agent', 'sb', 'bwrap', 'bwrap-notices.txt', 'bwrap-source.tar.xz', 'LICENSE', 'THREAT-MODEL.md',
             'THIRD-PARTY-NOTICES.txt', 'rust-library-copyright.html']
    archive = directory / f'sandcrab-linux-{arch}.zip'
    with ZipFile(archive, 'x') as bundle:
        for path in [entrypoint, *(directory / name for name in files)]:
            entry = ZipInfo(path.name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = 0o100644 << 16
            bundle.writestr(entry, path.read_bytes(), compress_type=ZIP_DEFLATED)
    with (directory / 'SHA256SUMS').open('x', encoding='utf-8') as checksums:
        for name in [*files, archive.name]:
            checksums.write(hashlib.sha256((directory / name).read_bytes()).hexdigest() + '  ' + name + '\n')


if __name__ == '__main__':
    package(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else 'x86_64')
