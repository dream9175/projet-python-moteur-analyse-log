"""Lit plusieurs sources ligne par ligne avec un tampon de taille bornée."""

from collections.abc import Generator, Iterable
from pathlib import Path
import sys
from typing import TextIO


def _check_line_limit(max_line_length: int) -> None:
    if (
        type(max_line_length) is not int
        or not 1 <= max_line_length <= sys.maxsize - 2
    ):
        raise ValueError("max_line_length is outside the supported range")


def read_stream(
    stream: TextIO, max_line_length: int = 65536
) -> Generator[str, None, None]:
    """Fournit les lignes d'un flux sans en prendre la propriété.

    Une ligne trop longue est représentée par un préfixe que le parseur
    rejettera une seule fois. Le reste est lu par blocs bornés. Ce générateur
    ne ferme jamais le flux fourni, même s'il est interrompu avant la fin.
    """
    _check_line_limit(max_line_length)
    while True:
        line = stream.readline(max_line_length + 2)
        if not line:
            break
        content = line.rstrip("\r\n")
        if len(content) > max_line_length:
            while line and not line.endswith("\n"):
                line = stream.readline(max_line_length + 2)
            yield content[:max_line_length + 1]
        else:
            yield content


def read_file(
    path: str | Path, max_line_length: int = 65536,
) -> Generator[str, None, None]:
    """Lit un fichier UTF-8 à la demande et le ferme en fin de parcours.

    L'encodage utf-8-sig accepte aussi un éventuel BOM. Fermer ce générateur
    avant la fin ferme également le fichier qu'il a ouvert.
    """
    _check_line_limit(max_line_length)
    with Path(path).open("r", encoding="utf-8-sig") as stream:
        for line in read_stream(stream, max_line_length):
            yield line


def read_sources(
    sources: Iterable[str | Path | TextIO], max_line_length: int = 65536
) -> Generator[str, None, None]:
    """Enchaîne les sources avec yield from, une seule ouverte à la fois."""
    _check_line_limit(max_line_length)
    for source in sources:
        if isinstance(source, (str, Path)):
            yield from read_file(source, max_line_length)
        else:
            yield from read_stream(source, max_line_length)
