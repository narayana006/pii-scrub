"""The vault maps placeholders back to the original values."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Iterable, Iterator, Union

PLACEHOLDER_RE = re.compile(r"<([A-Z][A-Z0-9_]*?)_(\d+)>")
FORMAT_VERSION = 1

# A placeholder that may still be arriving: "<", "<EMA", "<EMAIL_", "<EMAIL_12".
_PARTIAL_TAIL_RE = re.compile(r"<[A-Z0-9_]*\Z")
_MAX_HELD = 64


class Vault:
    """Holds the placeholder-to-original mapping for one or more scrub calls.

    The same original value always gets the same placeholder, so a model can
    still tell that two mentions refer to the same thing. The vault contains
    the real sensitive values: keep it on your side and never send it along.
    """

    def __init__(self) -> None:
        self._originals: dict[str, str] = {}
        self._placeholders: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}

    def placeholder_for(self, label: str, value: str) -> str:
        """Return the placeholder for ``value``, creating one if needed."""
        key = (label, value)
        existing = self._placeholders.get(key)
        if existing is not None:
            return existing
        number = self._counters.get(label, 0) + 1
        self._counters[label] = number
        placeholder = f"<{label}_{number}>"
        self._originals[placeholder] = value
        self._placeholders[key] = placeholder
        return placeholder

    def restore(self, text: str) -> str:
        """Swap every known placeholder in ``text`` for its original value.

        Placeholders that are not in this vault are left untouched.
        """
        return PLACEHOLDER_RE.sub(
            lambda match: self._originals.get(match.group(0), match.group(0)), text
        )

    def stream_restorer(self) -> "StreamRestorer":
        """Return an object that restores placeholders in chunked model output."""
        return StreamRestorer(self)

    def restore_stream(self, chunks: Iterable[str]) -> Iterator[str]:
        """Restore placeholders in an iterable of text chunks, lazily.

        Placeholders split across chunk boundaries are handled; text is only
        held back while the end of a chunk could still turn into a placeholder.
        """
        restorer = StreamRestorer(self)
        for chunk in chunks:
            out = restorer.feed(chunk)
            if out:
                yield out
        tail = restorer.flush()
        if tail:
            yield tail

    def __len__(self) -> int:
        return len(self._originals)

    def __contains__(self, placeholder: object) -> bool:
        return placeholder in self._originals

    def __getitem__(self, placeholder: str) -> str:
        return self._originals[placeholder]

    def __iter__(self) -> Iterator[str]:
        return iter(self._originals)

    def items(self) -> list[tuple[str, str]]:
        """``(placeholder, original)`` pairs in the order they were created."""
        return list(self._originals.items())

    def counts(self) -> dict[str, int]:
        """Number of distinct values stored per label."""
        return dict(self._counters)

    def to_dict(self) -> dict:
        return {"version": FORMAT_VERSION, "entries": dict(self._originals)}

    @classmethod
    def from_dict(cls, data: dict) -> "Vault":
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            raise ValueError("not a pii-scrub vault: missing 'entries' mapping")
        vault = cls()
        for placeholder, original in data["entries"].items():
            match = PLACEHOLDER_RE.fullmatch(placeholder)
            if match is None or not isinstance(original, str):
                raise ValueError(f"invalid vault entry {placeholder!r}")
            label, number = match.group(1), int(match.group(2))
            vault._originals[placeholder] = original
            vault._placeholders[(label, original)] = placeholder
            vault._counters[label] = max(vault._counters.get(label, 0), number)
        return vault

    def save(self, path: Union[str, Path]) -> None:
        """Write the vault as JSON, readable only by the current user."""
        path = Path(path)
        payload = json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)

    @classmethod
    def load(cls, path: Union[str, Path]) -> "Vault":
        with open(path, encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))


class StreamRestorer:
    """Incrementally restores placeholders in text that arrives in pieces.

    Call :meth:`feed` with each chunk and write out what it returns, then call
    :meth:`flush` once at the end to release anything still held back.
    """

    def __init__(self, vault: Vault) -> None:
        self._vault = vault
        self._held = ""

    def feed(self, chunk: str) -> str:
        text = self._held + chunk
        self._held = ""
        match = _PARTIAL_TAIL_RE.search(text)
        if match is not None and len(text) - match.start() <= _MAX_HELD:
            self._held = text[match.start():]
            text = text[: match.start()]
        return self._vault.restore(text)

    def flush(self) -> str:
        text, self._held = self._held, ""
        return self._vault.restore(text)
