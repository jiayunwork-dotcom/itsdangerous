from __future__ import annotations

import typing as t
import zlib

from ._json import _CompactJSON
from .encoding import base64_decode
from .encoding import base64_encode
from .exc import BadPayload
from .serializer import _PDataSerializer
from .serializer import Serializer
from .timed import TimedSerializer


class _PayloadExpansionTooLarge(Exception):
    """Raised internally by :func:`_decompress_bounded` when the
    decompressed output crosses the configured per-call byte limit.
    """


def _decompress_bounded(data: bytes, limit: int, chunk_size: int = 65536) -> bytes:
    """Decompress ``data`` while never producing more than ``limit``
    bytes.

    The stream is decompressed in fixed-size chunks and the accumulated
    output is checked after each chunk, so a small compressed token that
    expands into a very large payload is rejected as soon as the limit is
    crossed instead of being fully expanded into memory first.

    :raises _PayloadExpansionTooLarge: if the decompressed size would be
        greater than ``limit``.
    """
    decompressor = zlib.decompressobj()
    expanded = bytearray()
    remaining = data

    while remaining:
        piece = decompressor.decompress(remaining, chunk_size)

        if piece:
            expanded.extend(piece)

            if len(expanded) > limit:
                raise _PayloadExpansionTooLarge

        # Input left unconsumed because the output chunk reached the
        # maximum length is fed back in the next iteration.
        remaining = decompressor.unconsumed_tail

    piece = decompressor.flush()

    if piece:
        expanded.extend(piece)

        if len(expanded) > limit:
            raise _PayloadExpansionTooLarge

    return bytes(expanded)


class URLSafeSerializerMixin(Serializer[str]):
    """Mixed in with a regular serializer it will attempt to zlib
    compress the string to make it shorter if necessary. It will also
    base64 encode the string so that it can safely be placed in a URL.
    """

    default_serializer: _PDataSerializer[str] = _CompactJSON

    def load_payload(
        self,
        payload: bytes,
        *args: t.Any,
        serializer: t.Any | None = None,
        **kwargs: t.Any,
    ) -> t.Any:
        decompress = False

        if payload.startswith(b"."):
            payload = payload[1:]
            decompress = True

        try:
            decoded = base64_decode(payload)
        except Exception as e:
            raise BadPayload(
                "Could not base64 decode the payload because of an exception",
                original_error=e,
            ) from e

        if decompress:
            budget = self.decode_budget

            if budget is None:
                try:
                    json = zlib.decompress(decoded)
                except Exception as e:
                    raise BadPayload(
                        "Could not zlib decompress the payload before "
                        "decoding the payload",
                        original_error=e,
                    ) from e
            else:
                limit = budget.max_payload_bytes

                try:
                    # Count the actual expanded size. Decompression stops
                    # at the per-call limit, so an over-limit compressed
                    # payload is rejected without a full expansion. The
                    # base implementation then reserves the exact length
                    # against both budget limits before the decoder runs.
                    json = _decompress_bounded(decoded, limit)
                except _PayloadExpansionTooLarge:
                    raise BadPayload(
                        "Could not decompress the payload because its expanded "
                        "size exceeds the decode budget's max_payload_bytes "
                        f"of {limit} bytes."
                    ) from None
                except Exception as e:
                    raise BadPayload(
                        "Could not zlib decompress the payload before "
                        "decoding the payload",
                        original_error=e,
                    ) from e
        else:
            json = decoded

        return super().load_payload(json, *args, **kwargs)

    def dump_payload(self, obj: t.Any) -> bytes:
        json = super().dump_payload(obj)
        is_compressed = False
        compressed = zlib.compress(json)

        if len(compressed) < (len(json) - 1):
            json = compressed
            is_compressed = True

        base64d = base64_encode(json)

        if is_compressed:
            base64d = b"." + base64d

        return base64d


class URLSafeSerializer(URLSafeSerializerMixin, Serializer[str]):
    """Works like :class:`.Serializer` but dumps and loads into a URL
    safe string consisting of the upper and lowercase character of the
    alphabet as well as ``'_'``, ``'-'`` and ``'.'``.
    """


class URLSafeTimedSerializer(URLSafeSerializerMixin, TimedSerializer[str]):
    """Works like :class:`.TimedSerializer` but dumps and loads into a
    URL safe string consisting of the upper and lowercase character of
    the alphabet as well as ``'_'``, ``'-'`` and ``'.'``.
    """
