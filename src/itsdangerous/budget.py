from __future__ import annotations

import contextlib
import threading
import typing as t

from .exc import BadPayload


def _validate_limit(name: str, value: t.Any) -> int:
    """Validate a byte limit passed to :class:`DecodeBudget`.

    Limits must be positive integers. ``bool`` is rejected even though it
    is a subclass of ``int``, and any other type (including ``float`` and
    ``str``) raises :exc:`ValueError` rather than :exc:`TypeError`.
    """
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(
            f"{name} must be a positive integer, got {type(value).__name__!r}"
        )

    if value <= 0:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")

    return value


class DecodeBudget:
    """A shared budget for the decoded payloads of one or more
    serializers.

    Pass a single instance as ``decode_budget`` to any of
    :class:`~itsdangerous.serializer.Serializer`,
    :class:`~itsdangerous.timed.TimedSerializer`,
    :class:`~itsdangerous.url_safe.URLSafeSerializer`, or
    :class:`~itsdangerous.url_safe.URLSafeTimedSerializer`. All serializers
    sharing the budget count their in-progress decoded payloads against the
    same limits, including when they are used from multiple threads.

    :param max_payload_bytes: Maximum number of decoded payload bytes a
        single call may pass to the data serializer's ``loads`` method.
        The value must be a positive integer and must not be greater than
        ``max_inflight_bytes``. A payload whose size is exactly this limit
        is allowed.
    :param max_inflight_bytes: Maximum total number of decoded payload
        bytes reserved by calls that are currently decoding through the
        budget. The value must be a positive integer.

    A call reserves the exact size of its decoded payload before the
    custom ``serializer.loads`` callback runs and releases it when the
    entry point returns or raises. If the payload is larger than
    ``max_payload_bytes`` or the remaining capacity cannot hold its exact
    size, the call fails with :class:`~itsdangerous.exc.BadPayload` without
    invoking the decoder. Acquiring capacity is non-blocking: a call that
    cannot fit fails immediately rather than waiting for another decode to
    finish, so a slow or stuck decoder only holds its own reservation.

    .. versionadded:: 2.3
    """

    def __init__(self, max_payload_bytes: int, max_inflight_bytes: int) -> None:
        self.max_payload_bytes = _validate_limit("max_payload_bytes", max_payload_bytes)
        self.max_inflight_bytes = _validate_limit(
            "max_inflight_bytes", max_inflight_bytes
        )

        if self.max_payload_bytes > self.max_inflight_bytes:
            raise ValueError(
                "max_payload_bytes must be less than or equal to max_inflight_bytes"
            )

        #: Guards :attr:`_inflight_bytes`. It is never held while the
        #: business decoder runs, so a blocked callback does not prevent
        #: other threads from reserving or releasing capacity.
        self._lock = threading.Lock()
        self._inflight_bytes = 0

    @property
    def inflight_bytes(self) -> int:
        """The number of decoded payload bytes currently reserved by
        calls using this budget.
        """
        with self._lock:
            return self._inflight_bytes

    @contextlib.contextmanager
    def acquire(self, size: int) -> t.Iterator[None]:
        """Reserve exactly ``size`` bytes for the duration of the
        context.

        Raises :class:`~itsdangerous.exc.BadPayload` if ``size`` exceeds
        the per-call limit or the total limit would be exceeded. The
        reservation is released when the context exits, including on an
        exception raised by the decoder.
        """
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            # Internal callers always pass the length of the decoded
            # payload, but keep the accounting invariant explicit.
            raise ValueError(f"size must be a non-negative integer, got {size!r}")

        with self._lock:
            if size > self.max_payload_bytes:
                raise BadPayload(
                    f"Payload of {size} bytes exceeds the decode budget's "
                    f"max_payload_bytes of {self.max_payload_bytes} bytes."
                )

            if self._inflight_bytes + size > self.max_inflight_bytes:
                raise BadPayload(
                    f"Decoding a {size}-byte payload would exceed the decode "
                    f"budget's max_inflight_bytes of "
                    f"{self.max_inflight_bytes} bytes; "
                    f"{self._inflight_bytes} bytes are currently in flight."
                )

            self._inflight_bytes += size

        try:
            yield
        finally:
            with self._lock:
                self._inflight_bytes -= size
