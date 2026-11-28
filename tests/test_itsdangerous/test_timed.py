import threading
import time
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from functools import partial

import pytest
from freezegun import freeze_time

from itsdangerous.exc import BadSignature
from itsdangerous.exc import BadTimeSignature
from itsdangerous.exc import SignatureExpired
from itsdangerous.signer import Signer
from itsdangerous.timed import TimedSerializer
from itsdangerous.timed import TimestampSigner
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_signer import TestSigner


class FreezeMixin:
    """Fixtures for tests that depend on the current time.

    ``ts`` is the frozen time. ``freeze`` is the object returned by
    :func:`freezegun.freeze_time`; call ``freeze.tick(...)`` to move time
    forward. Combine this mixin with a test class whose serializer or
    signer fixtures use :meth:`TimestampSigner.get_timestamp`, and it
    freezes time for every test in the class.

    For a test that should start at a different time, use
    ``freeze_time`` directly, either as a context manager or by marking
    the test.

    .. code-block:: python

        with freeze_time("2011-06-24"):
            ...

        @freeze_time("2011-06-24")
        def test_example():
            ...
    """

    @pytest.fixture()
    def ts(self):
        return datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    @pytest.fixture(autouse=True)
    def freeze(self, ts):
        with freeze_time(ts) as ft:
            yield ft


class TestTimestampSigner(FreezeMixin, TestSigner):
    @pytest.fixture()
    def signer_factory(self):
        return partial(TimestampSigner, secret_key="secret-key")

    def test_max_age(self, signer, ts, freeze):
        signed = signer.sign("value")
        freeze.tick()
        assert signer.unsign(signed, max_age=10) == b"value"
        freeze.tick(timedelta(seconds=10))

        with pytest.raises(SignatureExpired) as exc_info:
            signer.unsign(signed, max_age=10)

        assert exc_info.value.date_signed == ts

    def test_return_timestamp(self, signer, ts):
        signed = signer.sign("value")
        assert signer.unsign(signed, return_timestamp=True) == (b"value", ts)

    def test_timestamp_missing(self, signer):
        other = Signer("secret-key")
        signed = other.sign("value")

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "missing" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_malformed_timestamp(self, signer):
        other = Signer("secret-key")
        signed = other.sign(b"value.____________")

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "Malformed" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_malformed_future_timestamp(self, signer):
        signed = b"value.TgPVoaGhoQ.AGBfQ6G6cr07byTRt0zAdPljHOY"

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert "Malformed" in str(exc_info.value)
        assert exc_info.value.date_signed is None

    def test_future_age(self, signer):
        signed = signer.sign("value")

        with freeze_time("1971-05-31"):
            with pytest.raises(SignatureExpired) as exc_info:
                signer.unsign(signed, max_age=10)

        assert isinstance(exc_info.value.date_signed, datetime)

    def test_sig_error_date_signed(self, signer):
        signed = signer.sign("my string").replace(b"my", b"other", 1)

        with pytest.raises(BadTimeSignature) as exc_info:
            signer.unsign(signed)

        assert isinstance(exc_info.value.date_signed, datetime)


class TestTimedSerializer(FreezeMixin, TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(TimedSerializer, secret_key="secret_key")

    def test_max_age(self, serializer, value, ts, freeze):
        signed = serializer.dumps(value)
        freeze.tick()
        assert serializer.loads(signed, max_age=10) == value
        freeze.tick(timedelta(seconds=10))

        with pytest.raises(SignatureExpired) as exc_info:
            serializer.loads(signed, max_age=10)

        assert exc_info.value.date_signed == ts
        assert serializer.load_payload(exc_info.value.payload) == value

    def test_return_payload(self, serializer, value, ts):
        signed = serializer.dumps(value)
        assert serializer.loads(signed, return_timestamp=True) == (value, ts)

    def test_loads_with_source(self, serializer, value, ts):
        signed = serializer.dumps(value)
        payload, source = serializer.loads_with_source(signed)

        assert payload == value
        assert source.is_latest
        assert serializer.loads(signed) == payload

        # return_timestamp is forwarded to loads, and the source is still
        # the second item.
        payload, source = serializer.loads_with_source(signed, return_timestamp=True)

        assert payload == (value, ts)
        assert source.is_latest

    def test_loads_with_source_old_key(self, value, ts):
        old = TimedSerializer("old-key")
        serializer = TimedSerializer(["old-key", "new-key"])
        signed = old.dumps(value)

        payload, source = serializer.loads_with_source(signed)

        assert payload == value
        assert source.key_index == 0
        assert not source.is_latest

    def test_reissue_preserves_timestamp(self, value, ts, freeze):
        old = TimedSerializer("old-key")
        serializer = TimedSerializer(["old-key", "new-key"])
        signed = old.dumps(value)

        freeze.tick(timedelta(seconds=100))
        reissued = serializer.reissue(signed)

        assert reissued != signed
        assert serializer.loads(reissued, return_timestamp=True) == (value, ts)

    def test_reissue_latest_unchanged(self, serializer, value, freeze):
        signed = serializer.dumps(value)
        freeze.tick(timedelta(seconds=100))
        assert serializer.reissue(signed) == signed

    def test_reissue_expired(self, value, ts, freeze):
        old = TimedSerializer("old-key")
        serializer = TimedSerializer(["old-key", "new-key"])
        signed = old.dumps(value)

        freeze.tick(timedelta(seconds=100))

        with pytest.raises(SignatureExpired) as exc_info:
            serializer.reissue(signed, max_age=10)

        assert exc_info.value.date_signed == ts

    def test_reissue_does_not_extend_lifetime(self, value, freeze):
        old = TimedSerializer("old-key")
        serializer = TimedSerializer(["old-key", "new-key"])
        signed = old.dumps(value)

        freeze.tick(timedelta(seconds=100))
        reissued = serializer.reissue(signed)

        # The reissued token keeps the original age, so it expires at the
        # same time as the original token would have.
        assert serializer.loads(reissued, max_age=100) == value

        with pytest.raises(SignatureExpired):
            serializer.loads(reissued, max_age=99)

    def test_reissue_future_timestamp(self, value, freeze):
        old = TimedSerializer("old-key")
        serializer = TimedSerializer(["old-key", "new-key"])
        signed = old.dumps(value)

        with freeze_time(ts := datetime(2011, 6, 23, tzinfo=timezone.utc)):
            with pytest.raises(SignatureExpired) as exc_info:
                serializer.reissue(signed)

        assert exc_info.value.date_signed == ts.replace(
            day=24, hour=0, minute=9, second=5
        )

    def test_reissue_bad_signature(self, serializer, value):
        with pytest.raises(BadSignature):
            serializer.reissue(serializer.dumps(value)[:-1])

    def test_reissue_thread_safety(self, serializer_factory, ts, freeze):
        serializer = serializer_factory(secret_key=["old-key", "new-key"])
        tokens: list[tuple[int, str]] = []

        old = serializer_factory(secret_key="old-key")

        # Sign one token per second, all from the old key, so each token
        # has a distinct timestamp.
        for offset in range(16):
            freeze.move_to(ts + timedelta(seconds=offset))
            tokens.append((offset, old.dumps(offset)))

        results: dict[int, int] = {}
        errors: list[BaseException] = []

        def worker(offset: int, signed: str) -> None:
            try:
                for _ in range(20):
                    reissued = serializer.reissue(signed)
                    _, timestamp = serializer.loads(reissued, return_timestamp=True)
                    results[offset] = int(timestamp.timestamp())
            except BaseException as e:  # noqa: BLE001
                errors.append(e)

        threads = [
            threading.Thread(target=worker, args=(offset, signed))
            for offset, signed in tokens
        ]

        for thread in threads:
            thread.start()

        for thread in threads:
            thread.join()

        assert errors == []

        # Each reissued token kept the timestamp of the token it came
        # from, with no bleed between threads.
        for offset, _ in tokens:
            assert results[offset] == int(ts.timestamp()) + offset

    def test_reissue_overridden_get_timestamp(self, value, ts, freeze):
        offset = 5

        class CustomSigner(TimestampSigner):
            def get_timestamp(self) -> int:
                return int(time.time()) + offset

        serializer = TimedSerializer(["old-key", "new-key"], signer=CustomSigner)
        old = TimedSerializer("old-key", signer=CustomSigner)
        signed = old.dumps(value)
        signed_at = ts + timedelta(seconds=offset)

        freeze.tick(timedelta(seconds=100))
        reissued = serializer.reissue(signed)

        # The token was signed by the overridden get_timestamp, and the
        # reissued token keeps that exact timestamp.
        assert serializer.loads(reissued, return_timestamp=True) == (
            value,
            signed_at,
        )

    def test_reissue_overridden_sign(self, value, ts, freeze):
        class RecordingSigner(TimestampSigner):
            signed_values: list[bytes] = []

            def sign(self, value):
                type(self).signed_values.append(value)
                return super().sign(value)

        old = TimedSerializer("old-key", signer=RecordingSigner)
        serializer = TimedSerializer(["old-key", "new-key"], signer=RecordingSigner)
        signed = old.dumps(value)
        RecordingSigner.signed_values.clear()

        freeze.tick(timedelta(seconds=100))
        reissued = serializer.reissue(signed)

        # The overridden sign method was called with the unsigned payload,
        # and the resulting token keeps the original timestamp.
        assert RecordingSigner.signed_values == [serializer.dump_payload(value)]
        assert serializer.loads(reissued, return_timestamp=True) == (value, ts)
