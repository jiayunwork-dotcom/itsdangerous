"""Tests for the shared :class:`itsdangerous.DecodeBudget`."""

from __future__ import annotations

import json
import threading
import zlib
from io import BytesIO

import pytest
from freezegun import freeze_time

from itsdangerous import DecodeBudget
from itsdangerous._json import _CompactJSON
from itsdangerous.exc import BadPayload
from itsdangerous.exc import BadSignature
from itsdangerous.exc import SignatureExpired
from itsdangerous.serializer import Serializer
from itsdangerous.timed import TimedSerializer
from itsdangerous.url_safe import _decompress_bounded
from itsdangerous.url_safe import _PayloadExpansionTooLarge
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer

SERIALIZER_CLASSES = [
    Serializer,
    TimedSerializer,
    URLSafeSerializer,
    URLSafeTimedSerializer,
]


class RecordingSerializer:
    """A JSON serializer that records every ``loads`` call."""

    def __init__(self) -> None:
        self.loads_calls: list[object] = []

    def dumps(self, obj: object, **kwargs: object) -> str:
        return json.dumps(obj)

    def loads(self, payload: str | bytes) -> object:
        self.loads_calls.append(payload)
        if isinstance(payload, bytes):
            payload = payload.decode("utf-8")

        return json.loads(payload)


class TestDecodeBudgetValidation:
    @pytest.mark.parametrize(
        ("payload_limit", "inflight_limit"),
        [(1, 1), (1, 2), (10, 10), (100, 1000), (10**9, 10**9)],
    )
    def test_valid_limits(self, payload_limit, inflight_limit):
        budget = DecodeBudget(payload_limit, inflight_limit)
        assert budget.max_payload_bytes == payload_limit
        assert budget.max_inflight_bytes == inflight_limit
        assert budget.inflight_bytes == 0

    @pytest.mark.parametrize(
        ("payload_limit", "inflight_limit"),
        [
            (0, 10),
            (-1, 10),
            (10, 0),
            (10, -1),
            (True, 10),
            (False, 10),
            (10, True),
            (10, False),
            ("10", 100),
            (10, "100"),
            (1.5, 100),
            (10, 1.5),
            (None, 100),
            (10, None),
            (b"10", 100),
            ([10], 100),
        ],
    )
    def test_invalid_limits_raise_value_error(self, payload_limit, inflight_limit):
        # Wrong types and non-positive values are reported as ValueError,
        # not TypeError, matching the constructor contract.
        with pytest.raises(ValueError):
            DecodeBudget(payload_limit, inflight_limit)

    def test_payload_limit_cannot_exceed_inflight_limit(self):
        with pytest.raises(ValueError):
            DecodeBudget(11, 10)

        # Equality is allowed: a single maximum-size payload can use the
        # whole total budget.
        budget = DecodeBudget(10, 10)
        assert budget.max_payload_bytes == budget.max_inflight_bytes

    def test_budget_releases_every_reservation(self):
        budget = DecodeBudget(10, 10)

        with budget.acquire(4):
            assert budget.inflight_bytes == 4

            with budget.acquire(6):
                assert budget.inflight_bytes == 10

        assert budget.inflight_bytes == 0

        with pytest.raises(BadPayload):
            with budget.acquire(11):
                pass

        assert budget.inflight_bytes == 0


class TestSerializerBudgetParameter:
    @pytest.mark.parametrize("cls", SERIALIZER_CLASSES)
    def test_budget_accepted_by_all_four_classes(self, cls):
        budget = DecodeBudget(1000, 1000)
        serializer = cls("secret-key", decode_budget=budget)
        assert serializer.decode_budget is budget

    @pytest.mark.parametrize("cls", SERIALIZER_CLASSES)
    def test_none_is_the_default(self, cls):
        serializer = cls("secret-key")
        assert serializer.decode_budget is None
        assert cls("secret-key", decode_budget=None).decode_budget is None

    @pytest.mark.parametrize("cls", SERIALIZER_CLASSES)
    def test_wrong_budget_type_raises_value_error(self, cls):
        with pytest.raises(ValueError):
            cls("secret-key", decode_budget=object())  # type: ignore[arg-type]

        with pytest.raises(ValueError):
            cls("secret-key", decode_budget="budget")  # type: ignore[arg-type]

    def test_budget_is_shared_between_instances(self):
        budget = DecodeBudget(500, 500)
        first = Serializer("one", decode_budget=budget)
        second = URLSafeSerializer("two", decode_budget=budget)

        assert first.decode_budget is budget
        assert second.decode_budget is budget

        assert first.loads(first.dumps({"a": 1})) == {"a": 1}
        assert second.loads(second.dumps({"b": 2})) == {"b": 2}
        assert budget.inflight_bytes == 0


class TestBudgetEntryCoverage:
    @pytest.mark.parametrize("cls", SERIALIZER_CLASSES)
    def test_payload_exactly_at_single_limit_passes(self, cls):
        serializer = cls("secret-key")
        value = {"id": 42}
        token = serializer.dumps(value)

        # The counted size is the serialized payload handed to the data
        # decoder: compact JSON for the URL-safe classes, JSON with default
        # spacing for the plain classes.
        size = len(serializer.serializer.dumps(value).encode("utf-8"))
        budget = DecodeBudget(size, size)
        bounded = cls("secret-key", decode_budget=budget)

        assert bounded.loads(token) == value
        payload, source = bounded.loads_with_source(token)
        assert payload == value
        assert source.is_latest
        assert budget.inflight_bytes == 0

    @pytest.mark.parametrize("cls", SERIALIZER_CLASSES)
    def test_payload_one_byte_over_single_limit_rejects_every_entry(self, cls):
        serializer = cls("secret-key")
        value = {"id": 42}
        token = serializer.dumps(value)
        size = len(serializer.serializer.dumps(value).encode("utf-8"))

        budget = DecodeBudget(size - 1, size)
        bounded = cls("secret-key", decode_budget=budget)
        token_bytes = token.encode("utf-8") if isinstance(token, str) else token

        with pytest.raises(BadPayload):
            bounded.loads(token)

        with pytest.raises(BadPayload):
            bounded.loads_with_source(token)

        # A latest-key token would normally be returned unchanged by
        # reissue; the budget check still runs before that shortcut.
        with pytest.raises(BadPayload):
            bounded.reissue(token)

        with pytest.raises(BadPayload):
            bounded.load(BytesIO(token_bytes))

        assert bounded.loads_unsafe(token) == (False, None)
        assert bounded.load_unsafe(BytesIO(token_bytes)) == (False, None)
        assert budget.inflight_bytes == 0

    @pytest.mark.parametrize("cls", SERIALIZER_CLASSES)
    def test_budget_rejection_does_not_call_business_decoder(self, cls):
        recorder = RecordingSerializer()
        value = {"id": 42}
        unbounded = cls("secret-key", serializer=recorder)
        token = unbounded.dumps(value)
        size = len(recorder.dumps(value).encode("utf-8"))
        recorder.loads_calls.clear()

        budget = DecodeBudget(size - 1, size)
        bounded = cls("secret-key", serializer=recorder, decode_budget=budget)
        token_bytes = token.encode("utf-8") if isinstance(token, str) else token

        with pytest.raises(BadPayload):
            bounded.loads(token)
        with pytest.raises(BadPayload):
            bounded.loads_with_source(token)
        with pytest.raises(BadPayload):
            bounded.reissue(token)
        with pytest.raises(BadPayload):
            bounded.load(BytesIO(token_bytes))

        assert bounded.loads_unsafe(token) == (False, None)
        assert bounded.load_unsafe(BytesIO(token_bytes)) == (False, None)

        # The custom decoder must never run for a budget rejection.
        assert recorder.loads_calls == []
        assert budget.inflight_bytes == 0

    def test_reissue_old_key_token_is_checked(self):
        value = "x" * 20
        old = Serializer("old-key")
        token = old.dumps(value)
        size = len(old.serializer.dumps(value).encode("utf-8"))

        budget = DecodeBudget(size - 1, size)
        rotated = Serializer(["old-key", "new-key"], decode_budget=budget)

        with pytest.raises(BadPayload):
            rotated.reissue(token)

        # With enough budget the old-key token is re-signed and readable.
        ok_budget = DecodeBudget(size, size)
        ok = Serializer(["old-key", "new-key"], decode_budget=ok_budget)
        reissued = ok.reissue(token)
        assert reissued != token
        assert ok.loads(reissued) == value
        assert ok_budget.inflight_bytes == 0

    def test_signature_and_time_validation_still_run_before_budget(self):
        budget = DecodeBudget(1, 1)
        serializer = TimedSerializer("secret-key", decode_budget=budget)
        token = serializer.dumps({"id": 42})

        # A tampered token fails signature verification before the budget
        # is consulted, so BadSignature (a BadTimeSignature for timed
        # tokens) is raised rather than the budget's BadPayload.
        with pytest.raises(BadSignature):
            serializer.loads(token[:-1])

        # Expired tokens are reported as SignatureExpired during unsigning,
        # before payload decoding and therefore before the budget check.
        with freeze_time("2011-06-24 00:09:05"):
            token = serializer.dumps({"id": 42})

        with freeze_time("2011-06-24 00:10:00"):
            with pytest.raises(SignatureExpired):
                serializer.loads(token, max_age=10)


class TestURLSafeCompressedBudget:
    def test_expanded_size_is_counted(self):
        value = "a" * 10_000
        serializer = URLSafeSerializer("secret-key")
        token = serializer.dumps(value)
        assert token.startswith(".")

        expanded_size = len(_CompactJSON.dumps(value).encode("utf-8"))
        assert expanded_size > len(token)

        # Exactly the expanded size is allowed even though the URL token
        # itself is much shorter.
        budget = DecodeBudget(expanded_size, expanded_size)
        bounded = URLSafeSerializer("secret-key", decode_budget=budget)
        assert bounded.loads(token) == value
        assert budget.inflight_bytes == 0

    def test_compressed_over_single_limit_rejected_without_full_expansion(
        self, monkeypatch
    ):
        import itsdangerous.url_safe as url_safe_module

        value = "a" * 100_000
        token = URLSafeSerializer("secret-key").dumps(value)
        assert token.startswith(".")
        expanded_size = len(_CompactJSON.dumps(value).encode("utf-8"))
        assert expanded_size > 100_000

        decompress_calls: list[bytes] = []
        real_decompress = url_safe_module.zlib.decompress

        def recording_decompress(data: bytes) -> bytes:
            decompress_calls.append(data)
            return real_decompress(data)

        # The bounded path uses decompressobj and must not call the
        # full-expansion zlib.decompress helper.
        monkeypatch.setattr(url_safe_module.zlib, "decompress", recording_decompress)

        budget = DecodeBudget(10, 10_000)
        bounded = URLSafeSerializer("secret-key", decode_budget=budget)

        with pytest.raises(BadPayload):
            bounded.loads(token)

        assert decompress_calls == []
        assert budget.inflight_bytes == 0

        # Unsafe reading reports failure as usual.
        assert bounded.loads_unsafe(token) == (False, None)

    def test_bounded_decompressor_allows_exact_limit(self):
        data = zlib.compress(b"a" * 100)
        assert _decompress_bounded(data, 100) == b"a" * 100

        with pytest.raises(_PayloadExpansionTooLarge):
            _decompress_bounded(data, 99)


class TestConcurrentBudget:
    def test_shared_total_is_not_exceeded_and_exact_size_is_used(self):
        budget = DecodeBudget(max_payload_bytes=100, max_inflight_bytes=100)

        entered = threading.Event()
        release = threading.Event()
        decoder_calls: list[int] = []
        calls_lock = threading.Lock()

        class BlockingDecoder:
            def dumps(self, obj: object, **kwargs: object) -> str:
                return json.dumps(obj)

            def loads(self, payload: str | bytes) -> object:
                text = payload if isinstance(payload, str) else payload.decode()
                with calls_lock:
                    decoder_calls.append(len(text))

                if "BLOCK-MARKER" in text:
                    entered.set()
                    assert release.wait(10), "blocked decoder was not released"

                return json.loads(text)

        first = Serializer(
            "secret-key", serializer=BlockingDecoder(), decode_budget=budget
        )
        second = Serializer(
            "secret-key", serializer=BlockingDecoder(), decode_budget=budget
        )

        # Default json.dumps wraps {"v": ...} as 9 fixed bytes, so a value
        # of 51 characters makes the counted payload exactly 60 bytes.
        blocked_value = {"v": "BLOCK-MARKER" + "a" * (51 - len("BLOCK-MARKER"))}
        blocked_token = first.dumps(blocked_value)
        assert len(first.dump_payload(blocked_value)) == 60

        # A 40-byte payload fits with the 60-byte call in flight because
        # accounting uses the exact size rather than reserving the
        # 100-byte per-call maximum.
        small_value = {"v": "b" * 31}
        small_token = second.dumps(small_value)
        assert len(second.dump_payload(small_value)) == 40

        # A 41-byte payload would bring the total to 101.
        over_value = {"v": "c" * 32}
        over_token = second.dumps(over_value)
        assert len(second.dump_payload(over_value)) == 41

        result: dict[str, object] = {}
        errors: list[BaseException] = []

        def read_blocked() -> None:
            try:
                result["blocked"] = first.loads(blocked_token)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=read_blocked)
        thread.start()

        assert entered.wait(10), "blocking decoder never started"
        assert budget.inflight_bytes == 60

        # While the first decoder is stuck, another call that fits still
        # completes on a second instance sharing the budget.
        assert second.loads(small_token) == small_value
        assert budget.inflight_bytes == 60

        # A call that does not fit is rejected immediately as BadPayload
        # and its decoder is not invoked.
        with pytest.raises(BadPayload):
            second.loads(over_token)

        assert second.loads_unsafe(over_token) == (False, None)
        assert budget.inflight_bytes == 60
        assert decoder_calls == [60, 40]

        # Releasing the stuck call returns its own reservation only.
        release.set()
        thread.join(10)
        assert not thread.is_alive()
        assert errors == []
        assert result["blocked"] == blocked_value
        assert budget.inflight_bytes == 0
        assert decoder_calls == [60, 40]

    def test_failed_decoder_releases_only_its_own_reservation(self):
        budget = DecodeBudget(100, 100)
        entered = threading.Event()
        release = threading.Event()

        class FlakyDecoder:
            def dumps(self, obj: object, **kwargs: object) -> str:
                return json.dumps(obj)

            def loads(self, payload: str | bytes) -> object:
                text = payload if isinstance(payload, str) else payload.decode()
                if "STICK" in text:
                    entered.set()
                    release.wait(10)
                    return json.loads(text)
                raise ValueError("decoder boom")

        serializer = Serializer(
            "secret-key", serializer=FlakyDecoder(), decode_budget=budget
        )

        stuck_value = {"v": "STICK" + "a" * 45}
        stuck_token = serializer.dumps(stuck_value)
        stuck_size = len(serializer.dump_payload(stuck_value))

        failing_value = {"v": "d" * 10}
        failing_token = serializer.dumps(failing_value)
        failing_size = len(serializer.dump_payload(failing_value))

        errors: list[BaseException] = []

        def read_stuck() -> None:
            try:
                serializer.loads(stuck_token)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        thread = threading.Thread(target=read_stuck)
        thread.start()
        assert entered.wait(10)
        assert budget.inflight_bytes == stuck_size

        # The failing call reserves its exact bytes, the decoder raises,
        # and only that call's reservation is returned.
        with pytest.raises(BadPayload):
            serializer.loads(failing_token)

        assert budget.inflight_bytes == stuck_size
        assert stuck_size + failing_size <= 100

        release.set()
        thread.join(10)
        assert not thread.is_alive()
        assert errors == []
        assert budget.inflight_bytes == 0

    def test_concurrent_calls_never_exceed_total_budget(self):
        budget = DecodeBudget(max_payload_bytes=20, max_inflight_bytes=100)

        entered_count = 0
        count_lock = threading.Lock()
        all_entered = threading.Event()
        release = threading.Event()

        class HoldingDecoder:
            def dumps(self, obj: object, **kwargs: object) -> str:
                return json.dumps(obj)

            def loads(self, payload: str | bytes) -> object:
                nonlocal entered_count
                with count_lock:
                    entered_count += 1
                    if entered_count == 5:
                        all_entered.set()

                # Every call holds its 20-byte reservation until released,
                # so the first five calls fill the 100-byte total exactly.
                assert release.wait(10), "holding decoder was not released"
                text = payload if isinstance(payload, str) else payload.decode()
                return json.loads(text)

        first = URLSafeSerializer(
            "secret-key", serializer=HoldingDecoder(), decode_budget=budget
        )
        second = Serializer(
            "secret-key", serializer=HoldingDecoder(), decode_budget=budget
        )

        # 18 'a' characters plus the JSON quotes make the counted payload
        # exactly 20 bytes for the URL-safe compact serializer.
        url_value = "a" * 18
        url_token = first.dumps(url_value)
        assert len(_CompactJSON.dumps(url_value).encode("utf-8")) == 20

        # Plain json.dumps adds spaces, so pad to a 11-character string to
        # reach 20 counted bytes (9 fixed bytes around the value).
        plain_value = {"v": "b" * 11}
        plain_token = second.dumps(plain_value)
        assert len(second.dump_payload(plain_value)) == 20

        successes: list[object] = []
        successes_lock = threading.Lock()
        errors: list[BaseException] = []

        def hold(token: str, serializer: Serializer) -> None:
            try:
                value = serializer.loads(token)
                with successes_lock:
                    successes.append(value)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [
            threading.Thread(target=hold, args=(url_token, first)),
            threading.Thread(target=hold, args=(url_token, first)),
            threading.Thread(target=hold, args=(plain_token, second)),
            threading.Thread(target=hold, args=(plain_token, second)),
            threading.Thread(target=hold, args=(plain_token, second)),
        ]

        for thread in threads:
            thread.start()

        assert all_entered.wait(10), "not all five calls entered the decoder"
        assert budget.inflight_bytes == 100

        # The budget is full, so additional calls are rejected immediately
        # without waiting for the held decoders.
        with pytest.raises(BadPayload):
            first.loads(url_token)
        assert second.loads_unsafe(plain_token) == (False, None)
        assert budget.inflight_bytes == 100

        release.set()

        for thread in threads:
            thread.join(10)
            assert not thread.is_alive()

        assert errors == []
        assert len(successes) == 5
        assert budget.inflight_bytes == 0

        # After the wave finishes the budget accepts calls again.
        assert first.loads(url_token) == url_value
        assert budget.inflight_bytes == 0
