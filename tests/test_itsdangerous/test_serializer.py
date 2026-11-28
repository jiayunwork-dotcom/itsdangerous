import hashlib
import pickle
from functools import partial
from io import BytesIO
from io import StringIO
from typing import Any
from typing import cast
from typing import IO
from typing import overload

import pytest

from itsdangerous.exc import BadPayload
from itsdangerous.exc import BadSignature
from itsdangerous.serializer import Serializer
from itsdangerous.signer import _lazy_sha1
from itsdangerous.signer import Signer


@overload
def coerce_str(ref: str, s: str) -> str: ...


@overload
def coerce_str(ref: bytes, s: str) -> bytes: ...


def coerce_str(ref: str | bytes, s: str) -> str | bytes:
    if isinstance(ref, bytes):
        return s.encode("utf8")

    return s


class TestSerializer:
    @pytest.fixture(params=(Serializer, partial(Serializer, serializer=pickle)))
    def serializer_factory(self, request):
        return partial(request.param, secret_key="secret_key")

    @pytest.fixture()
    def serializer(self, serializer_factory):
        return serializer_factory()

    @pytest.fixture()
    def value(self):
        return {"id": 42}

    @pytest.mark.parametrize(
        "value", (None, True, "str", "text", [1, 2, 3], {"id": 42})
    )
    def test_serializer(self, serializer: Serializer, value: Any):
        assert serializer.loads(serializer.dumps(value)) == value

    @pytest.mark.parametrize(
        "transform",
        (
            lambda s: s.upper(),
            lambda s: s + coerce_str(s, "a"),
            lambda s: coerce_str(s, "a") + s[1:],
            lambda s: s.replace(coerce_str(s, "."), coerce_str(s, "")),
        ),
    )
    def test_changed_value(self, serializer: Serializer, value: Any, transform):
        signed = serializer.dumps(value)
        assert serializer.loads(signed) == value
        changed = transform(signed)

        with pytest.raises(BadSignature):
            serializer.loads(changed)

    def test_bad_signature_exception(self, serializer: Serializer, value: Any):
        bad_signed = serializer.dumps(value)[:-1]

        with pytest.raises(BadSignature) as exc_info:
            serializer.loads(bad_signed)

        payload = cast(bytes, exc_info.value.payload)
        assert serializer.load_payload(payload) == value

    def test_bad_payload_exception(self, serializer: Serializer, value: Any):
        original = serializer.dumps(value)
        payload = original.rsplit(coerce_str(original, "."), 1)[0]  # type: ignore
        bad = serializer.make_signer().sign(payload[:-1])

        with pytest.raises(BadPayload) as exc_info:
            serializer.loads(bad)

        assert exc_info.value.original_error is not None

    def test_loads_unsafe(self, serializer: Serializer, value: Any):
        signed = serializer.dumps(value)
        assert serializer.loads_unsafe(signed) == (True, value)

        bad_signed = signed[:-1]
        assert serializer.loads_unsafe(bad_signed) == (False, value)

        payload = signed.rsplit(coerce_str(signed, "."), 1)[0]  # type: ignore
        bad_payload = serializer.make_signer().sign(payload[:-1])[:-1]
        assert serializer.loads_unsafe(bad_payload) == (False, None)

        class BadUnsign(serializer.signer):  # type: ignore
            def unsign(self, signed_value, *args, **kwargs):
                try:
                    return super().unsign(signed_value, *args, **kwargs)
                except BadSignature as e:
                    e.payload = None
                    raise

        serializer.signer = BadUnsign
        assert serializer.loads_unsafe(bad_signed) == (False, None)

    def test_file(self, serializer: Serializer, value: Any):
        f = cast(
            IO, BytesIO() if isinstance(serializer.dumps(value), bytes) else StringIO()
        )
        serializer.dump(value, f)
        f.seek(0)
        assert serializer.load(f) == value
        f.seek(0)
        assert serializer.load_unsafe(f) == (True, value)

    def test_alt_salt(self, serializer: Serializer, value: Any):
        signed = serializer.dumps(value, salt="other")

        with pytest.raises(BadSignature):
            serializer.loads(signed)

        assert serializer.loads(signed, salt="other") == value

    def test_signer_cls(self, serializer_factory, serializer: Serializer, value: Any):
        class Other(serializer.signer):  # type: ignore
            default_key_derivation = "hmac"

        other = serializer_factory(signer=Other)
        assert other.loads(other.dumps(value)) == value
        assert other.dumps(value) != serializer.dumps(value)

    def test_signer_kwargs(
        self, serializer_factory, serializer: Serializer, value: Any
    ):
        other = serializer_factory(signer_kwargs={"key_derivation": "hmac"})
        assert other.loads(other.dumps(value)) == value
        assert other.dumps("value") != serializer.dumps("value")

    def test_serializer_kwargs(self, serializer_factory):
        serializer = serializer_factory(serializer_kwargs={"skipkeys": True})

        try:
            serializer.serializer.dumps(None, skipkeys=True)
        except TypeError:
            return

        assert serializer.loads(serializer.dumps({(): 1})) == {}

    def test_fallback_signers(self, serializer_factory, value: Any):
        serializer = serializer_factory(signer_kwargs={"digest_method": hashlib.sha256})
        signed = serializer.dumps(value)

        fallback_serializer = serializer_factory(
            signer_kwargs={"digest_method": hashlib.sha1},
            fallback_signers=[{"digest_method": hashlib.sha256}],
        )

        assert fallback_serializer.loads(signed) == value

    def test_iter_unsigners(self, serializer: Serializer, serializer_factory):
        class Signer256(serializer.signer):  # type: ignore
            default_digest_method = hashlib.sha256

        serializer = serializer_factory(
            secret_key="secret_key",
            fallback_signers=[
                {"digest_method": hashlib.sha256},
                (Signer, {"digest_method": hashlib.sha256}),
                Signer256,
            ],
        )

        unsigners = serializer.iter_unsigners()
        assert next(unsigners).digest_method == _lazy_sha1

        for signer in unsigners:
            assert signer.digest_method == hashlib.sha256

    def test_loads_with_source_latest(self, serializer: Serializer, value: Any):
        signed = serializer.dumps(value)
        payload, source = serializer.loads_with_source(signed)

        assert payload == value
        assert source.key_index == 0
        assert source.signer_index is None
        assert source.is_latest
        assert serializer.loads(signed) == payload

    def test_loads_with_source_old_key(self, serializer_factory, value: Any):
        old = serializer_factory(secret_key="old-key")
        serializer = serializer_factory(secret_key=["old-key", "new-key"])
        signed = old.dumps(value)

        payload, source = serializer.loads_with_source(signed)

        assert payload == value
        assert source.key_index == 0
        assert source.signer_index is None
        assert not source.is_latest
        assert serializer.loads(signed) == payload

    def test_loads_with_source_newest_key_is_latest(
        self, serializer_factory, value: Any
    ):
        serializer = serializer_factory(secret_key=["old-key", "new-key"])
        signed = serializer_factory(secret_key="new-key").dumps(value)

        _, source = serializer.loads_with_source(signed)
        assert source.key_index == 1
        assert source.is_latest

    def test_loads_with_source_fallback_signer(self, serializer_factory, value: Any):
        signed = serializer_factory(
            signer_kwargs={"digest_method": hashlib.sha256}
        ).dumps(value)
        serializer = serializer_factory(
            fallback_signers=[{"digest_method": hashlib.sha256}]
        )

        payload, source = serializer.loads_with_source(signed)

        assert payload == value
        assert source.key_index == 0
        assert source.signer_index == 0
        assert not source.is_latest
        assert serializer.loads(signed) == payload

    def test_loads_with_source_bad_signature(self, serializer: Serializer, value: Any):
        with pytest.raises(BadSignature):
            serializer.loads_with_source(serializer.dumps(value)[:-1])

    def test_loads_with_source_bad_payload(self, serializer: Serializer, value: Any):
        signed = serializer.dumps(value)
        payload = signed.rsplit(coerce_str(signed, "."), 1)[0]  # type: ignore
        bad = serializer.make_signer().sign(payload[:-1])

        with pytest.raises(BadPayload):
            serializer.loads_with_source(bad)

    def test_reissue_latest(self, serializer: Serializer, value: Any):
        signed = serializer.dumps(value)
        assert serializer.reissue(signed) == signed
        assert serializer.loads(serializer.reissue(signed)) == value

    def test_reissue_old_key(self, serializer_factory, value: Any):
        old = serializer_factory(secret_key="old-key")
        serializer = serializer_factory(secret_key=["old-key", "new-key"])
        signed = old.dumps(value)

        reissued = serializer.reissue(signed)

        assert reissued != signed
        assert serializer.loads(reissued) == value
        _, source = serializer.loads_with_source(reissued)
        assert source.key_index == 1
        assert source.is_latest

    def test_reissue_fallback_signer(self, serializer_factory, value: Any):
        signed = serializer_factory(
            signer_kwargs={"digest_method": hashlib.sha256}
        ).dumps(value)
        serializer = serializer_factory(
            fallback_signers=[{"digest_method": hashlib.sha256}]
        )

        reissued = serializer.reissue(signed)

        assert reissued != signed
        assert serializer.loads(reissued) == value
        _, source = serializer.loads_with_source(reissued)
        assert source.signer_index is None
        assert source.is_latest

    def test_reissue_bad_signature(self, serializer: Serializer, value: Any):
        with pytest.raises(BadSignature):
            serializer.reissue(serializer.dumps(value)[:-1])

    def test_reissue_bad_payload(self, serializer: Serializer, value: Any):
        signed = serializer.dumps(value)
        payload = signed.rsplit(coerce_str(signed, "."), 1)[0]  # type: ignore
        bad = serializer.make_signer().sign(payload[:-1])

        with pytest.raises(BadPayload):
            serializer.reissue(bad)

    def test_reissue_preserves_salt(self, serializer_factory, value: Any):
        old = serializer_factory(secret_key="old-key", salt="other")
        serializer = serializer_factory(secret_key=["old-key", "new-key"], salt="other")
        signed = old.dumps(value)

        reissued = serializer.reissue(signed)

        assert serializer.loads(reissued) == value

        with pytest.raises(BadSignature):
            serializer.loads(reissued, salt="itsdangerous")

    def test_source_and_reissue_agree(self, serializer_factory, value: Any):
        old = serializer_factory(secret_key="old-key")
        serializer = serializer_factory(secret_key=["old-key", "new-key"])
        signed = old.dumps(value)

        payload, source = serializer.loads_with_source(signed)
        assert not source.is_latest
        assert serializer.loads(signed) == payload
        assert serializer.reissue(signed) != signed

        reissued = serializer.reissue(signed)
        _, reissued_source = serializer.loads_with_source(reissued)
        assert reissued_source.is_latest
        assert serializer.reissue(reissued) == reissued

    def test_reissue_custom_sign_method(self, serializer_factory, value: Any):
        base_signer = serializer_factory().signer
        calls: list[bytes] = []

        class CustomSigner(base_signer):  # type: ignore[misc, valid-type]
            def sign(self, signed_value: str | bytes) -> bytes:
                calls.append(bytes(signed_value))
                return super().sign(signed_value)

        old = serializer_factory(secret_key="old-key", signer=CustomSigner)
        serializer = serializer_factory(
            secret_key=["old-key", "new-key"], signer=CustomSigner
        )
        signed = old.dumps(value)
        calls.clear()

        reissued = serializer.reissue(signed)

        # The override was called with the unsigned payload, so a signer
        # subclass that customizes signing is still used for reissuing.
        assert calls == [serializer.dump_payload(value)]
        assert serializer.loads(reissued) == value

    def test_source_newest_matching_key_wins(self, serializer_factory, value: Any):
        # The same key is listed twice, so either one verifies. The
        # newest (last) index is reported.
        serializer = serializer_factory(secret_key=["same-key", "same-key"])
        signed = serializer_factory(secret_key="same-key").dumps(value)

        _, source = serializer.loads_with_source(signed)

        assert source.key_index == 1
        assert source.is_latest
        assert serializer.reissue(signed) == signed

    def test_primary_signer_wins_over_fallback(self, serializer_factory, value: Any):
        # Both the primary signer and the fallback signer can verify this
        # token. The primary signer is tried first, matching loads.
        serializer = serializer_factory(
            fallback_signers=[{"digest_method": _lazy_sha1}]
        )
        signed = serializer_factory().dumps(value)

        payload, source = serializer.loads_with_source(signed)

        assert payload == value
        assert source.signer_index is None
        assert source.is_latest
        assert serializer.loads(signed) == payload
        assert serializer.reissue(signed) == signed


def test_digests():
    factory = partial(Serializer, secret_key="dev key", salt="dev salt")
    default_value = factory(signer_kwargs={}).dumps([42])
    sha1_value = factory(signer_kwargs={"digest_method": hashlib.sha1}).dumps([42])
    sha512_value = factory(signer_kwargs={"digest_method": hashlib.sha512}).dumps([42])
    assert default_value == sha1_value
    assert sha1_value == "[42].-9cNi0CxsSB3hZPNCe9a2eEs1ZM"
    assert sha512_value == (
        "[42].MKCz_0nXQqv7wKpfHZcRtJRmpT2T5uvs9YQsJEhJimqxc"
        "9bCLxG31QzS5uC8OVBI1i6jyOLAFNoKaF5ckO9L5Q"
    )
