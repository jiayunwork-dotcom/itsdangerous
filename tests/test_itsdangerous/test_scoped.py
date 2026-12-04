import hashlib
import pickle
from datetime import datetime
from datetime import timedelta
from datetime import timezone
from io import StringIO
from unittest import mock

import pytest
from freezegun import freeze_time

from itsdangerous.exc import BadSignature
from itsdangerous.exc import SignatureExpired
from itsdangerous.serializer import Scope
from itsdangerous.serializer import Serializer
from itsdangerous.signer import HMACAlgorithm
from itsdangerous.signer import NoneAlgorithm
from itsdangerous.signer import Signer
from itsdangerous.timed import TimedSerializer
from itsdangerous.timed import TimestampSigner
from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer

ALL_SERIALIZERS = (
    Serializer,
    URLSafeSerializer,
    TimedSerializer,
    URLSafeTimedSerializer,
)


@pytest.fixture(params=ALL_SERIALIZERS)
def serializer_cls(request):
    return request.param


@pytest.fixture()
def serializer(serializer_cls):
    return serializer_cls("secret-key")


@pytest.fixture()
def value():
    return {"id": 42}


class TestScoped:
    def test_returns_same_concrete_type_and_leaves_original_alone(
        self, serializer_cls
    ):
        s = serializer_cls("secret-key")
        scoped = s.scoped(b"web", b"login")

        assert type(scoped) is serializer_cls
        assert scoped is not s
        assert s.scope is None
        assert scoped.scope == Scope(b"web", b"login")

        # The original keeps signing and reading unscoped tokens.
        token = s.dumps(1)
        assert s.loads(token) == 1

        # The scoped copy shares the rest of the configuration.
        assert scoped.secret_keys == s.secret_keys
        assert scoped.salt == s.salt
        assert scoped.signer is s.signer
        assert scoped.fallback_signers == s.fallback_signers

    def test_roundtrip(self, serializer, value):
        scoped = serializer.scoped(b"web", b"login")
        token = scoped.dumps(value)

        assert scoped.loads(token) == value
        payload, source = scoped.loads_with_source(token)
        assert payload == value
        assert source.is_latest
        assert scoped.loads_unsafe(token) == (True, value)

    def test_pickle_serializer_roundtrip(self, serializer_cls, value):
        s = serializer_cls("secret-key", serializer=pickle)
        scoped = s.scoped(b"web", b"login")
        token = scoped.dumps(value)

        assert isinstance(token, bytes)
        assert scoped.loads(token) == value

    def test_scoped_again_replaces_scope(self, serializer, value):
        first = serializer.scoped(b"web", b"login")
        second = first.scoped(b"api", b"refresh")

        assert second.scope == Scope(b"api", b"refresh")
        assert first.scope == Scope(b"web", b"login")

        token = first.dumps(value)

        with pytest.raises(BadSignature):
            second.loads(token)

        assert second.loads(second.dumps(value)) == value

    @pytest.mark.parametrize(
        ("audience", "purpose"),
        (
            (b"", b"purpose"),
            (b"audience", b""),
            (b"x" * 65, b"purpose"),
            (b"audience", b"x" * 65),
            ("audience", b"purpose"),
            (b"audience", "purpose"),
            (None, b"purpose"),
            (b"audience", 1),
        ),
    )
    def test_invalid_arguments_raise_value_error(
        self, serializer, audience, purpose
    ):
        with pytest.raises(ValueError):
            serializer.scoped(audience, purpose)

    def test_boundary_values_accepted(self, serializer_cls):
        s = serializer_cls("secret-key")

        for length in (1, 64):
            scoped = s.scoped(b"a" * length, b"p" * length)
            token = scoped.dumps(1)
            assert scoped.loads(token) == 1

    def test_material_encodes_order_and_boundaries(self):
        # The same bytes after naive concatenation must still produce
        # different, unambiguous scope material.
        left = Scope(b"ab", b"c")
        right = Scope(b"a", b"bc")

        assert left.audience + left.purpose == right.audience + right.purpose
        assert left.material() != right.material()
        assert left.material() == (
            b"\x00\x02" + b"ab" + b"\x00\x01" + b"c"
        )

    def test_different_scope_cannot_read(self, serializer, value):
        writer = serializer.scoped(b"web", b"login")
        token = writer.dumps(value)

        for other in (
            serializer.scoped(b"api", b"login"),
            serializer.scoped(b"web", b"logout"),
        ):
            with pytest.raises(BadSignature):
                other.loads(token)

            with pytest.raises(BadSignature):
                other.loads_with_source(token)

            with pytest.raises(BadSignature):
                other.reissue(token)

            assert other.loads_unsafe(token) == (False, None)

    def test_unscoped_and_scoped_tokens_never_mix(self, serializer, value):
        scoped = serializer.scoped(b"web", b"login")
        unscoped_token = serializer.dumps(value)
        scoped_token = scoped.dumps(value)

        # An unscoped serializer rejects scoped tokens.
        with pytest.raises(BadSignature):
            serializer.loads(scoped_token)

        with pytest.raises(BadSignature):
            serializer.loads_with_source(scoped_token)

        with pytest.raises(BadSignature):
            serializer.reissue(scoped_token)

        # A scoped serializer rejects unscoped tokens.
        with pytest.raises(BadSignature):
            scoped.loads(unscoped_token)

        with pytest.raises(BadSignature):
            scoped.loads_with_source(unscoped_token)

        with pytest.raises(BadSignature):
            scoped.reissue(unscoped_token)

        assert scoped.loads_unsafe(unscoped_token) == (False, None)

    def test_failed_signature_never_decodes_payload(self, serializer, value):
        scoped = serializer.scoped(b"web", b"login")
        token = scoped.dumps(value)
        tampered = token[:-1]

        # The decoder must not be invoked on a scope or signature failure;
        # the failure is raised straight from the signer.
        with mock.patch.object(
            type(scoped), "load_payload", side_effect=AssertionError("decoded")
        ):
            with pytest.raises(BadSignature):
                scoped.loads(tampered)

            with pytest.raises(BadSignature):
                scoped.loads_with_source(tampered)

            with pytest.raises(BadSignature):
                scoped.reissue(tampered)

            assert scoped.loads_unsafe(tampered) == (False, None)

    def test_per_call_salt_still_works_but_cannot_change_scope(
        self, serializer_cls, value
    ):
        scoped = serializer_cls("secret-key").scoped(b"web", b"login")
        token = scoped.dumps(value, salt="other")

        assert scoped.loads(token, salt="other") == value

        # The same scope without the per-call salt rejects it.
        with pytest.raises(BadSignature):
            scoped.loads(token)

        # The per-call salt cannot be used to escape the scope.
        other_scope = serializer_cls("secret-key").scoped(b"web", b"logout")

        with pytest.raises(BadSignature):
            other_scope.loads(token, salt="other")

    def test_configured_salt_is_part_of_scope(self, serializer_cls, value):
        writer = serializer_cls(
            "secret-key", salt="configured"
        ).scoped(b"web", b"login")
        token = writer.dumps(value)

        assert writer.loads(token) == value

        # Same scope but a different configured salt rejects the token.
        other_salt = serializer_cls(
            "secret-key", salt="different"
        ).scoped(b"web", b"login")

        with pytest.raises(BadSignature):
            other_salt.loads(token)

        # An unscoped serializer with either salt rejects it too.
        with pytest.raises(BadSignature):
            serializer_cls("secret-key", salt="configured").loads(token)

    def test_parallel_scopes_are_independent(self, serializer, value):
        first = serializer.scoped(b"web", b"login")
        second = serializer.scoped(b"api", b"refresh")
        first_token = first.dumps(value)
        second_token = second.dumps(value)

        assert first.loads(first_token) == value
        assert second.loads(second_token) == value

        with pytest.raises(BadSignature):
            first.loads(second_token)

        with pytest.raises(BadSignature):
            second.loads(first_token)

    def test_file_roundtrip(self, serializer_cls, value):
        scoped = serializer_cls("secret-key").scoped(b"web", b"login")
        f = StringIO()
        scoped.dump(value, f)
        f.seek(0)
        assert scoped.load(f) == value
        f.seek(0)
        assert scoped.load_unsafe(f) == (True, value)

    def test_file_roundtrip_with_salt(self, serializer_cls, value):
        scoped = serializer_cls("secret-key").scoped(b"web", b"login")
        f = StringIO()
        scoped.dump(value, f, salt="other")
        f.seek(0)
        assert scoped.load(f, salt="other") == value
        f.seek(0)
        assert scoped.load_unsafe(f, salt="other") == (True, value)
        f.seek(0)

        with pytest.raises(BadSignature):
            scoped.load(f)

    def test_primary_signer_must_use_hmac(self, serializer_cls):
        s = serializer_cls(
            "secret-key", signer_kwargs={"algorithm": NoneAlgorithm()}
        )

        with pytest.raises(ValueError):
            s.scoped(b"web", b"login")

        # A failed scoped() call does not scope the serializer.
        assert s.scope is None

    def test_custom_algorithm_subclass_accepted(self, serializer_cls):
        class MyHMAC(HMACAlgorithm):
            pass

        s = serializer_cls(
            "secret-key", signer_kwargs={"algorithm": MyHMAC()}
        )
        scoped = s.scoped(b"web", b"login")

        assert scoped.loads(scoped.dumps(1)) == 1

    def test_fallback_signer_must_use_hmac(self, serializer_cls):
        s = serializer_cls(
            "secret-key",
            fallback_signers=[{"algorithm": NoneAlgorithm()}],
        )

        with pytest.raises(ValueError):
            s.scoped(b"web", b"login")

    def test_fallback_signer_uses_same_scope_and_source(self, serializer_cls):
        writer = serializer_cls(
            "secret-key", signer_kwargs={"digest_method": hashlib.sha256}
        ).scoped(b"web", b"login")
        token = writer.dumps(1)

        reader = serializer_cls(
            "secret-key",
            signer_kwargs={"digest_method": hashlib.sha1},
            fallback_signers=[{"digest_method": hashlib.sha256}],
        ).scoped(b"web", b"login")

        assert reader.loads(token) == 1
        payload, source = reader.loads_with_source(token)
        assert payload == 1
        assert source.key_index == 0
        assert source.signer_index == 0
        assert not source.is_latest

        # A different scope cannot read through the fallback signer either.
        other = serializer_cls(
            "secret-key",
            signer_kwargs={"digest_method": hashlib.sha1},
            fallback_signers=[{"digest_method": hashlib.sha256}],
        ).scoped(b"web", b"logout")

        with pytest.raises(BadSignature):
            other.loads(token)

    def test_reissue_stays_in_scope(self, serializer_cls, value):
        writer = serializer_cls(
            "secret-key", signer_kwargs={"digest_method": hashlib.sha256}
        ).scoped(b"web", b"login")
        token = writer.dumps(value)

        reader = serializer_cls(
            "secret-key",
            signer_kwargs={"digest_method": hashlib.sha1},
            fallback_signers=[{"digest_method": hashlib.sha256}],
        ).scoped(b"web", b"login")

        reissued = reader.reissue(token)
        assert reader.loads(reissued) == value
        _, source = reader.loads_with_source(reissued)
        assert source.is_latest
        assert source.signer_index is None

        other = serializer_cls("secret-key").scoped(b"web", b"logout")

        with pytest.raises(BadSignature):
            other.loads(reissued)

        # An already-current token is returned unchanged.
        assert reader.reissue(reissued) == reissued

    def test_key_rotation_within_scope(self, serializer_cls, value):
        old = serializer_cls("old-key").scoped(b"web", b"login")
        current = serializer_cls(
            ["old-key", "new-key"]
        ).scoped(b"web", b"login")
        token = old.dumps(value)

        payload, source = current.loads_with_source(token)
        assert payload == value
        assert source.key_index == 0
        assert not source.is_latest

        reissued = current.reissue(token)
        _, new_source = current.loads_with_source(reissued)
        assert new_source.key_index == 1
        assert new_source.is_latest

    def test_fallback_signer_receives_configured_salt(self, serializer_cls):
        # Regression test: fallback signers previously used the signer's
        # default salt instead of the serializer's salt and scope material.
        writer = serializer_cls(
            "secret-key",
            salt="configured",
            signer_kwargs={"digest_method": hashlib.sha256},
        ).scoped(b"web", b"login")
        token = writer.dumps(1)

        reader = serializer_cls(
            "secret-key",
            salt="configured",
            signer_kwargs={"digest_method": hashlib.sha1},
            fallback_signers=[{"digest_method": hashlib.sha256}],
        ).scoped(b"web", b"login")

        assert reader.loads(token) == 1

    def test_fallback_signer_forms_all_honor_scope(self, serializer_cls):
        # Timed serializers construct timestamp signers, so a fallback class
        # must be a timestamp signer there.
        fallback_base = (
            TimestampSigner
            if issubclass(serializer_cls, TimedSerializer)
            else Signer
        )

        class Signer256(fallback_base):  # type: ignore[misc, valid-type]
            default_digest_method = staticmethod(hashlib.sha256)

        writer = serializer_cls(
            "secret-key", signer_kwargs={"digest_method": hashlib.sha256}
        ).scoped(b"web", b"login")
        token = writer.dumps(1)

        # Each fallback describes a sha256 signer while the primary signer
        # uses sha1, so verifying the token must go through a fallback.
        forms = (
            (
                {"digest_method": hashlib.sha1},
                [{"digest_method": hashlib.sha256}],
            ),
            # A bare class keeps its class default when no signer_kwargs
            # override the digest method.
            ({}, [Signer256]),
            (
                {"digest_method": hashlib.sha1},
                [(fallback_base, {"digest_method": hashlib.sha256})],
            ),
        )

        for signer_kwargs, fallback_signers in forms:
            reader = serializer_cls(
                "secret-key",
                signer_kwargs=signer_kwargs,
                fallback_signers=fallback_signers,
            ).scoped(b"web", b"login")
            assert reader.loads(token) == 1

            other = serializer_cls(
                "secret-key",
                signer_kwargs=signer_kwargs,
                fallback_signers=fallback_signers,
            ).scoped(b"web", b"logout")

            with pytest.raises(BadSignature):
                other.loads(token)


class TestScopedTimed:
    ts = datetime(2011, 6, 24, 0, 9, 5, tzinfo=timezone.utc)

    @pytest.fixture(params=(TimedSerializer, URLSafeTimedSerializer))
    def serializer_cls(self, request):
        return request.param

    def test_max_age_still_applies(self, serializer_cls):
        with freeze_time(self.ts) as freeze:
            scoped = serializer_cls("secret-key").scoped(b"web", b"login")
            token = scoped.dumps(1)

            freeze.tick(timedelta(seconds=10))
            assert scoped.loads(token, max_age=20) == 1

            with pytest.raises(SignatureExpired):
                scoped.loads(token, max_age=5)

    def test_bad_scope_is_bad_signature_before_expiry(self, serializer_cls):
        with freeze_time(self.ts) as freeze:
            writer = serializer_cls("secret-key").scoped(b"web", b"login")
            token = writer.dumps(1)
            reader = serializer_cls("secret-key").scoped(b"web", b"logout")

            freeze.tick(timedelta(seconds=100))

            # Even though the token is expired, the scope is checked first
            # and reported as a bad signature.
            with pytest.raises(BadSignature):
                reader.loads(token, max_age=1)

            assert reader.loads_unsafe(token, max_age=1) == (False, None)

    def test_expired_but_authenticated_unsafe_keeps_payload(
        self, serializer_cls
    ):
        with freeze_time(self.ts) as freeze:
            scoped = serializer_cls("secret-key").scoped(b"web", b"login")
            token = scoped.dumps(1)

            freeze.tick(timedelta(seconds=100))

            # The signature and scope verified; only the age check failed, so
            # the authenticated payload is still returned as unsafe.
            assert scoped.loads_unsafe(token, max_age=10) == (False, 1)

    def test_timestamp_returned_with_source(self, serializer_cls):
        scoped = serializer_cls("secret-key").scoped(b"web", b"login")

        with freeze_time(self.ts):
            token = scoped.dumps(1)

        (payload, timestamp), source = scoped.loads_with_source(
            token, return_timestamp=True
        )
        assert payload == 1
        assert timestamp == self.ts
        assert source.is_latest

    def test_reissue_preserves_timestamp_and_scope(self, serializer_cls):
        with freeze_time(self.ts) as freeze:
            old = serializer_cls("old-key").scoped(b"web", b"login")
            current = serializer_cls(
                ["old-key", "new-key"]
            ).scoped(b"web", b"login")
            token = old.dumps(1)
            signed_at = self.ts

            freeze.tick(timedelta(seconds=100))
            reissued = current.reissue(token)

            payload, timestamp = current.loads(
                reissued, return_timestamp=True
            )
            assert payload == 1
            assert timestamp == signed_at

            other = serializer_cls(
                ["old-key", "new-key"]
            ).scoped(b"web", b"logout")

            with pytest.raises(BadSignature):
                other.loads(reissued)

    def test_reissue_rejects_expired_with_bad_scope(self, serializer_cls):
        with freeze_time(self.ts) as freeze:
            writer = serializer_cls("secret-key").scoped(b"web", b"login")
            token = writer.dumps(1)
            reader = serializer_cls("secret-key").scoped(b"web", b"logout")

            freeze.tick(timedelta(seconds=100))

            with pytest.raises(BadSignature):
                reader.reissue(token, max_age=10)

    def test_file_roundtrip_with_salt_and_max_age(self, serializer_cls):
        scoped = serializer_cls("secret-key").scoped(b"web", b"login")

        with freeze_time(self.ts) as freeze:
            f = StringIO()
            scoped.dump(1, f, salt="other")
            f.seek(0)
            assert scoped.load(f, salt="other") == 1
            f.seek(0)
            assert scoped.load_unsafe(f, salt="other") == (True, 1)

            freeze.tick(timedelta(seconds=100))
            f.seek(0)

            with pytest.raises(SignatureExpired):
                scoped.load(f, max_age=10, salt="other")


class TestScopedURLSafe:
    @pytest.mark.parametrize(
        "serializer_cls", (URLSafeSerializer, URLSafeTimedSerializer)
    )
    def test_tokens_are_url_safe(self, serializer_cls):
        scoped = serializer_cls("secret-key").scoped(b"web", b"login")
        token = scoped.dumps("a" * 1000)

        # Uses the compressed payload fixture path (leading dot) and only
        # URL-safe characters, including the scope-derived signature.
        assert token.startswith(".")
        for char in token:
            assert char.isalnum() or char in "._-"

    @pytest.mark.parametrize(
        "serializer_cls", (URLSafeSerializer, URLSafeTimedSerializer)
    )
    def test_compressed_payload_roundtrip_and_scope_isolation(
        self, serializer_cls
    ):
        value = "a" * 1000
        writer = serializer_cls("secret-key").scoped(b"web", b"login")
        token = writer.dumps(value)
        assert token.startswith(".")
        assert writer.loads(token) == value

        other = serializer_cls("secret-key").scoped(b"web", b"logout")

        with pytest.raises(BadSignature):
            other.loads(token)

        assert other.loads_unsafe(token) == (False, None)
