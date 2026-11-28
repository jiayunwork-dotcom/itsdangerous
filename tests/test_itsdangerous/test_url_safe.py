from datetime import datetime
from datetime import timedelta
from datetime import timezone
from functools import partial

import pytest
from freezegun import freeze_time

from itsdangerous.url_safe import URLSafeSerializer
from itsdangerous.url_safe import URLSafeTimedSerializer
from test_itsdangerous.test_serializer import TestSerializer
from test_itsdangerous.test_timed import TestTimedSerializer


class TestURLSafeSerializer(TestSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeSerializer, secret_key="secret-key")

    @pytest.fixture(params=({"id": 42}, pytest.param("a" * 1000, id="zlib")))
    def value(self, request):
        return request.param


class TestURLSafeTimedSerializer(TestURLSafeSerializer, TestTimedSerializer):
    @pytest.fixture()
    def serializer_factory(self):
        return partial(URLSafeTimedSerializer, secret_key="secret-key")


class TestURLSafeReissuePreservesFormat:
    def test_compressed_prefix_is_preserved(self):
        old = URLSafeSerializer("old-key")
        serializer = URLSafeSerializer(["old-key", "new-key"])

        signed = old.dumps("a" * 1000)
        assert signed.startswith(".")

        reissued = serializer.reissue(signed)

        # The zlib compression prefix is written again by the normal
        # dump path, and the payload is unchanged.
        assert reissued.startswith(".")
        assert reissued != signed
        assert serializer.loads(reissued) == "a" * 1000

    def test_uncompressed_prefix_is_preserved(self):
        old = URLSafeSerializer("old-key")
        serializer = URLSafeSerializer(["old-key", "new-key"])

        signed = old.dumps({"id": 42})
        assert not signed.startswith(".")

        reissued = serializer.reissue(signed)

        assert not reissued.startswith(".")
        assert serializer.loads(reissued) == {"id": 42}

    def test_timed_reissue_keeps_compressed_prefix(self):
        with freeze_time(datetime(2011, 6, 24, tzinfo=timezone.utc)) as freeze:
            old = URLSafeTimedSerializer("old-key")
            serializer = URLSafeTimedSerializer(["old-key", "new-key"])
            signed = old.dumps("a" * 1000)
            assert signed.startswith(".")
            freeze.tick(timedelta(seconds=100))

            reissued = serializer.reissue(signed)

        assert reissued.startswith(".")
        payload, timestamp = serializer.loads(reissued, return_timestamp=True)
        assert payload == "a" * 1000
        assert timestamp == datetime(2011, 6, 24, tzinfo=timezone.utc)
