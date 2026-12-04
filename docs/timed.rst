.. module:: itsdangerous.timed

Signing With Timestamps
=======================

If you want to expire signatures you can use the
:class:`TimestampSigner` class which adds timestamp information and
signs it. On unsigning you can validate that the timestamp is not older
than a given age.

.. code-block:: python

    from itsdangerous import TimestampSigner
    s = TimestampSigner('secret-key')
    string = s.sign('foo')

.. code-block:: python

    s.unsign(string, max_age=5)
    Traceback (most recent call last):
      ...
    itsdangerous.exc.SignatureExpired: Signature age 15 > 5 seconds

Reissuing
---------

:class:`TimedSerializer` also provides :meth:`~TimedSerializer.reissue`.
It works like :meth:`Serializer.reissue <itsdangerous.serializer.Serializer.reissue>`,
except that the original signing timestamp is kept. Since the timestamp
is unchanged, reissuing never extends how long a token is valid for.

.. code-block:: python

    s = TimedSerializer(["old-key", "new-key"])
    new_token = s.reissue(old_token)
    s.loads(new_token, max_age=60)

If the token is already signed by the primary signer with the newest
key, it is returned unchanged. Pass ``max_age`` to reject tokens that
are already expired before reissuing. Expired tokens and tokens with a
timestamp in the future raise :exc:`.SignatureExpired` either way.

``loads_with_source`` is also available and returns the same source
information as on the regular serializer.

:meth:`~Serializer.scoped` is supported as well. A scope mismatch is
reported as :exc:`.BadSignature` before any expiry check, the ``max_age``
rules still apply, and reissuing keeps both the original timestamp and
the scope.

.. autoclass:: TimestampSigner
    :members:

.. autoclass:: TimedSerializer
    :members:
