.. module:: itsdangerous.serializer

Serialization Interface
=======================

The :doc:`/signer` only signs bytes. To sign other types, the
:class:`Serializer` class provides a ``dumps``/``loads`` interface
similar to Python's :mod:`json` module, which serializes the object to a
string then signs that.

Use :meth:`~Serializer.dumps` to serialize and sign the data:

.. code-block:: python

    from itsdangerous.serializer import Serializer
    s = Serializer("secret-key")
    s.dumps([1, 2, 3, 4])
    b'[1, 2, 3, 4].r7R9RhGgDPvvWl3iNzLuIIfELmo'

Use :meth:`~Serializer.loads` to verify the signature and deserialize
the data.

.. code-block:: python

    s.loads('[1, 2, 3, 4].r7R9RhGgDPvvWl3iNzLuIIfELmo')
    [1, 2, 3, 4]

By default, data is serialized to JSON with the built-in :mod:`json`
module. This internal serializer can be changed by subclassing.

To record and validate the age of the signature, see :doc:`/timed`.
To serialize to a format that is safe to use in URLs, see
:doc:`/url_safe`.


Responding to Failure
---------------------

Exceptions have helpful attributes which allow you to inspect the
payload if the signature check failed. This has to be done with extra
care because at that point you know that someone tampered with your data
but it might be useful for debugging purposes.

.. code-block:: python

    from itsdangerous.serializer import Serializer
    from itsdangerous.exc import BadSignature, BadData

    s = URLSafeSerializer("secret-key")
    decoded_payload = None

    try:
        decoded_payload = s.loads(data)
        # This payload is decoded and safe
    except BadSignature as e:
        if e.payload is not None:
            try:
                decoded_payload = s.load_payload(e.payload)
            except BadData:
                pass
            # This payload is decoded but unsafe because someone
            # tampered with the signature. The decode (load_payload)
            # step is explicit because it might be unsafe to unserialize
            # the payload (think pickle instead of json!)

If you don't want to inspect attributes to figure out what exactly went
wrong you can also use :meth:`~Serializer.loads_unsafe`:

.. code-block:: python

    sig_okay, payload = s.loads_unsafe(data)

The first item in the returned tuple is a boolean that indicates if the
signature was correct.


Fallback Signers
----------------

You may want to upgrade the signing parameters without invalidating
existing signatures immediately. For example, you may decide that you
want to use a different digest method. New signatures should use the new
method, but old signatures should still validate.

A list of ``fallback_signers`` can be given that will be tried if
unsigning with the current signer fails. Each item in the list can be:

-   A dict of ``signer_kwargs`` to instantiate the ``signer`` class
    passed to the serializer.
-   A :class:`~itsdangerous.signer.Signer` class to instantiated with
    the ``secret_key``, ``salt``, and ``signer_kwargs`` passed to the
    serializer.
-   A tuple of ``(signer_class, signer_kwargs)`` to instantiate the
    given class with the given args.

For example, this is a serializer that signs using SHA-512, but will
unsign using either SHA-512 or SHA-1:

.. code-block:: python

    s = Serializer(
        signer_kwargs={"digest_method": hashlib.sha512},
        fallback_signers=[{"digest_method": hashlib.sha1}]
    )


Key Rotation
------------

A list of keys can be passed as ``secret_key``, oldest to newest. New
signatures use the newest (last) key, while any listed key can verify an
existing signature. To find out which generation of key signed a token,
use :meth:`~Serializer.loads_with_source`. It takes the same arguments
as :meth:`~Serializer.loads` and returns ``(payload, source)``.

.. code-block:: python

    s = Serializer(["old-key", "new-key"])
    payload, source = s.loads_with_source(token)

    source.key_index      # index in secret_keys, 0 is the oldest
    source.signer_index   # None for the primary signer
    source.is_latest      # True only for primary + newest key

``is_latest`` is only true when the primary signer verified the token
with the newest key. If a token can be verified by more than one key or
signer, the newest matching key is reported, and the primary signer is
tried before fallback signers, matching the order ``loads`` uses.

To replace a token that is not up to date, use
:meth:`~Serializer.reissue`. It signs the same payload with the primary
signer and the newest key, keeping the salt and serialization format.
A token that is already up to date is returned unchanged.

.. code-block:: python

    new_token = s.reissue(token)
    s.loads(new_token) == payload

Once no tokens report an old ``key_index``, the old key can be removed
from the list. See :doc:`/timed` for how reissuing works with timestamps.


.. _decode-budgets:

Decode Budgets
--------------

When many signed tokens are read in parallel, each decoded payload is
handed directly to the configured data serializer. A short URL-safe token
can still expand into a large payload after base64 decoding and
decompression, so a process can run out of memory while several calls
decode at the same time.

A :class:`~itsdangerous.budget.DecodeBudget` puts a shared byte limit on
payload decoding. Create one budget and pass it as ``decode_budget`` to
any of the four serializer classes (:class:`Serializer`,
:class:`~itsdangerous.timed.TimedSerializer`,
:class:`~itsdangerous.url_safe.URLSafeSerializer`, and
:class:`~itsdangerous.url_safe.URLSafeTimedSerializer`):

.. code-block:: python

    from itsdangerous import DecodeBudget
    from itsdangerous.url_safe import URLSafeSerializer

    # One payload may be at most 64 KiB when expanded, and at most
    # 256 KiB of payload bytes may be decoded at the same time.
    budget = DecodeBudget(
        max_payload_bytes=64 * 1024,
        max_inflight_bytes=256 * 1024,
    )
    s = URLSafeSerializer("secret-key", decode_budget=budget)

    payload = s.loads(token)

The same budget object can be passed to multiple serializer instances,
including instances using different keys or serializer classes. All calls
sharing it count their in-progress payloads against
``max_inflight_bytes`` together, even across threads.

The limits are validated when the budget is created: both values must be
positive integers (``bool`` is not accepted), and ``max_payload_bytes``
must not be greater than ``max_inflight_bytes``. Passing
``decode_budget=None`` or omitting the argument keeps the default
unbounded behavior; any other type raises ``ValueError``.

Bytes are counted from the decoded payload that is passed to the data
serializer's ``loads`` method. For the plain serializers this is the
serialized payload after the signature (and, for timed tokens, the
timestamp) is removed. For the URL-safe serializers it is the bytes after
URL-safe base64 decoding and, when the payload is compressed, zlib
decompression. Signatures and timestamps are not counted. A payload whose
size is exactly ``max_payload_bytes`` is allowed. Compressed payloads are
decompressed in bounded chunks, so a payload larger than the per-call
limit is rejected without first expanding it completely.

The exact payload size is reserved before the custom ``serializer.loads``
callback runs and is released when the entry point returns or raises.
Reserving the exact size means a call is never rejected because capacity
was over-counted as the per-call maximum; it is rejected only when the
payload itself exceeds ``max_payload_bytes`` or the remaining
``max_inflight_bytes`` cannot hold it. Capacity is checked without
waiting, so a call that does not fit fails immediately while a decoder
callback that is slow or blocked only holds its own reservation; other
threads can still complete or receive the over-limit error. A failed call
releases only its own reservation.

When a limit is reached, the business decoder is not called. The
:meth:`~Serializer.loads`, :meth:`~Serializer.loads_with_source`,
:meth:`~Serializer.reissue`, and :meth:`~Serializer.load` entry points
raise :class:`~itsdangerous.exc.BadPayload`. The unsafe readers
:meth:`~Serializer.loads_unsafe` and :meth:`~Serializer.load_unsafe`
instead return ``(False, None)``. Token format, signature, and timestamp
validation are unchanged and still run before the budget is checked.

Use :attr:`~itsdangerous.budget.DecodeBudget.inflight_bytes` to inspect
the number of bytes currently reserved by in-progress decodes.


API
---

.. autoclass:: Serializer
    :members:

.. autoclass:: SignatureSource
    :members:

.. autoclass:: DecodeBudget
    :members:
