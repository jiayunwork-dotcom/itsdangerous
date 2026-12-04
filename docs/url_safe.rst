.. module:: itsdangerous.url_safe

URL Safe Serialization
======================

Often it is helpful if you can pass these trusted strings in places
where you only have a limited set of characters available. Because of
this, ItsDangerous also provides URL safe serializers:

.. code-block:: python

    from itsdangerous.url_safe import URLSafeSerializer
    s = URLSafeSerializer("secret-key")
    s.dumps([1, 2, 3, 4])
    'WzEsMiwzLDRd.wSPHqC0gR7VUqivlSukJ0IeTDgo'
    s.loads("WzEsMiwzLDRd.wSPHqC0gR7VUqivlSukJ0IeTDgo")
    [1, 2, 3, 4]

Because URL-safe tokens may be zlib-compressed, a short token can expand
into a much larger payload. Pass a shared
:class:`~itsdangerous.DecodeBudget` as ``decode_budget`` to bound the
expanded payload size and the total bytes decoded concurrently; see
:ref:`decode-budgets` in the serialization guide for details. The budget
counts the bytes after base64 decoding and decompression, and an
over-limit compressed payload is rejected during bounded decompression
rather than after a full expansion.

.. autoclass:: URLSafeSerializer

.. autoclass:: URLSafeTimedSerializer
