from __future__ import annotations

import collections.abc as cabc
import copy
import json
import typing as t

from .encoding import want_bytes
from .exc import BadPayload
from .exc import BadSignature
from .exc import SignatureExpired
from .signer import _make_keys_list
from .signer import HMACAlgorithm
from .signer import Signer

#: Separates the serializer's salt from the length-prefixed scope material
#: when deriving the signer salt. It is namespaced so that scoped salts do
#: not collide with salts passed directly to a signer.
_SCOPE_SALT_MARKER = b"itsdangerous.scope|"


def _validate_scope_part(name: str, value: t.Any) -> bytes:
    """Validate and return an audience or purpose value."""
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes, not {type(value).__name__}.")

    if not 1 <= len(value) <= 64:
        raise ValueError(f"{name} must be between 1 and 64 bytes long.")

    return value


class Scope(t.NamedTuple):
    """An authenticated scope bound to a serializer by
    :meth:`Serializer.scoped`.

    The two parts are length-prefixed so that the order and boundaries are
    unambiguous: two scopes whose parts happen to concatenate to the same
    bytes are still different scopes.
    """

    audience: bytes
    purpose: bytes

    def material(self) -> bytes:
        """The unambiguous byte representation of the scope."""
        return (
            len(self.audience).to_bytes(2, "big")
            + self.audience
            + len(self.purpose).to_bytes(2, "big")
            + self.purpose
        )

    def combine_salt(self, salt: str | bytes | None) -> bytes:
        """Derive the signer salt from the configured salt and the scope.

        A per-call salt is still part of the derived salt, but it can never
        remove or replace the scope material.
        """
        base = b"" if salt is None else want_bytes(salt)
        return base + _SCOPE_SALT_MARKER + self.material()


if t.TYPE_CHECKING:
    import typing_extensions as te

    # This should be either be str or bytes. To avoid having to specify the
    # bound type, it falls back to a union if structural matching fails.
    _TSerialized = te.TypeVar("_TSerialized", bound=str | bytes, default=str | bytes)
else:
    # Still available at runtime on Python < 3.13, but without the default.
    _TSerialized = t.TypeVar("_TSerialized", bound=str | bytes)


class SignatureSource(t.NamedTuple):
    """Describes where a verified signature came from.

    This is the second item returned by
    :meth:`Serializer.loads_with_source`. It is a named tuple of
    ``(key_index, signer_index, is_latest)``. Fields can be accessed as
    attributes, by name, or by position.

    :param key_index: The zero-based index in
        :attr:`Serializer.secret_keys` of the key that verified the
        signature. This is ``None`` if no single key could be identified.
    :param signer_index: ``None`` if the serializer's primary signer
        verified the signature, otherwise the zero-based index of the
        entry in :attr:`Serializer.fallback_signers` that verified it.
    :param is_latest: ``True`` only if the primary signer verified the
        signature with the newest key, the last item in
        :attr:`Serializer.secret_keys`. This is the same condition
        :meth:`Serializer.reissue` uses to decide that a token does not
        need to be re-signed.

    .. versionadded:: 2.3
    """

    key_index: int | None
    signer_index: int | None
    is_latest: bool

    def __getitem__(self, key: t.Any) -> t.Any:
        # Allow lookup by field name as well as by position.
        if isinstance(key, str):
            try:
                return getattr(self, key)
            except AttributeError:
                raise KeyError(key) from None

        return tuple.__getitem__(self, key)

    def __eq__(self, other: object) -> bool:
        # Compare equal to a dict with the same values, and to a tuple of
        # the two indexes or all three values, so callers can check the
        # result without depending on the exact representation.
        if isinstance(other, dict):
            return self._asdict() == other

        if isinstance(other, (tuple, list)):
            if len(other) == 2:
                return (self.key_index, self.signer_index) == tuple(other)

            return tuple(self) == tuple(other)

        return NotImplemented

    def __ne__(self, other: object) -> bool:
        result = self.__eq__(other)

        if result is NotImplemented:
            return t.cast(bool, result)

        return not result

    def __hash__(self) -> int:
        return tuple.__hash__(self)

    def __repr__(self) -> str:
        return (
            f"{type(self).__name__}(key_index={self.key_index!r},"
            f" signer_index={self.signer_index!r}, is_latest={self.is_latest!r})"
        )

    @property
    def secret_key_index(self) -> int | None:
        """An alias for :attr:`key_index`."""
        return self.key_index

    @property
    def fallback_signer_index(self) -> int | None:
        """An alias for :attr:`signer_index`."""
        return self.signer_index

    @property
    def is_primary_signer(self) -> bool:
        """Whether the primary signer verified the signature."""
        return self.signer_index is None

    @property
    def is_fallback_signer(self) -> bool:
        """Whether a fallback signer verified the signature."""
        return self.signer_index is not None


class _PDataSerializer(t.Protocol[_TSerialized]):
    def loads(self, payload: _TSerialized, /) -> t.Any: ...
    # A signature with additional arguments is not handled correctly by type
    # checkers right now, so an overload is used below for serializers that
    # don't match this strict protocol.
    def dumps(self, obj: t.Any, /) -> _TSerialized: ...


# Use TypeIs once it's available in typing_extensions or 3.13.
def is_text_serializer(
    serializer: _PDataSerializer[t.Any],
) -> te.TypeGuard[_PDataSerializer[str]]:
    """Checks whether a serializer generates text or binary."""
    return isinstance(serializer.dumps({}), str)


class Serializer(t.Generic[_TSerialized]):
    """A serializer wraps a :class:`~itsdangerous.signer.Signer` to
    enable serializing and securely signing data other than bytes. It
    can unsign to verify that the data hasn't been changed.

    The serializer provides :meth:`dumps` and :meth:`loads`, similar to
    :mod:`json`, and by default uses :mod:`json` internally to serialize
    the data to bytes.

    The secret key should be a random string of ``bytes`` and should not
    be saved to code or version control. Different salts should be used
    to distinguish signing in different contexts. See :doc:`/concepts`
    for information about the security of the secret key and salt.

    :param secret_key: The secret key to sign and verify with. Can be a
        list of keys, oldest to newest, to support key rotation.
    :param salt: Extra key to combine with ``secret_key`` to distinguish
        signatures in different contexts.
    :param serializer: An object that provides ``dumps`` and ``loads``
        methods for serializing data to a string. Defaults to
        :attr:`default_serializer`, which defaults to :mod:`json`.
    :param serializer_kwargs: Keyword arguments to pass when calling
        ``serializer.dumps``.
    :param signer: A ``Signer`` class to instantiate when signing data.
        Defaults to :attr:`default_signer`, which defaults to
        :class:`~itsdangerous.signer.Signer`.
    :param signer_kwargs: Keyword arguments to pass when instantiating
        the ``Signer`` class.
    :param fallback_signers: List of signer parameters to try when
        unsigning with the default signer fails. Each item can be a dict
        of ``signer_kwargs``, a ``Signer`` class, or a tuple of
        ``(signer, signer_kwargs)``. Defaults to
        :attr:`default_fallback_signers`.

    .. versionchanged:: 2.0
        Added support for key rotation by passing a list to
        ``secret_key``.

    .. versionchanged:: 2.0
        Removed the default SHA-512 fallback signer from
        ``default_fallback_signers``.

    .. versionchanged:: 1.1
        Added support for ``fallback_signers`` and configured a default
        SHA-512 fallback. This fallback is for users who used the yanked
        1.0.0 release which defaulted to SHA-512.

    .. versionchanged:: 0.14
        The ``signer`` and ``signer_kwargs`` parameters were added to
        the constructor.
    """

    #: The default serialization module to use to serialize data to a
    #: string internally. The default is :mod:`json`, but can be changed
    #: to any object that provides ``dumps`` and ``loads`` methods.
    default_serializer: _PDataSerializer[t.Any] = json

    #: The default ``Signer`` class to instantiate when signing data.
    #: The default is :class:`itsdangerous.signer.Signer`.
    default_signer: type[Signer] = Signer

    #: The default fallback signers to try when unsigning fails.
    default_fallback_signers: list[
        dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
    ] = []

    # Serializer[str] if no data serializer is provided, or if it returns str.
    @t.overload
    def __init__(
        self: Serializer[str],
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None = b"itsdangerous",
        serializer: None | _PDataSerializer[str] = None,
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ): ...

    # Serializer[bytes] with a bytes data serializer positional argument.
    @t.overload
    def __init__(
        self: Serializer[bytes],
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None,
        serializer: _PDataSerializer[bytes],
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ): ...

    # Serializer[bytes] with a bytes data serializer keyword argument.
    @t.overload
    def __init__(
        self: Serializer[bytes],
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None = b"itsdangerous",
        *,
        serializer: _PDataSerializer[bytes],
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ): ...

    # Fall back with a positional argument. If the strict signature of
    # _PDataSerializer doesn't match, fall back to a union, requiring the user
    # to specify the type.
    @t.overload
    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None,
        serializer: t.Any,
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ): ...

    # Fall back with a keyword argument.
    @t.overload
    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None = b"itsdangerous",
        *,
        serializer: t.Any,
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ): ...

    def __init__(
        self,
        secret_key: str | bytes | cabc.Iterable[str] | cabc.Iterable[bytes],
        salt: str | bytes | None = b"itsdangerous",
        serializer: t.Any | None = None,
        serializer_kwargs: dict[str, t.Any] | None = None,
        signer: type[Signer] | None = None,
        signer_kwargs: dict[str, t.Any] | None = None,
        fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ]
        | None = None,
    ):
        #: The list of secret keys to try for verifying signatures, from
        #: oldest to newest. The newest (last) key is used for signing.
        #:
        #: This allows a key rotation system to keep a list of allowed
        #: keys and remove expired ones.
        self.secret_keys: list[bytes] = _make_keys_list(secret_key)

        if salt is not None:
            salt = want_bytes(salt)
            # if salt is None then the signer's default is used

        self.salt = salt

        if serializer is None:
            serializer = self.default_serializer

        self.serializer: _PDataSerializer[_TSerialized] = serializer
        self.is_text_serializer: bool = is_text_serializer(serializer)

        if signer is None:
            signer = self.default_signer

        self.signer: type[Signer] = signer
        self.signer_kwargs: dict[str, t.Any] = signer_kwargs or {}

        if fallback_signers is None:
            fallback_signers = list(self.default_fallback_signers)

        self.fallback_signers: list[
            dict[str, t.Any] | tuple[type[Signer], dict[str, t.Any]] | type[Signer]
        ] = fallback_signers
        self.serializer_kwargs: dict[str, t.Any] = serializer_kwargs or {}

        #: The scope bound to this serializer, or ``None`` for an unscoped
        #: serializer. Use :meth:`scoped` to create a scoped copy.
        self.scope: Scope | None = None

    @property
    def secret_key(self) -> bytes:
        """The newest (last) entry in the :attr:`secret_keys` list. This
        is for compatibility from before key rotation support was added.
        """
        return self.secret_keys[-1]

    def load_payload(
        self, payload: bytes, serializer: _PDataSerializer[t.Any] | None = None
    ) -> t.Any:
        """Loads the encoded object. This function raises
        :class:`.BadPayload` if the payload is not valid. The
        ``serializer`` parameter can be used to override the serializer
        stored on the class. The encoded ``payload`` should always be
        bytes.
        """
        if serializer is None:
            use_serializer = self.serializer
            is_text = self.is_text_serializer
        else:
            use_serializer = serializer
            is_text = is_text_serializer(serializer)

        try:
            if is_text:
                return use_serializer.loads(payload.decode("utf-8"))  # type: ignore[arg-type]

            return use_serializer.loads(payload)  # type: ignore[arg-type]
        except Exception as e:
            raise BadPayload(
                "Could not load the payload because an exception"
                " occurred on unserializing the data.",
                original_error=e,
            ) from e

    def dump_payload(self, obj: t.Any) -> bytes:
        """Dumps the encoded object. The return value is always bytes.
        If the internal serializer returns text, the value will be
        encoded as UTF-8.
        """
        return want_bytes(self.serializer.dumps(obj, **self.serializer_kwargs))

    def make_signer(self, salt: str | bytes | None = None) -> Signer:
        """Creates a new instance of the signer to be used. The default
        implementation uses the :class:`.Signer` base class.
        """
        if salt is None:
            salt = self.salt

        if self.scope is not None:
            # Bind the scope into the signer's salt. The signer derives its
            # key from this salt, so the scope is authenticated by the
            # signature and a per-call salt cannot change the scope.
            salt = self.scope.combine_salt(salt)

        return self.signer(self.secret_keys, salt=salt, **self.signer_kwargs)

    def scoped(self, audience: bytes, purpose: bytes) -> te.Self:
        """Create a copy of this serializer bound to an authenticated
        ``audience`` and ``purpose``.

        The returned object is the same concrete type as this serializer and
        shares its signing configuration, including the secret keys, salt,
        signer, and fallback signers. This serializer is not changed.

        A token produced by the scoped copy can only be read by a serializer
        with the same scope. Tokens from an unscoped serializer, or from a
        serializer with a different scope, fail signature validation and
        raise :exc:`.BadSignature` before the payload is decoded. The
        configured :attr:`salt` remains in effect, but a ``salt`` passed to
        an individual method call cannot change the scope.

        :param audience: Between 1 and 64 bytes. Identifies who the token is
            intended for.
        :param purpose: Between 1 and 64 bytes. Identifies what the token is
            intended to be used for.

        :raises ValueError: If either argument is not 1 to 64 bytes, or if
            any configured signer does not use the library's
            :class:`.HMACAlgorithm`.

        .. versionadded:: 2.3
        """
        audience = _validate_scope_part("audience", audience)
        purpose = _validate_scope_part("purpose", purpose)
        scope = Scope(audience=audience, purpose=purpose)

        # The scope is only authenticated if every signer actually produces
        # an HMAC. Check the primary signer and every fallback signer the
        # same way they are constructed during unsigning.
        for signer, _, _ in self._iter_unsigners_with_source():
            if not isinstance(signer.algorithm, HMACAlgorithm):
                raise ValueError(
                    "scoped() requires every signer to use the library's"
                    " HMACAlgorithm."
                )

        rv = copy.copy(self)
        rv.scope = scope
        return rv

    def iter_unsigners(self, salt: str | bytes | None = None) -> cabc.Iterator[Signer]:
        """Iterates over all signers to be tried for unsigning. Starts
        with the configured signer, then constructs each signer
        specified in ``fallback_signers``.
        """
        for signer, _, _ in self._iter_unsigners_with_source(salt):
            yield signer

    def _iter_unsigners_with_source(
        self, salt: str | bytes | None = None
    ) -> cabc.Iterator[tuple[Signer, int | None, int | None]]:
        """Iterates over signers like :meth:`iter_unsigners`, but also
        yields the index of the fallback signer entry and the index of
        the secret key used to construct the signer.

        The primary signer is yielded with both indexes set to ``None``,
        since it tries every key itself. Fallback signers are constructed
        with one key at a time, so their key index is known.
        """
        if salt is None:
            salt = self.salt

        signer_salt: str | bytes | None

        if self.scope is not None:
            # Bind the scope into the salt used by the primary and every
            # fallback signer, so each signer authenticates the same scope.
            signer_salt = self.scope.combine_salt(salt)
        else:
            signer_salt = salt

        yield self.make_signer(salt), None, None

        for signer_index, fallback in enumerate(self.fallback_signers):
            # The serializer's salt always wins; a salt in the kwargs would
            # otherwise collide with the explicit argument. Pass the rest
            # through so other signer arguments are preserved.
            if isinstance(fallback, dict):
                kwargs = {k: v for k, v in fallback.items() if k != "salt"}
                fallback = self.signer
            elif isinstance(fallback, tuple):
                fallback, fallback_kwargs = fallback
                kwargs = {k: v for k, v in fallback_kwargs.items() if k != "salt"}
            else:
                kwargs = self.signer_kwargs

            for key_index, secret_key in enumerate(self.secret_keys):
                yield (
                    fallback(secret_key, salt=signer_salt, **kwargs),
                    signer_index,
                    key_index,
                )

    def _make_source(
        self,
        signer: Signer,
        signer_index: int | None,
        key_index: int | None,
        s: bytes,
        verify_key: cabc.Callable[[t.Any, bytes], t.Any] | None = None,
    ) -> SignatureSource:
        """Determine the :class:`SignatureSource` for a token that the
        given signer successfully unsigned.
        """
        if signer_index is None:
            # The primary signer was given all keys, so find out which
            # one verified the signature. Each key is tried on its own,
            # newest first, matching the order the signer tries them in.
            # This uses the same verification method as unsigning, so
            # subclasses that override it are respected. A copy of the
            # signer is used each time, so concurrent calls sharing a
            # signer instance cannot affect each other.
            if verify_key is None:

                def verify_key(signer: Signer, value: bytes) -> t.Any:
                    return signer.unsign(value)

            key_index = None

            for index in range(len(signer.secret_keys) - 1, -1, -1):
                copy_signer = copy.copy(signer)
                copy_signer.secret_keys = [signer.secret_keys[index]]

                try:
                    verify_key(copy_signer, s)
                except BadSignature:
                    continue

                key_index = index
                break

        # Only the primary signer using the newest key is considered
        # up to date. A fallback signer is never considered latest, even
        # if it used the newest key.
        is_latest = signer_index is None and key_index == len(self.secret_keys) - 1
        return SignatureSource(
            key_index=key_index, signer_index=signer_index, is_latest=is_latest
        )

    def _unsign_with_source(
        self,
        s: str | bytes,
        salt: str | bytes | None = None,
        unsign_kwargs: dict[str, t.Any] | None = None,
        unsign: cabc.Callable[[t.Any, bytes], t.Any] | None = None,
        verify_key: cabc.Callable[[t.Any, bytes], t.Any] | None = None,
        raise_expired: bool = False,
    ) -> tuple[t.Any, SignatureSource, Signer]:
        """Unsign a token, returning the unsigned value, where it was
        verified from, and the signer that verified it.

        By default the signer's ``unsign`` method is called, forwarding
        ``unsign_kwargs`` if given. The ``unsign`` callable can be used
        by subclasses to call a different method on the signer, such as
        one that also returns the timestamp. ``verify_key`` is used the
        same way only to find out which key verified the signature, and
        should perform the same checks without time based validation.

        This is the shared implementation used by :meth:`loads`,
        :meth:`loads_with_source`, and :meth:`reissue`, so they always
        agree on the source of a token.

        Raises :exc:`.BadSignature` if no signer verifies the token. If
        ``raise_expired`` is true, :exc:`.SignatureExpired` is raised
        immediately instead of trying the next signer, matching
        :class:`TimedSerializer`.
        """
        if verify_key is None:
            if unsign is not None:
                verify_key = unsign
            elif unsign_kwargs is None:

                def verify_key(signer: Signer, value: bytes) -> t.Any:
                    return signer.unsign(value)

            else:

                def verify_key(signer: Signer, value: bytes) -> t.Any:
                    return signer.unsign(value, **unsign_kwargs)

        s = want_bytes(s)
        last_exception: BadSignature | None = None

        for signer, signer_index, key_index in self._iter_unsigners_with_source(salt):
            try:
                if unsign is not None:
                    unsigned = unsign(signer, s)
                elif unsign_kwargs is None:
                    unsigned = signer.unsign(s)
                else:
                    unsigned = signer.unsign(s, **unsign_kwargs)
            except SignatureExpired as err:
                # The signature was unsigned successfully but was
                # expired. :class:`TimedSerializer` does not try the next
                # signer in this case, but the base serializer treats it
                # like any other bad signature.
                if raise_expired:
                    raise

                last_exception = err
                continue
            except BadSignature as err:
                last_exception = err
                continue

            source = self._make_source(signer, signer_index, key_index, s, verify_key)
            return unsigned, source, signer

        raise t.cast(BadSignature, last_exception)

    def _sign_payload(
        self, payload: bytes, salt: str | bytes | None = None
    ) -> _TSerialized:
        """Sign an already serialized payload with the newest key. This
        is used by :meth:`dumps` and :meth:`reissue`.
        """
        rv = self.make_signer(salt).sign(payload)

        if self.is_text_serializer:
            return rv.decode("utf-8")  # type: ignore[return-value]

        return rv  # type: ignore[return-value]

    def dumps(self, obj: t.Any, salt: str | bytes | None = None) -> _TSerialized:
        """Returns a signed string serialized with the internal
        serializer. The return value can be either a byte or unicode
        string depending on the format of the internal serializer.
        """
        return self._sign_payload(want_bytes(self.dump_payload(obj)), salt)

    def dump(self, obj: t.Any, f: t.IO[t.Any], salt: str | bytes | None = None) -> None:
        """Like :meth:`dumps` but dumps into a file. The file handle has
        to be compatible with what the internal serializer expects.
        """
        f.write(self.dumps(obj, salt))

    def loads(
        self, s: str | bytes, salt: str | bytes | None = None, **kwargs: t.Any
    ) -> t.Any:
        """Reverse of :meth:`dumps`. Raises :exc:`.BadSignature` if the
        signature validation fails.
        """
        s = want_bytes(s)
        last_exception = None

        for signer in self.iter_unsigners(salt):
            try:
                return self.load_payload(signer.unsign(s))
            except BadSignature as err:
                last_exception = err

        raise t.cast(BadSignature, last_exception)

    def loads_with_source(
        self, s: str | bytes, salt: str | bytes | None = None, **kwargs: t.Any
    ) -> tuple[t.Any, SignatureSource]:
        """Like :meth:`loads`, but returns a ``(payload, source)`` tuple.
        ``source`` is a :class:`SignatureSource` describing which secret
        key and signer verified the token.

        The arguments are the same as :meth:`loads`. Raises the same
        exceptions as :meth:`loads` if the signature fails to verify or
        the payload cannot be deserialized.

        .. versionadded:: 2.3
        """
        unsigned, source, _ = self._unsign_with_source(s, salt=salt)
        return self.load_payload(unsigned), source

    def reissue(
        self, token: str | bytes, salt: str | bytes | None = None
    ) -> _TSerialized:
        """Re-sign a token with the newest key if it was signed by an
        older key or by a fallback signer.

        If the token was already signed by the primary signer with the
        newest key, it is returned unchanged. Otherwise the payload is
        signed again with the primary signer and the newest key. The
        salt, serialization format, and payload are not changed.

        The signature and payload must be valid, otherwise
        :exc:`.BadSignature` or :exc:`.BadPayload` is raised, just like
        :meth:`loads`.

        .. versionadded:: 2.3
        """
        unsigned, source, _ = self._unsign_with_source(token, salt=salt)

        # Only reissue tokens that can actually be read, matching the
        # errors loads would raise.
        self.load_payload(t.cast(bytes, unsigned))

        if source.is_latest:
            return token  # type: ignore[return-value]

        return self._sign_payload(t.cast(bytes, unsigned), salt)

    def load(self, f: t.IO[t.Any], salt: str | bytes | None = None) -> t.Any:
        """Like :meth:`loads` but loads from a file."""
        return self.loads(f.read(), salt)

    def loads_unsafe(
        self, s: str | bytes, salt: str | bytes | None = None
    ) -> tuple[bool, t.Any]:
        """Like :meth:`loads` but without verifying the signature. This
        is potentially very dangerous to use depending on how your
        serializer works. The return value is ``(signature_valid,
        payload)`` instead of just the payload. The first item will be a
        boolean that indicates if the signature is valid. This function
        never fails.

        Use it for debugging only and if you know that your serializer
        module is not exploitable (for example, do not use it with a
        pickle serializer).

        .. versionadded:: 0.15
        """
        return self._loads_unsafe_impl(s, salt)

    def _loads_unsafe_impl(
        self,
        s: str | bytes,
        salt: str | bytes | None,
        load_kwargs: dict[str, t.Any] | None = None,
        load_payload_kwargs: dict[str, t.Any] | None = None,
    ) -> tuple[bool, t.Any]:
        """Low level helper function to implement :meth:`loads_unsafe`
        in serializer subclasses.
        """
        if load_kwargs is None:
            load_kwargs = {}

        try:
            return True, self.loads(s, salt=salt, **load_kwargs)
        except BadSignature as e:
            if self.scope is not None and not isinstance(e, SignatureExpired):
                # A scoped serializer never exposes a payload that did not
                # authenticate with the scope, salt, and signature. An
                # expired signature did authenticate, so it is handled like
                # an unscoped timed serializer below.
                return False, None

            if e.payload is None:
                return False, None

            if load_payload_kwargs is None:
                load_payload_kwargs = {}

            try:
                return (
                    False,
                    self.load_payload(e.payload, **load_payload_kwargs),
                )
            except BadPayload:
                return False, None

    def load_unsafe(
        self, f: t.IO[t.Any], salt: str | bytes | None = None
    ) -> tuple[bool, t.Any]:
        """Like :meth:`loads_unsafe` but loads from a file.

        .. versionadded:: 0.15
        """
        return self.loads_unsafe(f.read(), salt=salt)
