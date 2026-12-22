"""Validation helpers shared by the domain value objects."""


def is_integer(value: object) -> bool:
    """Check that a value is a genuine integer.

    ``bool`` is a subclass of ``int``, so ``True`` would otherwise pass an
    ``isinstance(value, int)`` check and slip through range comparisons as ``1``.

    Args:
        value (object): The value to check.

    Returns:
        bool: ``True`` if the value is an ``int`` and not a ``bool``.
    """
    return isinstance(value, int) and not isinstance(value, bool)
