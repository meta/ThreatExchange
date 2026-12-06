# Copyright (c) Meta Platforms, Inc. and affiliates.

"""PEP 702 deprecation markers for pytx APIs."""

import sys
from typing import TYPE_CHECKING

if sys.version_info < (3, 13):
    from typing_extensions import deprecated as deprecated
elif (
    TYPE_CHECKING
    or (3, 13, 8) <= sys.version_info < (3, 14)
    or sys.version_info >= (3, 14, 1)
):
    from warnings import deprecated as deprecated
else:
    # Older stdlib decorators can skip cooperative __init_subclass__ calls.
    # https://github.com/python/cpython/pull/138210
    from typing_extensions import deprecated as deprecated
