# Copyright (c) Meta Platforms, Inc. and affiliates.

import gc
import logging
import platform
from typing import Optional


def trim_process_memory(
    logger: Optional[logging.Logger] = None, label: str = ""
) -> bool:
    """
    Aggressively attempt to return freed memory to the OS.

    - Always runs gc.collect() first
    - On Linux, purges jemalloc if loaded, otherwise calls glibc's malloc_trim(0)

    Returns True if the allocator accepted the trim request; False otherwise.
    """
    # Always collect Python garbage first
    gc.collect()

    # Only Linux/glibc generally supports malloc_trim
    system = platform.system().lower()
    if system != "linux":
        if logger:
            logger.debug(
                "%s trim_process_memory: malloc_trim not supported on %s", label, system
            )
        return False

    try:
        import ctypes  # noqa: WPS433

        mallctl = getattr(ctypes.CDLL(None), "mallctl", None)
        if mallctl is not None:
            purge = b"arena.4096.purge"  # 4096 is jemalloc's MALLCTL_ARENAS_ALL.
            result = mallctl(purge, None, None, None, ctypes.c_size_t(0))
            if logger:
                if result == 0:
                    logger.info(
                        "%s Called jemalloc purge to release freed memory", label
                    )
                else:
                    logger.debug("%s jemalloc purge returned error %d", label, result)
            return result == 0

        libc = ctypes.CDLL("libc.so.6")
        if hasattr(libc, "malloc_trim"):
            libc.malloc_trim(0)
            if logger:
                logger.info("%s Called malloc_trim(0) to release freed memory", label)
            return True
        if logger:
            logger.debug("%s trim_process_memory: libc has no malloc_trim", label)
    except OSError as exc:  # pragma: no cover — platform specific (lib load)
        if logger:
            logger.debug(
                "%s trim_process_memory: failed to load libc: %s", label, str(exc)
            )
        return False
    except AttributeError as exc:  # pragma: no cover — platform specific (symbol)
        if logger:
            logger.debug(
                "%s trim_process_memory: malloc_trim symbol not available: %s",
                label,
                str(exc),
            )
        return False
    return False
