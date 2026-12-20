"""Unprivileged, synthetic tests; no VM results are produced."""

from __future__ import annotations

from fnmatch import fnmatchcase
from pkgutil import iter_modules
import unittest


def load_tests(loader: unittest.TestLoader, tests: unittest.TestSuite, pattern: str | None) -> unittest.TestSuite:
    pattern = pattern or 'test*.py'
    names = [f'{__name__}.{name}' for _, name, is_package in iter_modules(__path__)
             if not is_package and fnmatchcase(f'{name}.py', pattern)]
    tests.addTests(loader.loadTestsFromNames(names))
    return tests
