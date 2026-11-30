"""Unprivileged, synthetic tests; no VM results are produced."""

from fnmatch import fnmatchcase
from pkgutil import iter_modules


def load_tests(loader, tests, pattern):
    pattern = pattern or 'test*.py'
    names = (f'{__name__}.{name}' for _, name, is_package in iter_modules(__path__)
             if not is_package and fnmatchcase(f'{name}.py', pattern))
    tests.addTests(loader.loadTestsFromNames(names))
    return tests
