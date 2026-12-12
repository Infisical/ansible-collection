"""Unit tests for the helpers in module_utils/_secrets.py."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import importlib.util
import os

import pytest

_PATH = os.path.join(
    os.path.dirname(__file__), '..', '..', '..', '..', 'plugins', 'module_utils', '_secrets.py'
)
_spec = importlib.util.spec_from_file_location('_secrets', _PATH)
_secrets = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_secrets)
find_unexpanded_references = _secrets.find_unexpanded_references


@pytest.mark.parametrize('value', [
    '${prod.github-fine-grained-tokens.repo-infra-actions}',
    '${folder.KEY}',
    '${KEY}',
    'prefix-${env.folder.KEY}-suffix',
])
def test_reference_is_found(value):
    assert find_unexpanded_references([('a', value)]) == ['a']


@pytest.mark.parametrize('value', [
    'github_pat_abcdef',
    '',
    None,
    '$HOME',
    '{not-a-reference}',
    '${}',
    '${with space}',
])
def test_plain_values_are_not_flagged(value):
    assert find_unexpanded_references([('a', value)]) == []


def test_only_keys_are_returned_sorted_and_deduplicated():
    items = [('b', '${x.y}'), ('a', '${z}'), ('b', '${q}'), ('c', 'plain')]
    assert find_unexpanded_references(items) == ['a', 'b']
