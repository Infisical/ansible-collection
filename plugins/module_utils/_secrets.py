"""Secret utilities for Infisical Ansible Collection.

This module provides helper functions for working with secrets.
"""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import re


# Fields to exclude from secret responses (internal fields that are not relevant to the user or deprecated, duplicates of other fields)
EXCLUDED_SECRET_FIELDS = ('_id', 'metadata')

def clean_secret_dict(secret_dict):
    """Remove deprecated fields from a secret dictionary.
    
    Args:
        secret_dict: A dictionary from secret.to_dict()
        
    Returns:
        A new dictionary with deprecated fields removed
    """
    return {k: v for k, v in secret_dict.items() if k not in EXCLUDED_SECRET_FIELDS}


# Infisical secret references: ${KEY}, ${folder.KEY} or ${env.folder.KEY}.
_REFERENCE_RE = re.compile(r'\$\{[A-Za-z0-9_.-]+\}')


def find_unexpanded_references(items):
    """Return the sorted keys of secrets whose value still holds a reference.

    A reference such as ``${prod.folder.KEY}`` that the server could not expand
    (typically because the reading identity may not read the referenced secret)
    comes back as literal text, e.g. for secrets read through a secret import,
    instead of an error.

    Args:
        items: An iterable of ``(key, value)`` pairs.

    Returns:
        A sorted list of keys. Values are never returned.
    """
    return sorted({key for key, value in items if value and _REFERENCE_RE.search(value)})
