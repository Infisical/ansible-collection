"""Unit tests for the read_secrets module (fake SDK client, no network)."""

from __future__ import absolute_import, division, print_function
__metaclass__ = type

import json
from types import SimpleNamespace

import pytest

from ansible.module_utils.testing import patch_module_args
from ansible_collections.infisical.vault.plugins.modules import read_secrets as module

REFERENCE = '${prod.some-folder.some-token}'


def _secret(key, value):
    return SimpleNamespace(secretKey=key, secretValue=value, to_dict=lambda: {'secretKey': key})


def _client(own, imported):
    result = SimpleNamespace(
        secrets=[_secret(k, v) for k, v in own],
        imports=[SimpleNamespace(secrets=[_secret(k, v) for k, v in imported])],
    )
    return SimpleNamespace(
        secrets=SimpleNamespace(list_secrets=lambda **kwargs: result)
    )


def _read(client, **kwargs):
    return module.get_all_secrets(
        client, 'project', 'prod', '/svc', as_dict=True, include_imports=True, **kwargs
    )


def test_unexpanded_import_is_rejected_with_the_flag_on():
    client = _client([('own', 'value')], [('token', REFERENCE)])
    with pytest.raises(ValueError) as excinfo:
        _read(client, fail_on_unexpanded_references=True)
    assert 'token' in str(excinfo.value)
    assert REFERENCE not in str(excinfo.value)


def test_unexpanded_import_is_returned_with_the_flag_off():
    client = _client([('own', 'value')], [('token', REFERENCE)])
    assert _read(client)['token'] == REFERENCE


def test_overridden_import_does_not_fail():
    client = _client([('token', 'real-value')], [('token', REFERENCE)])
    assert _read(client, fail_on_unexpanded_references=True) == {'token': 'real-value'}


def test_unexpanded_direct_secret_is_rejected():
    client = _client([('token', REFERENCE)], [])
    with pytest.raises(ValueError):
        _read(client, fail_on_unexpanded_references=True)


def _run(monkeypatch, capsys, client, **extra):
    monkeypatch.setattr(module, 'get_sdk_client', lambda *args, **kwargs: client)
    args = {
        'login_data': {'x': 'y'},
        'project_id': 'project',
        'env_slug': 'prod',
        'path': '/svc',
        'include_imports': True,
        'as_dict': True,
    }
    args.update(extra)
    with patch_module_args(args):
        with pytest.raises(SystemExit):
            module.run_module()
    return json.loads(capsys.readouterr().out)


def test_run_module_forwards_the_flag(monkeypatch, capsys):
    client = _client([('own', 'value')], [('token', REFERENCE)])
    out = _run(monkeypatch, capsys, client, fail_on_unexpanded_references=True)
    assert out['failed'] is True
    assert 'token' in out['msg']
    assert REFERENCE not in out['msg']


def test_run_module_default_is_off(monkeypatch, capsys):
    client = _client([('own', 'value')], [('token', REFERENCE)])
    out = _run(monkeypatch, capsys, client)
    assert not out.get('failed')
    assert out['secrets']['token'] == REFERENCE


def test_list_output_has_one_entry_per_key_and_the_direct_secret_wins():
    client = _client([('token', 'real-value')], [('token', REFERENCE), ('other', 'x')])
    out = module.get_all_secrets(client, 'project', 'prod', '/svc', include_imports=True)
    assert sorted(item['key'] for item in out) == ['other', 'token']
    assert {item['key']: item['value'] for item in out}['token'] == 'real-value'
