# Copyright (c) 2023, Poh Wei Sheng <weisheng-p@hotmail.sg>
# GNU General Public License v3.0+ (see COPYING or https://www.gnu.org/licenses/gpl-3.0.txt)
# SPDX-License-Identifier: GPL-3.0-or-later

from __future__ import annotations

import json
import types
import unittest
from unittest.mock import (
    MagicMock,
    mock_open,
    patch,
)

import pytest

from ansible.errors import AnsibleOptionsError
from ansible.plugins.loader import lookup_loader

ENCODE_RESULT = "Foobar"
PRIVATE_KEY = "private_key"


class MockJWT(MagicMock):
    def encode(self, payload, key, alg):
        return ENCODE_RESULT


class serialization(MagicMock):
    def load_pem_private_key(self, key_bytes, password):
        return PRIVATE_KEY


class MockResponse(MagicMock):
    response_token = "Bar"

    def read(self):
        return json.dumps(
            {
                "token": self.response_token,
            }
        ).encode("utf-8")


class MockInstallationResponse(MagicMock):
    def __init__(self, installation):
        super().__init__()
        self.installation = installation

    def read(self):
        return json.dumps(self.installation).encode("utf-8")


@pytest.fixture
def github_app_access_token_module(mocker):
    pyjwt = types.ModuleType("jwt")
    pyjwt.encode = MagicMock(return_value=ENCODE_RESULT)
    module = "ansible_collections.community.general.plugins.lookup.github_app_access_token"
    mocker.patch.multiple(
        module,
        create=True,
        open=mock_open(read_data="foo_bar"),
        jwt=pyjwt,
        HAS_JWT=True,
        HAS_PYTHON_JWT=False,
        HAS_CRYPTOGRAPHY=True,
        serialization=serialization(),
    )
    return module


class TestLookupModule(unittest.TestCase):
    def test_get_token_with_file_with_pyjwt(self):
        pyjwt = types.ModuleType("jwt")
        pyjwt.encode = MagicMock(return_value=ENCODE_RESULT)
        with (
            patch.multiple(
                "ansible_collections.community.general.plugins.lookup.github_app_access_token",
                create=True,
                open=mock_open(read_data="foo_bar"),
                open_url=MagicMock(return_value=MockResponse()),
                jwt=pyjwt,
                HAS_JWT=True,
                HAS_PYTHON_JWT=False,
                HAS_CRYPTOGRAPHY=True,
                serialization=serialization(),
            ),
        ):
            lookup = lookup_loader.get("community.general.github_app_access_token")
            self.assertListEqual(
                [MockResponse.response_token],
                lookup.run([], key_path="key", app_id="app_id", installation_id="installation_id", token_expiry=600),
            )

    def test_get_token_with_fact_with_pyjwt(self):
        pyjwt = types.ModuleType("jwt")
        pyjwt.encode = MagicMock(return_value=ENCODE_RESULT)
        with (
            patch.multiple(
                "ansible_collections.community.general.plugins.lookup.github_app_access_token",
                create=True,
                open=mock_open(read_data="foo_bar"),
                open_url=MagicMock(return_value=MockResponse()),
                jwt=pyjwt,
                HAS_JWT=True,
                HAS_PYTHON_JWT=False,
                HAS_CRYPTOGRAPHY=True,
                serialization=serialization(),
            ),
        ):
            lookup = lookup_loader.get("community.general.github_app_access_token")
            self.assertListEqual(
                [MockResponse.response_token],
                lookup.run(
                    [], app_id="app_id", installation_id="installation_id", private_key="foo_bar", token_expiry=600
                ),
            )

    def test_get_token_with_python_jwt(self):
        with (
            patch.multiple(
                "ansible_collections.community.general.plugins.lookup.github_app_access_token",
                create=True,
                open=mock_open(read_data="foo_bar"),
                open_url=MagicMock(return_value=MockResponse()),
                HAS_JWT=True,
                HAS_PYTHON_JWT=True,
                jwk_from_pem=MagicMock(return_value="private_key"),
                jwt_instance=MockJWT(),
            ),
        ):
            lookup = lookup_loader.get("community.general.github_app_access_token")
            self.assertListEqual(
                [MockResponse.response_token],
                lookup.run([], key_path="key", app_id="app_id", installation_id="installation_id", token_expiry=600),
            )

    def test_get_token_with_fact_with_python_jwt(self):
        with (
            patch.multiple(
                "ansible_collections.community.general.plugins.lookup.github_app_access_token",
                create=True,
                open=mock_open(read_data="foo_bar"),
                open_url=MagicMock(return_value=MockResponse()),
                HAS_JWT=True,
                HAS_PYTHON_JWT=True,
                jwk_from_pem=MagicMock(return_value="private_key"),
                jwt_instance=MockJWT(),
            ),
        ):
            lookup = lookup_loader.get("community.general.github_app_access_token")
            self.assertListEqual(
                [MockResponse.response_token],
                lookup.run(
                    [], app_id="app_id", installation_id="installation_id", private_key="foo_bar", token_expiry=600
                ),
            )


def test_get_token_with_client_id_alias(mocker):
    pyjwt = types.ModuleType("jwt")
    encode_mock = MagicMock(return_value=ENCODE_RESULT)
    pyjwt.encode = encode_mock
    module = "ansible_collections.community.general.plugins.lookup.github_app_access_token"
    mocker.patch.multiple(
        module,
        create=True,
        open=mock_open(read_data="foo_bar"),
        open_url=MagicMock(return_value=MockResponse()),
        jwt=pyjwt,
        HAS_JWT=True,
        HAS_PYTHON_JWT=False,
        HAS_CRYPTOGRAPHY=True,
        serialization=serialization(),
    )

    lookup = lookup_loader.get("community.general.github_app_access_token")
    result = lookup.run(
        [], key_path="key", client_id="Iv1.a1b2c3d4e5f6g7h8", installation_id="installation_id", token_expiry=600
    )

    assert result == [MockResponse.response_token]
    assert encode_mock.call_args.args[0]["iss"] == "Iv1.a1b2c3d4e5f6g7h8"


def test_get_token_without_installation_id(mocker, github_app_access_token_module):
    open_url_mock = mocker.patch(
        f"{github_app_access_token_module}.open_url",
        side_effect=[MockInstallationResponse({"id": 42}), MockResponse()],
    )

    lookup = lookup_loader.get("community.general.github_app_access_token")
    result = lookup.run(
        [],
        key_path="key",
        app_id="app_id",
        owner="hidden_user",
        repo="super-secret-repo",
        github_url="https://ghe.example.com/api/v3",
        token_expiry=600,
    )

    assert result == [MockResponse.response_token]
    assert (
        open_url_mock.call_args_list[0].args[0]
        == "https://ghe.example.com/api/v3/repos/hidden_user/super-secret-repo/installation"
    )
    assert open_url_mock.call_args_list[1].args[0] == "https://ghe.example.com/api/v3/app/installations/42/access_tokens"


@pytest.mark.parametrize("options", [{}, {"owner": "hidden_user"}, {"repo": "super-secret-repo"}])
def test_owner_and_repo_are_required_without_installation_id(github_app_access_token_module, options):
    lookup = lookup_loader.get("community.general.github_app_access_token")
    with pytest.raises(AnsibleOptionsError, match="owner and repo are required"):
        lookup.run([], key_path="key", app_id="app_id", token_expiry=600, **options)


@pytest.mark.parametrize(
    "options",
    [
        {"owner": "hidden_user"},
        {"repo": "super-secret-repo"},
        {"owner": "hidden_user", "repo": "super-secret-repo"},
    ],
)
def test_installation_id_is_mutually_exclusive_with_owner_and_repo(
    github_app_access_token_module,
    options,
):
    lookup = lookup_loader.get("community.general.github_app_access_token")
    with pytest.raises(AnsibleOptionsError, match="installation_id is mutually exclusive"):
        lookup.run(
            [], key_path="key", app_id="app_id", installation_id="installation_id", token_expiry=600, **options
        )
