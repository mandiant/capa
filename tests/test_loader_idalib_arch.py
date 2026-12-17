# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import sys
from pathlib import Path
from unittest import mock

import pytest

import capa.ida
import capa.loader
import capa.features.extractors.ida
from capa.exceptions import UnsupportedArchError
from capa.features.common import OS_AUTO, FORMAT_ELF, FORMAT_SC32


@pytest.mark.parametrize(
    "input_format,is_supported,should_raise",
    [
        (FORMAT_ELF, True, False),
        (FORMAT_ELF, False, True),
        (FORMAT_SC32, False, False),
    ],
)
def test_idalib_backend_checks_architecture(monkeypatch, input_format, is_supported, should_raise):
    # IDA isn't needed: the modules that the backend imports are replaced with mocks.
    idapro = mock.MagicMock()
    idapro.open_database.return_value = 0
    helpers = mock.MagicMock()
    helpers.is_supported_arch_type.return_value = is_supported
    extractor = mock.MagicMock()
    idalib = mock.MagicMock()
    idalib.is_idalib_installed.return_value = True

    monkeypatch.setitem(sys.modules, "idapro", idapro)
    monkeypatch.setitem(sys.modules, "ida_auto", mock.MagicMock())
    for package, name, module in (
        (capa.ida, "helpers", helpers),
        (capa.features.extractors.ida, "extractor", extractor),
        (capa.features.extractors.ida, "idalib", idalib),
    ):
        monkeypatch.setitem(sys.modules, f"{package.__name__}.{name}", module)
        monkeypatch.setattr(package, name, module, raising=False)

    def load():
        return capa.loader.get_extractor(
            Path("sample"), input_format, OS_AUTO, capa.loader.BACKEND_IDA, [], disable_progress=True
        )

    if should_raise:
        with pytest.raises(UnsupportedArchError):
            load()
    else:
        assert load() is extractor.IdaFeatureExtractor.return_value
