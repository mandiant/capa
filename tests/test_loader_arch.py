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

import pytest
import fixtures

import capa.loader
from capa.exceptions import UnsupportedArchError
from capa.features.common import OS_AUTO, FORMAT_ELF

PA_RISC_ELF = fixtures.CD / "data" / "5e4263575796c6ea2445505a843e616111e0e540ec49441e3bb3fc99be7d3afb.elf_"


def test_ida_backend_rejects_unsupported_arch():
    with pytest.raises(UnsupportedArchError):
        capa.loader.get_extractor(PA_RISC_ELF, FORMAT_ELF, OS_AUTO, capa.loader.BACKEND_IDA, [], disable_progress=True)
