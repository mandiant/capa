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

import envi
import pytest
import viv_utils
import envi.memory

import capa.loader


def test_patch_vivisect_arch_modules_activates_and_is_idempotent(monkeypatch):
    orig_init = envi.memory.IMemory.__init__

    # Simulate unpatched vivisect <= 1.3.2 if already patched in this process.
    if getattr(orig_init, "_capa_lazy_imem_archs", False):

        def _unpatched_init(self, arch=None):
            self.imem_psize = 8
            self.imem_archs = envi.getArchModules()
            if arch is not None:
                self.setMemArchitecture(arch)
            self.bigend = envi.ENDIAN_LSB
            self._supervisor = False

        monkeypatch.setattr(envi.memory.IMemory, "__init__", _unpatched_init)
    else:
        monkeypatch.setattr(envi.memory.IMemory, "__init__", orig_init)

    assert capa.loader._patch_vivisect_arch_modules() is True
    assert getattr(envi.memory.IMemory.__init__, "_capa_lazy_imem_archs", False) is True

    # Second call must be a no-op.
    assert capa.loader._patch_vivisect_arch_modules() is False

    # Bare IMemory instantiates zero architecture modules up front.
    mem = envi.memory.IMemory()
    assert isinstance(mem.imem_archs, capa.loader._LazyArchModules)
    assert len(mem.imem_archs) == 0
    assert mem.imem_archs[envi.ARCH_DEFAULT] is None

    # Setting i386 instantiates only i386 (and stores it under ARCH_DEFAULT too).
    mem.setMemArchitecture(envi.ARCH_I386)
    assert mem.getPointerSize() == 4
    assert mem.imem_archs[envi.ARCH_DEFAULT] is mem.imem_archs[envi.ARCH_I386 >> 16]
    assert len(mem.imem_archs) == 2

    # Iterating yields ArchitectureModule instances (not integer keys), so setEndian works.
    mem.arch = mem.imem_archs[envi.ARCH_DEFAULT]
    mem.setEndian(envi.ENDIAN_MSB)
    assert mem.getEndian() == envi.ENDIAN_MSB
    assert mem.imem_archs[envi.ARCH_DEFAULT].getEndian() == envi.ENDIAN_MSB

    # Lazily instantiated modules inherit the current endianness.
    amd64_mod = mem.imem_archs[envi.ARCH_AMD64 >> 16]
    assert amd64_mod.getEndian() == envi.ENDIAN_MSB

    # Unknown architecture index raises IndexError, matching list semantics.
    with pytest.raises(IndexError):
        _ = mem.imem_archs[0xFFFF]


def test_patch_vivisect_arch_modules_noop_when_already_dict(monkeypatch):
    # Simulate upstream vivisect#681 where IMemory.__init__ sets imem_archs = {}.
    def _upstream_patched_init(self, arch=None):
        self.imem_psize = 8
        self.imem_archs = {}
        self.arch = None
        if arch is not None:
            self.setMemArchitecture(arch)
        self.bigend = envi.ENDIAN_LSB
        self._supervisor = False

    monkeypatch.setattr(envi.memory.IMemory, "__init__", _upstream_patched_init)

    assert capa.loader._patch_vivisect_arch_modules() is False
    assert envi.memory.IMemory.__init__ is _upstream_patched_init


def test_patch_vivisect_arch_modules_preserves_workspace_analysis(monkeypatch):
    # push ebp; mov ebp, esp; xor eax, eax; pop ebp; ret
    shellcode = b"\x55\x89\xe5\x31\xc0\x5d\xc3"

    orig_init = envi.memory.IMemory.__init__
    if getattr(orig_init, "_capa_lazy_imem_archs", False):

        def _unpatched_init(self, arch=None):
            self.imem_psize = 8
            self.imem_archs = envi.getArchModules()
            if arch is not None:
                self.setMemArchitecture(arch)
            self.bigend = envi.ENDIAN_LSB
            self._supervisor = False

        monkeypatch.setattr(envi.memory.IMemory, "__init__", _unpatched_init)
    else:
        monkeypatch.setattr(envi.memory.IMemory, "__init__", orig_init)

    vw_unpatched = viv_utils.getShellcodeWorkspace(shellcode, arch="i386", analyze=True)

    capa.loader._patch_vivisect_arch_modules()
    vw_patched = viv_utils.getShellcodeWorkspace(shellcode, arch="i386", analyze=True)

    assert sorted(vw_patched.getFunctions()) == sorted(vw_unpatched.getFunctions())
    fva = vw_unpatched.getFunctions()[0]
    assert vw_patched.parseOpcode(fva).mnem == vw_unpatched.parseOpcode(fva).mnem
