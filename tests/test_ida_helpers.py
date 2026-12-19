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
import types
import importlib.util
from pathlib import Path

import pytest


def _load_ida_helpers(monkeypatch: pytest.MonkeyPatch, procregs: object):
    idaapi = types.ModuleType("idaapi")
    idaapi.o_void = 0  # type: ignore[attr-defined]
    idaapi.o_reg = 1  # type: ignore[attr-defined]
    idaapi.o_phrase = 3  # type: ignore[attr-defined]
    idaapi.o_displ = 4  # type: ignore[attr-defined]
    idaapi.insn_t = object  # type: ignore[attr-defined]
    idaapi.op_t = object  # type: ignore[attr-defined]
    idaapi.segment_t = object  # type: ignore[attr-defined]
    idaapi.func_t = object  # type: ignore[attr-defined]
    idaapi.BasicBlock = object  # type: ignore[attr-defined]
    idaapi.has_cf_chg = lambda feature, n: bool(feature & (1 << n))  # type: ignore[attr-defined]

    ida_nalt = types.ModuleType("ida_nalt")
    ida_nalt.BPU_1B = 0  # type: ignore[attr-defined]
    ida_nalt.get_default_encoding_idx = lambda _: 0  # type: ignore[attr-defined]

    idautils = types.ModuleType("idautils")
    idautils.procregs = procregs  # type: ignore[attr-defined]

    stubs = {
        "idc": types.ModuleType("idc"),
        "idaapi": idaapi,
        "ida_nalt": ida_nalt,
        "idautils": idautils,
        "ida_bytes": types.ModuleType("ida_bytes"),
        "ida_funcs": types.ModuleType("ida_funcs"),
        "ida_segment": types.ModuleType("ida_segment"),
    }
    for name, mod in stubs.items():
        monkeypatch.setitem(sys.modules, name, mod)

    helpers_path = Path(__file__).resolve().parent.parent / "capa" / "features" / "extractors" / "ida" / "helpers.py"
    spec = importlib.util.spec_from_file_location("_test_ida_helpers", helpers_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _make_insn(reg: int, writes_op0: bool = True):
    op0 = types.SimpleNamespace(type=1, n=0, reg=reg)
    op_void = types.SimpleNamespace(type=0, n=1, reg=0)
    return types.SimpleNamespace(
        ops=[op0, op_void],
        get_canon_feature=lambda: 1 if writes_op0 else 0,
    )


def test_helpers_when_procregs_missing_sp_and_bp(monkeypatch: pytest.MonkeyPatch):
    class _EmptyProcregs:
        def __getattr__(self, name: str):
            raise AttributeError(name)

    helpers = _load_ida_helpers(monkeypatch, _EmptyProcregs())
    insn = _make_insn(reg=1)
    phrase_op = types.SimpleNamespace(type=4, specflag1=1, specflag2=0x09, reg=0, addr=0x10)

    assert helpers.get_procreg("sp") is None
    assert helpers.get_procreg("bp") is None
    assert helpers.is_sp_modified(insn) is False
    assert helpers.is_bp_modified(insn) is False
    assert helpers.is_frame_register(1) is False
    assert helpers.get_op_phrase_info(phrase_op) == {"base": 1, "index": 1, "scale": 1, "offset": 0x10}


def test_helpers_when_procregs_present(monkeypatch: pytest.MonkeyPatch):
    procregs = types.SimpleNamespace(
        sp=types.SimpleNamespace(reg=4),
        bp=types.SimpleNamespace(reg=5),
    )
    helpers = _load_ida_helpers(monkeypatch, procregs)
    phrase_op = types.SimpleNamespace(type=4, specflag1=1, specflag2=(4 << 3) | 4, reg=0, addr=0x8)

    assert helpers.is_sp_modified(_make_insn(reg=4, writes_op0=True)) is True
    assert helpers.is_sp_modified(_make_insn(reg=4, writes_op0=False)) is False
    assert helpers.is_bp_modified(_make_insn(reg=5, writes_op0=True)) is True
    assert helpers.is_frame_register(4) is True
    assert helpers.is_frame_register(5) is True
    assert helpers.is_frame_register(0) is False
    assert helpers.get_op_phrase_info(phrase_op) == {"base": 4, "index": None, "scale": 1, "offset": 0x8}
