# Copyright 2023 Google LLC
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
import textwrap
import importlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import fixtures

import capa.main
import capa.rules
import capa.features.file
import capa.features.insn
import capa.features.common
import capa.features.freeze
import capa.features.basicblock
import capa.features.extractors.null
import capa.features.freeze.features
from capa.features.address import Address, AbsoluteVirtualAddress
from capa.features.extractors.base_extractor import (
    BBHandle,
    SampleHashes,
    FunctionHandle,
)

EXTRACTOR = capa.features.extractors.null.NullStaticFeatureExtractor(
    base_address=AbsoluteVirtualAddress(0x401000),
    sample_hashes=SampleHashes(
        md5="6eb7ee7babf913d75df3f86c229df9e7",
        sha1="2a082494519acd5130d5120fa48786df7275fdd7",
        sha256="0c7d1a34eb9fd55bedbf37ba16e3d5dd8c1dd1d002479cc4af27ef0f82bb4792",
    ),
    global_features=[],
    file_features=[
        (
            AbsoluteVirtualAddress(0x402345),
            capa.features.common.Characteristic("embedded pe"),
        ),
    ],
    functions={
        AbsoluteVirtualAddress(0x401000): capa.features.extractors.null.FunctionFeatures(
            features=[
                (
                    AbsoluteVirtualAddress(0x401000),
                    capa.features.common.Characteristic("indirect call"),
                ),
            ],
            basic_blocks={
                AbsoluteVirtualAddress(0x401000): capa.features.extractors.null.BasicBlockFeatures(
                    features=[
                        (
                            AbsoluteVirtualAddress(0x401000),
                            capa.features.common.Characteristic("tight loop"),
                        ),
                    ],
                    instructions={
                        AbsoluteVirtualAddress(0x401000): capa.features.extractors.null.InstructionFeatures(
                            features=[
                                (
                                    AbsoluteVirtualAddress(0x401000),
                                    capa.features.insn.Mnemonic("xor"),
                                ),
                                (
                                    AbsoluteVirtualAddress(0x401000),
                                    capa.features.common.Characteristic("nzxor"),
                                ),
                            ],
                        ),
                        AbsoluteVirtualAddress(0x401002): capa.features.extractors.null.InstructionFeatures(
                            features=[
                                (
                                    AbsoluteVirtualAddress(0x401002),
                                    capa.features.insn.Mnemonic("mov"),
                                ),
                            ],
                        ),
                    },
                ),
            },
        ),
    },
)


def addresses(s) -> list[Address]:
    return sorted(i.address for i in s)


def test_null_feature_extractor():
    fh = FunctionHandle(AbsoluteVirtualAddress(0x401000), None)
    bbh = BBHandle(AbsoluteVirtualAddress(0x401000), None)

    assert addresses(EXTRACTOR.get_functions()) == [AbsoluteVirtualAddress(0x401000)]
    assert addresses(EXTRACTOR.get_basic_blocks(fh)) == [AbsoluteVirtualAddress(0x401000)]
    assert addresses(EXTRACTOR.get_instructions(fh, bbh)) == [
        AbsoluteVirtualAddress(0x401000),
        AbsoluteVirtualAddress(0x401002),
    ]

    rules = capa.rules.RuleSet([
        capa.rules.Rule.from_yaml(
            textwrap.dedent("""
                    rule:
                        meta:
                            name: xor loop
                            scopes:
                                static: basic block
                                dynamic: process
                        features:
                            - and:
                                - characteristic: tight loop
                                - mnemonic: xor
                                - characteristic: nzxor
                    """)
        ),
    ])
    capabilities = capa.main.find_capabilities(rules, EXTRACTOR)
    assert "xor loop" in capabilities.matches


def compare_extractors(a, b):
    assert sorted(set(a.extract_file_features())) == sorted(set(b.extract_file_features()))

    assert addresses(a.get_functions()) == addresses(b.get_functions())
    for f in a.get_functions():
        assert addresses(a.get_basic_blocks(f)) == addresses(b.get_basic_blocks(f))
        assert sorted(set(a.extract_function_features(f))) == sorted(set(b.extract_function_features(f)))

        for bb in a.get_basic_blocks(f):
            assert addresses(a.get_instructions(f, bb)) == addresses(b.get_instructions(f, bb))
            assert sorted(set(a.extract_basic_block_features(f, bb))) == sorted(
                set(b.extract_basic_block_features(f, bb))
            )

            for insn in a.get_instructions(f, bb):
                assert sorted(set(a.extract_insn_features(f, bb, insn))) == sorted(
                    set(b.extract_insn_features(f, bb, insn))
                )


def test_freeze_str_roundtrip():
    load = capa.features.freeze.loads_static
    dump = capa.features.freeze.dumps_static
    reanimated = load(dump(EXTRACTOR))
    compare_extractors(EXTRACTOR, reanimated)


def test_freeze_bytes_roundtrip():
    load = capa.features.freeze.load
    dump = capa.features.freeze.dump
    reanimated = load(dump(EXTRACTOR))
    compare_extractors(EXTRACTOR, reanimated)


def test_freeze_dump_omits_absent_description():
    # features without a description must not serialize as "description": null
    # see: https://github.com/mandiant/capa/issues/3100
    assert '"description":null' not in capa.features.freeze.dumps_static(EXTRACTOR)


def roundtrip_feature(feature):
    assert feature == capa.features.freeze.features.feature_from_capa(feature).to_capa()


def test_serialize_features():
    roundtrip_feature(capa.features.insn.API("advapi32.CryptAcquireContextW"))
    roundtrip_feature(capa.features.common.String("SCardControl"))
    roundtrip_feature(capa.features.insn.Number(0xFF))
    roundtrip_feature(capa.features.insn.Offset(0x0))
    roundtrip_feature(capa.features.insn.Mnemonic("push"))
    roundtrip_feature(capa.features.file.Section(".rsrc"))
    roundtrip_feature(capa.features.common.Characteristic("tight loop"))
    roundtrip_feature(capa.features.basicblock.BasicBlock())
    roundtrip_feature(capa.features.file.Export("BaseThreadInitThunk"))
    roundtrip_feature(capa.features.file.Import("kernel32.IsWow64Process"))
    roundtrip_feature(capa.features.file.Import("#11"))
    roundtrip_feature(capa.features.insn.OperandOffset(0, 0x8))
    roundtrip_feature(
        capa.features.insn.Property("System.IO.FileInfo::Length", access=capa.features.common.FeatureAccess.READ)
    )
    roundtrip_feature(capa.features.insn.Property("System.IO.FileInfo::Length"))


def test_freeze_ida_ordinal_only_export(monkeypatch):
    # IDA reports exports without a name (exported by ordinal only) with name=None.
    # see: https://github.com/mandiant/capa/issues/3265
    # stub the IDA modules so the extractor imports without IDA Pro.
    # patch.dict restores sys.modules afterwards, dropping the stub-backed capa modules.
    ida = {
        name: MagicMock()
        for name in (
            "idc",
            "idaapi",
            "idautils",
            "ida_ida",
            "ida_nalt",
            "ida_bytes",
            "ida_funcs",
            "ida_entry",
            "ida_loader",
            "ida_segment",
            "netnode",
        )
    }
    # (index, ordinal, ea, name)
    ida["idautils"].Entries.return_value = [
        (0, 1, 0x100066B8, None),
        (1, 2, 0x10001000, "DllRegisterServer"),
        (2, 3, 0x10002000, None),
    ]
    ida["ida_entry"].get_entry_forwarder.side_effect = {3: "KERNEL32.HeapAlloc"}.get

    with patch.dict(sys.modules, ida):
        for name in ("capa.ida.helpers", "capa.features.extractors.ida.helpers", "capa.features.extractors.ida.file"):
            parent, _, child = name.rpartition(".")
            sys.modules.pop(name, None)
            if parent in sys.modules:
                monkeypatch.delattr(sys.modules[parent], child, raising=False)
        ida_file = importlib.import_module("capa.features.extractors.ida.file")
        file_features = [(addr, feature) for feature, addr in ida_file.extract_file_export_names()]

    extractor = capa.features.extractors.null.NullStaticFeatureExtractor(
        base_address=AbsoluteVirtualAddress(0x10000000),
        sample_hashes=EXTRACTOR.sample_hashes,
        global_features=[],
        file_features=file_features,
        functions={},
    )
    compare_extractors(extractor, capa.features.freeze.loads_static(capa.features.freeze.dumps_static(extractor)))

    assert sorted(set(extractor.extract_file_features())) == sorted({
        (capa.features.file.Export("DllRegisterServer"), AbsoluteVirtualAddress(0x10001000)),
        (capa.features.file.Export("kernel32.HeapAlloc"), AbsoluteVirtualAddress(0x10002000)),
        (capa.features.common.Characteristic("forwarded export"), AbsoluteVirtualAddress(0x10002000)),
    })


def test_no_address_lt_irreflexivity():
    no_addr = capa.features.freeze.Address.from_capa(capa.features.address.NO_ADDRESS)
    assert not (no_addr < no_addr)


def test_freeze_sample(tmpdir):
    # tmpdir fixture handles cleanup
    o = tmpdir.mkdir("capa").join("test.frz").strpath
    path = str(fixtures.CD / "data" / "9324d1a8ae37a36ae560c37448c9705a.exe_")
    assert capa.features.freeze.main([path, o, "-v"]) == 0


def test_freeze_load_sample(tmpdir, z9324d_extractor):
    o = tmpdir.mkdir("capa").join("test.frz")
    Path(o.strpath).write_bytes(capa.features.freeze.dump(z9324d_extractor))
    null_extractor = capa.features.freeze.load(Path(o.strpath).read_bytes())
    compare_extractors(z9324d_extractor, null_extractor)
