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

import json
import textwrap
import dataclasses
from pathlib import Path

import pytest
import fixtures

import capa.main
import capa.rules
import capa.features.file
import capa.features.insn
import capa.features.common
import capa.features.freeze
import capa.features.basicblock
import capa.render.result_document as rdoc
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

# EXTRACTOR, plus a library function that has the same features as the function at 0x401000.
EXTRACTOR_WITH_LIBRARY_FUNCTION = dataclasses.replace(
    EXTRACTOR,
    functions={
        **EXTRACTOR.functions,
        AbsoluteVirtualAddress(0x402000): capa.features.extractors.null.FunctionFeatures(
            library_name="__aulldiv",
            features=[],
            basic_blocks={
                AbsoluteVirtualAddress(0x402000): capa.features.extractors.null.BasicBlockFeatures(
                    features=[
                        (
                            AbsoluteVirtualAddress(0x402000),
                            capa.features.common.Characteristic("tight loop"),
                        ),
                    ],
                    instructions={
                        AbsoluteVirtualAddress(0x402000): capa.features.extractors.null.InstructionFeatures(
                            features=[
                                (
                                    AbsoluteVirtualAddress(0x402000),
                                    capa.features.insn.Mnemonic("xor"),
                                ),
                                (
                                    AbsoluteVirtualAddress(0x402000),
                                    capa.features.common.Characteristic("nzxor"),
                                ),
                            ],
                        ),
                    },
                ),
            },
        ),
    },
)

# `dumps_static(EXTRACTOR, reproducible=True)` as emitted by capa v10.0.0,
# which is before the freeze format recorded library functions.
EXTRACTOR_FREEZE_V10_0_0 = (
    '{"version":3,"base_address":{"type":"absolute","value":4198400},'
    '"sample_hashes":{"md5":"6eb7ee7babf913d75df3f86c229df9e7","sha1":"2a082494519acd5130d5120fa48786df7275fdd7",'
    '"sha256":"0c7d1a34eb9fd55bedbf37ba16e3d5dd8c1dd1d002479cc4af27ef0f82bb4792"},'
    '"flavor":"static","extractor":{"name":"NullStaticFeatureExtractor","version":""},'
    '"features":{"global_":[],'
    '"file":[{"address":{"type":"absolute","value":4203333},'
    '"feature":{"type":"characteristic","characteristic":"embedded pe"}}],'
    '"functions":[{"address":{"type":"absolute","value":4198400},'
    '"features":[{"function":{"type":"absolute","value":4198400},"address":{"type":"absolute","value":4198400},'
    '"feature":{"type":"characteristic","characteristic":"indirect call"}}],'
    '"basic_blocks":[{"address":{"type":"absolute","value":4198400},'
    '"features":[{"basic_block":{"type":"absolute","value":4198400},"address":{"type":"absolute","value":4198400},'
    '"feature":{"type":"characteristic","characteristic":"tight loop"}}],'
    '"instructions":[{"address":{"type":"absolute","value":4198400},'
    '"features":[{"instruction":{"type":"absolute","value":4198400},"address":{"type":"absolute","value":4198400},'
    '"feature":{"type":"characteristic","characteristic":"nzxor"}},'
    '{"instruction":{"type":"absolute","value":4198400},"address":{"type":"absolute","value":4198400},'
    '"feature":{"type":"mnemonic","mnemonic":"xor"}}]},'
    '{"address":{"type":"absolute","value":4198402},'
    '"features":[{"instruction":{"type":"absolute","value":4198402},"address":{"type":"absolute","value":4198402},'
    '"feature":{"type":"mnemonic","mnemonic":"mov"}}]}]}]}]}}'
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
        assert a.is_library_function(f.address) == b.is_library_function(f.address)
        if a.is_library_function(f.address):
            assert a.get_function_name(f.address) == b.get_function_name(f.address)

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


def test_freeze_roundtrip_library_functions():
    # library functions must survive freezing, so that analyzing the frozen file skips them, too.
    # see: https://github.com/mandiant/capa/issues/3317
    reanimated = capa.features.freeze.load(capa.features.freeze.dump(EXTRACTOR_WITH_LIBRARY_FUNCTION))
    compare_extractors(EXTRACTOR_WITH_LIBRARY_FUNCTION, reanimated)

    assert reanimated.is_library_function(AbsoluteVirtualAddress(0x402000)) is True
    assert reanimated.get_function_name(AbsoluteVirtualAddress(0x402000)) == "__aulldiv"

    assert reanimated.is_library_function(AbsoluteVirtualAddress(0x401000)) is False
    with pytest.raises(KeyError):
        reanimated.get_function_name(AbsoluteVirtualAddress(0x401000))

    # callers may ask about addresses found in instructions, which aren't necessarily functions.
    assert reanimated.is_library_function(AbsoluteVirtualAddress(0x403000)) is False


def test_freeze_library_functions_capabilities():
    # the same capabilities must be found in a frozen file as in the extractor it was frozen from.
    # see: https://github.com/mandiant/capa/issues/3317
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
    reanimated = capa.features.freeze.load(capa.features.freeze.dump(EXTRACTOR_WITH_LIBRARY_FUNCTION))

    for extractor in (EXTRACTOR_WITH_LIBRARY_FUNCTION, reanimated):
        capabilities = capa.main.find_capabilities(rules, extractor)

        # the rule also matches the features of the library function at 0x402000, but that function is skipped.
        assert [address for address, _ in capabilities.matches["xor loop"]] == [AbsoluteVirtualAddress(0x401000)]
        assert capabilities.library_functions == (
            rdoc.LibraryFunction(
                address=capa.features.freeze.Address.from_capa(AbsoluteVirtualAddress(0x402000)),
                name="__aulldiv",
            ),
        )


def test_freeze_dump_marks_only_library_functions():
    # functions that aren't library functions serialize exactly as they did before library functions were recorded,
    # so the format version doesn't change and older versions of capa can still read the document.
    dump = capa.features.freeze.dumps_static
    assert json.loads(dump(EXTRACTOR, reproducible=True)) == json.loads(EXTRACTOR_FREEZE_V10_0_0)

    doc = json.loads(dump(EXTRACTOR_WITH_LIBRARY_FUNCTION, reproducible=True))
    assert doc["version"] == 3
    function, library_function = doc["features"]["functions"]
    assert "library_name" not in function
    assert library_function["library_name"] == "__aulldiv"

    # other than the new function, with its new field, the document is the same.
    del doc["features"]["functions"][1]
    assert doc == json.loads(EXTRACTOR_FREEZE_V10_0_0)


def test_freeze_load_without_library_functions():
    # documents frozen before library functions were recorded still load, and have no library functions.
    reanimated = capa.features.freeze.loads(EXTRACTOR_FREEZE_V10_0_0)
    compare_extractors(EXTRACTOR, reanimated)
    assert not any(reanimated.is_library_function(f.address) for f in reanimated.get_functions())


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
