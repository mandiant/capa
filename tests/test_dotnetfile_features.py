# Copyright 2022 Google LLC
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

import struct
from pathlib import Path

import pytest
import fixtures

import capa.loader
import capa.helpers
from capa.exceptions import UnsupportedFormatError
from capa.features.common import FORMAT_PE, FORMAT_DOTNET
from capa.features.extractors.dotnetfile import DotnetFileFeatureExtractor
from capa.features.extractors.dnfile.extractor import DnfileFeatureExtractor


@fixtures.parametrize_backend_feature_fixtures(
    fixtures.BackendFeaturePolicy(
        name="dotnetfile",
        include_tags={"dotnet"},
        exclude_tags={
            # dotnetfile is a file-scope extractor; drop non-file scopes
            "function",
            "basic-block",
            "instruction",
            # and drop feature types dotnetfile doesn't produce
            "function-name",
        },
    )
)
def test_dotnetfile_features(feature_fixture):
    extractor = fixtures.get_dotnetfile_extractor(feature_fixture.sample_path)
    fixtures.run_feature_fixture(extractor, feature_fixture)


def test_dotnetfile_extractor_is_dotnet_file():
    extractor = fixtures.get_dotnetfile_extractor(fixtures.CD / "data" / "b9f5bd514485fb06da39beff051b9fdc.exe_")
    assert extractor.is_dotnet_file() is True


def test_dotnetfile_extractor_is_not_mixed_mode():
    extractor = fixtures.get_dotnetfile_extractor(fixtures.CD / "data" / "b9f5bd514485fb06da39beff051b9fdc.exe_")
    assert extractor.is_mixed_mode() is False


def test_dotnetfile_extractor_mixed_mode_64_is_mixed_mode():
    extractor = fixtures.get_dotnetfile_extractor(
        fixtures.DNFILE_TESTFILES / "mixed-mode" / "ModuleCode" / "bin" / "ModuleCode_amd64.exe"
    )
    assert extractor.is_mixed_mode() is True


def test_dotnetfile_extractor_get_entry_point():
    extractor = fixtures.get_dotnetfile_extractor(fixtures.CD / "data" / "b9f5bd514485fb06da39beff051b9fdc.exe_")
    assert extractor.get_entry_point() == 0x6000007


def test_dotnetfile_extractor_get_runtime_version():
    extractor = fixtures.get_dotnetfile_extractor(fixtures.CD / "data" / "b9f5bd514485fb06da39beff051b9fdc.exe_")
    assert extractor.get_runtime_version() == (2, 5)


def test_dotnetfile_extractor_get_meta_version_string():
    extractor = fixtures.get_dotnetfile_extractor(fixtures.CD / "data" / "b9f5bd514485fb06da39beff051b9fdc.exe_")
    assert extractor.get_meta_version_string() == "v2.0.50727"


def _build_minimal_pe(*, has_cor20: bool, has_metadata: bool = False, has_mdtables: bool = False) -> bytes:
    """Build a minimal 32-bit PE with configurable CLR header, metadata root, and #~ tables stream."""
    data = bytearray(0x400)

    # DOS header
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)

    # PE signature and COFF header
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x014C, 1, 0, 0, 0, 0xE0, 0x0102)

    # Optional header (PE32)
    opt = 0x98
    struct.pack_into("<H", data, opt, 0x010B)
    struct.pack_into("<I", data, opt + 28, 0x00400000)  # ImageBase
    struct.pack_into("<I", data, opt + 32, 0x1000)  # SectionAlignment
    struct.pack_into("<I", data, opt + 36, 0x0200)  # FileAlignment
    struct.pack_into("<I", data, opt + 56, 0x3000)  # SizeOfImage
    struct.pack_into("<I", data, opt + 60, 0x0200)  # SizeOfHeaders
    struct.pack_into("<I", data, opt + 92, 16)  # NumberOfRvaAndSizes

    if has_cor20:
        # DataDirectory[14] (COM Descriptor) -> RVA 0x2000 (file offset 0x200), size 0x48
        struct.pack_into("<II", data, opt + 96 + 14 * 8, 0x2000, 0x48)

    # Single .text section: VA 0x2000, RawPtr 0x200, RawSize 0x200
    sec = opt + 0xE0
    data[sec : sec + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIIIIIHHI", data, sec + 8, 0x0200, 0x2000, 0x0200, 0x0200, 0, 0, 0, 0, 0x60000020)

    if has_cor20:
        # IMAGE_COR20_HEADER at file offset 0x200 (RVA 0x2000)
        cor20 = 0x200
        struct.pack_into("<IHHIII", data, cor20, 0x48, 2, 5, 0x2080, 0x100, 0x1)

    if has_metadata:
        # CLI Metadata Root ("BSJB") at file offset 0x280 (RVA 0x2080)
        md = 0x280
        version = b"v4.0.30319\x00\x00"
        struct.pack_into("<IHHI", data, md, 0x424A5342, 1, 1, 0)
        struct.pack_into("<I", data, md + 12, len(version))
        data[md + 16 : md + 16 + len(version)] = version
        stream_hdr = md + 16 + len(version)
        struct.pack_into("<HH", data, stream_hdr, 0, 1)  # Flags=0, NumberOfStreams=1

        if has_mdtables:
            # Stream header for #~ (metadata tables)
            struct.pack_into("<II", data, stream_hdr + 4, 0x30, 0x18)
            data[stream_hdr + 12 : stream_hdr + 16] = b"#~\x00\x00"
            # Minimal #~ header: Reserved, Major=2, Minor=0, HeapSizes=0, Reserved=1, Valid=0, Sorted=0
            struct.pack_into("<IBBBBQQ", data, md + 0x30, 0, 2, 0, 0, 1, 0, 0)
        else:
            # Stream header for #Strings only (no #~ or #- tables stream)
            struct.pack_into("<II", data, stream_hdr + 4, 0x38, 0x04)
            data[stream_hdr + 12 : stream_hdr + 24] = b"#Strings\x00\x00\x00\x00"

    return bytes(data)


@pytest.mark.parametrize(
    ("name", "pe_kwargs"),
    [
        ("no_cor20.exe", {"has_cor20": False}),
        ("missing_metadata.exe", {"has_cor20": True, "has_metadata": False}),
        ("missing_mdtables.exe", {"has_cor20": True, "has_metadata": True, "has_mdtables": False}),
    ],
)
def test_dotnetfile_rejects_pe_without_mdtables(tmp_path: Path, name: str, pe_kwargs: dict[str, bool]):
    """PE files lacking .NET metadata tables must not be detected or loaded as .NET (see #2230)."""
    path = tmp_path / name
    path.write_bytes(_build_minimal_pe(**pe_kwargs))

    extractor = DotnetFileFeatureExtractor(path)
    try:
        if pe_kwargs["has_cor20"]:
            assert extractor.pe.net is not None
            assert extractor.pe.net.mdtables is None
        else:
            assert extractor.pe.net is None

        assert extractor.is_dotnet_file() is False
    finally:
        extractor.pe.close()

    assert capa.helpers.get_format(path) == FORMAT_PE

    with pytest.raises(UnsupportedFormatError):
        capa.loader.get_file_extractors(path, FORMAT_DOTNET)

    with pytest.raises(UnsupportedFormatError):
        DnfileFeatureExtractor(path)


def test_dotnetfile_accepts_pe_with_mdtables(tmp_path: Path):
    """PE files with a valid CLR header and #~ metadata tables stream are detected as .NET."""
    path = tmp_path / "valid_minimal_dotnet.exe"
    path.write_bytes(_build_minimal_pe(has_cor20=True, has_metadata=True, has_mdtables=True))

    extractor = DotnetFileFeatureExtractor(path)
    try:
        assert extractor.pe.net is not None
        assert extractor.pe.net.mdtables is not None
        assert extractor.is_dotnet_file() is True
    finally:
        extractor.pe.close()

    assert capa.helpers.get_format(path) == FORMAT_DOTNET

    file_extractors = capa.loader.get_file_extractors(path, FORMAT_DOTNET)
    try:
        assert any(isinstance(fe, DotnetFileFeatureExtractor) for fe in file_extractors)
    finally:
        for fe in file_extractors:
            if hasattr(fe, "pe"):
                fe.pe.close()

    dn_extractor = DnfileFeatureExtractor(path)
    try:
        features = list(dn_extractor.extract_file_features())
        assert len(features) > 0
    finally:
        dn_extractor.pe.close()
