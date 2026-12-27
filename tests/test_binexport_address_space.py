# Copyright 2024 Google LLC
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

import pytest

from capa.features.extractors.binexport2 import (
    AddressNotMappedError,
    AddressSpace,
    MemoryRegion,
    ReadMemoryError,
)


def _make_sample_address_space(base: int = 0x400000) -> AddressSpace:
    return AddressSpace(
        base_address=base,
        memory_regions=(
            MemoryRegion(0x1000, b"ABCD"),
            MemoryRegion(0x3000, b"WXYZ0123"),
        ),
    )


def _build_synthetic_elf64(seg0_vaddr: int, seg0_data: bytes, seg1_vaddr: int, seg1_data: bytes) -> bytes:
    """Build a minimal valid 64-bit little-endian ET_EXEC ELF with two PT_LOAD segments and a PT_GNU_STACK."""
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr_size = 64
    phdr_size = 56
    phnum = 3
    seg0_offset = 0x100
    seg1_offset = 0x200

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        seg0_vaddr,
        ehdr_size,
        0,
        0,
        ehdr_size,
        phdr_size,
        phnum,
        0,
        0,
        0,
    )

    phdr0 = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        5,  # PF_R | PF_X
        seg0_offset,
        seg0_vaddr,
        seg0_vaddr,
        len(seg0_data),
        len(seg0_data),
        0x1000,
    )
    phdr1 = struct.pack(
        "<IIQQQQQQ",
        1,  # PT_LOAD
        6,  # PF_R | PF_W
        seg1_offset,
        seg1_vaddr,
        seg1_vaddr,
        len(seg1_data),
        len(seg1_data) + 4,  # extra BSS padding
        0x1000,
    )
    phdr_stack = struct.pack(
        "<IIQQQQQQ",
        0x6474E551,  # PT_GNU_STACK
        6,
        0,
        0,
        0,
        0,
        0,
        0x10,
    )

    buf = bytearray(ehdr + phdr0 + phdr1 + phdr_stack)
    buf.extend(b"\x00" * (seg0_offset - len(buf)))
    buf.extend(seg0_data)
    buf.extend(b"\x00" * (seg1_offset - len(buf)))
    buf.extend(seg1_data)
    return bytes(buf)


def test_rebase_upward_multiple_regions():
    space = _make_sample_address_space(0x400000)

    assert space.read_memory(0x401000, 4) == b"ABCD"
    assert space.read_memory(0x403000, 8) == b"WXYZ0123"

    rebased = space.rebase(0x10000000)

    assert rebased.base_address == 0x10000000
    assert space.base_address == 0x400000  # original is not mutated
    assert len(rebased.memory_regions) == len(space.memory_regions)
    assert rebased.memory_regions is space.memory_regions
    for orig_region, new_region in zip(space.memory_regions, rebased.memory_regions):
        assert new_region.buf is orig_region.buf
        assert len(new_region.buf) == len(orig_region.buf)

    assert rebased.read_memory(0x10001000, 4) == b"ABCD"
    assert rebased.read_memory(0x10003000, 8) == b"WXYZ0123"

    with pytest.raises(AddressNotMappedError):
        rebased.read_memory(0x401000, 4)
    with pytest.raises(AddressNotMappedError):
        rebased.read_memory(0x403000, 4)


def test_rebase_downward_and_to_zero():
    space = _make_sample_address_space(0x10000000)

    lower = space.rebase(0x400000)
    assert lower.base_address == 0x400000
    assert lower.read_memory(0x401000, 4) == b"ABCD"
    assert lower.read_memory(0x403000, 8) == b"WXYZ0123"
    with pytest.raises(AddressNotMappedError):
        lower.read_memory(0x10001000, 4)

    zero_based = lower.rebase(0)
    assert zero_based.base_address == 0
    assert zero_based.read_memory(0x1000, 4) == b"ABCD"
    assert zero_based.read_memory(0x3000, 8) == b"WXYZ0123"
    with pytest.raises(AddressNotMappedError):
        zero_based.read_memory(0x401000, 4)


def test_rebase_same_base_is_noop():
    space = _make_sample_address_space(0x400000)
    rebased = space.rebase(0x400000)

    assert rebased is space
    assert rebased == space
    assert rebased.read_memory(0x401000, 4) == b"ABCD"
    assert rebased.read_memory(0x403000, 8) == b"WXYZ0123"


def test_rebase_boundary_and_cross_boundary_reads():
    space = _make_sample_address_space(0x400000)
    new_base = 0x800000
    rebased = space.rebase(new_base)

    # start byte and last byte of first region
    assert rebased.read_memory(new_base + 0x1000, 1) == b"A"
    assert rebased.read_memory(new_base + 0x1003, 1) == b"D"

    # 1 byte before start and 1 byte past end of first region
    with pytest.raises(AddressNotMappedError):
        rebased.read_memory(new_base + 0x0FFF, 1)
    with pytest.raises(AddressNotMappedError):
        rebased.read_memory(new_base + 0x1004, 1)

    # unmapped gap between regions
    with pytest.raises(AddressNotMappedError):
        rebased.read_memory(new_base + 0x2000, 4)

    # cross-boundary read starting inside a region matches pre-rebase truncation behavior
    assert rebased.read_memory(new_base + 0x1002, 0x100) == space.read_memory(0x401002, 0x100) == b"CD"

    # last byte and 1 byte past end of second region
    assert rebased.read_memory(new_base + 0x3007, 1) == b"3"
    with pytest.raises(ReadMemoryError):
        rebased.read_memory(new_base + 0x3008, 1)


def test_rebase_empty_address_space():
    empty = AddressSpace(base_address=0x400000, memory_regions=())
    rebased = empty.rebase(0x900000)

    assert rebased.base_address == 0x900000
    assert rebased.memory_regions == ()
    with pytest.raises(AddressNotMappedError):
        rebased.read_memory(0x900000, 1)

    with pytest.raises(ValueError):
        empty.rebase(-1)


def test_rebase_rejects_negative_base_and_negative_region_addresses():
    space = _make_sample_address_space(0x400000)

    with pytest.raises(ValueError):
        space.rebase(-1)
    with pytest.raises(ValueError):
        space.rebase(-0x1000)

    # original address space remains intact after failed rebase
    assert space.base_address == 0x400000
    assert space.read_memory(0x401000, 4) == b"ABCD"

    # region with negative offset relative to base_address
    neg_offset_space = AddressSpace(
        base_address=0x400000,
        memory_regions=(MemoryRegion(-0x1000, b"TEST"),),
    )
    with pytest.raises(ValueError):
        neg_offset_space.rebase(0x500)

    # boundary case: relocated region lands exactly at 0x0
    at_zero = neg_offset_space.rebase(0x1000)
    assert at_zero.read_memory(0x0, 4) == b"TEST"


def test_rebase_chained():
    space = _make_sample_address_space(0x400000)
    round_tripped = space.rebase(0x20000000).rebase(0x10000).rebase(0x400000)

    assert round_tripped == space
    assert round_tripped.read_memory(0x401000, 4) == b"ABCD"
    assert round_tripped.read_memory(0x403000, 8) == b"WXYZ0123"


def test_from_elf_end_to_end_base_reconciliation():
    elf_bytes = _build_synthetic_elf64(
        seg0_vaddr=0x400000,
        seg0_data=b"\x90\x90\xc3\x00",
        seg1_vaddr=0x402000,
        seg1_data=b"hello\x00",
    )

    # native non-PIE base address
    native = AddressSpace.from_buf(elf_bytes, 0x400000)
    assert native.base_address == 0x400000
    assert native.read_memory(0x400000, 4) == b"\x90\x90\xc3\x00"
    assert native.read_memory(0x402000, 10) == b"hello\x00\x00\x00\x00\x00"
    with pytest.raises(AddressNotMappedError):
        native.read_memory(0x401000, 1)

    # relocated base address (e.g. rebased in IDA/Ghidra BinExport2)
    relocated = AddressSpace.from_buf(elf_bytes, 0x10000000)
    assert relocated.base_address == 0x10000000
    assert relocated.read_memory(0x10000000, 4) == b"\x90\x90\xc3\x00"
    assert relocated.read_memory(0x10002000, 6) == b"hello\x00"
    with pytest.raises(AddressNotMappedError):
        relocated.read_memory(0x402000, 6)
