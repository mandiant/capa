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

import io
import struct

import pytest
from elftools.elf.elffile import ELFFile

from capa.features.extractors.binexport2 import AddressNotMappedError, AddressSpace

ET_EXEC = 2
ET_DYN = 3

PT_LOAD = 1
PT_DYNAMIC = 2
PT_NOTE = 4
PT_GNU_STACK = 0x6474E551


def _build_elf64(
    e_type: int,
    segments: list[tuple[int, int, bytes, int | None]],
) -> bytes:
    """Build a minimal valid 64-bit little-endian ELF binary with the given program headers.

    Each entry in `segments` is `(p_type, p_vaddr, data, p_memsz)`.
    When `p_memsz` is `None`, it defaults to `len(data)`.
    """
    ehdr_size = 64
    phdr_size = 56
    phnum = len(segments)
    phoff = ehdr_size if phnum else 0

    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        e_type,
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0,  # e_entry
        phoff,
        0,  # e_shoff
        0,  # e_flags
        ehdr_size,
        phdr_size,
        phnum,
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )

    data_offset = ehdr_size + phdr_size * phnum
    phdrs = bytearray()
    payloads = bytearray()

    for p_type, p_vaddr, data, p_memsz in segments:
        filesz = len(data)
        memsz = filesz if p_memsz is None else p_memsz
        offset = data_offset + len(payloads)
        phdrs.extend(
            struct.pack(
                "<IIQQQQQQ",
                p_type,
                5,  # PF_R | PF_X
                offset,
                p_vaddr,
                p_vaddr,  # p_paddr
                filesz,
                memsz,
                0x1000,  # p_align
            )
        )
        payloads.extend(data)

    return ehdr + bytes(phdrs) + bytes(payloads)


def test_from_elf_non_pie_default_base():
    raw = _build_elf64(
        ET_EXEC,
        [
            (PT_LOAD, 0x400000, b"\x90\x90\xc3\x00", None),
            (PT_LOAD, 0x402000, b"hello\x00", 0x20),
        ],
    )
    address_space = AddressSpace.from_elf(ELFFile(io.BytesIO(raw)), base_address=0x400000)

    assert address_space.read_memory(0x400000, 4) == b"\x90\x90\xc3\x00"
    assert address_space.read_memory(0x402000, 6) == b"hello\x00"
    # Verify .bss zero-padding beyond p_filesz up to p_memsz.
    assert address_space.read_memory(0x402006, 4) == b"\x00\x00\x00\x00"

    # The old bug double-counted base_address and mapped 0x400000 at 0x800000.
    with pytest.raises(AddressNotMappedError):
        address_space.read_memory(0x800000, 4)


def test_from_elf_non_pie_rebased():
    raw = _build_elf64(
        ET_EXEC,
        [
            (PT_LOAD, 0x400000, b"\x90\x90\xc3\x00", None),
            (PT_LOAD, 0x402000, b"hello\x00", None),
        ],
    )
    address_space = AddressSpace.from_elf(ELFFile(io.BytesIO(raw)), base_address=0x600000)

    assert address_space.read_memory(0x600000, 4) == b"\x90\x90\xc3\x00"
    assert address_space.read_memory(0x602000, 6) == b"hello\x00"

    with pytest.raises(AddressNotMappedError):
        address_space.read_memory(0x400000, 4)

    with pytest.raises(AddressNotMappedError):
        address_space.read_memory(0xA00000, 4)


def test_from_elf_pie():
    raw = _build_elf64(
        ET_DYN,
        [
            (PT_LOAD, 0x0, b"\x48\x89\xe5\xc3", None),
            (PT_LOAD, 0x2000, b"pie-data", None),
        ],
    )
    address_space = AddressSpace.from_elf(ELFFile(io.BytesIO(raw)), base_address=0x100000)

    assert address_space.read_memory(0x100000, 4) == b"\x48\x89\xe5\xc3"
    assert address_space.read_memory(0x102000, 8) == b"pie-data"

    with pytest.raises(AddressNotMappedError):
        address_space.read_memory(0x0, 4)


def test_from_elf_ignores_non_pt_load_segments():
    raw = _build_elf64(
        ET_EXEC,
        [
            (PT_GNU_STACK, 0x0, b"", 0),
            (PT_NOTE, 0x1000, b"NOTE", None),
            (PT_LOAD, 0x400000, b"LOAD", None),
            (PT_DYNAMIC, 0x403000, b"DYN!", None),
        ],
    )
    address_space = AddressSpace.from_elf(ELFFile(io.BytesIO(raw)), base_address=0x400000)

    assert len(address_space.memory_regions) == 1
    assert address_space.memory_regions[0].address == 0
    assert address_space.read_memory(0x400000, 4) == b"LOAD"

    with pytest.raises(AddressNotMappedError):
        address_space.read_memory(0x403000, 4)


def test_from_elf_no_pt_load_segments():
    raw_only_note = _build_elf64(ET_EXEC, [(PT_NOTE, 0x1000, b"NOTE", None)])
    raw_empty = _build_elf64(ET_EXEC, [])

    for raw in (raw_only_note, raw_empty):
        address_space = AddressSpace.from_elf(ELFFile(io.BytesIO(raw)), base_address=0x400000)
        assert address_space.base_address == 0x400000
        assert address_space.memory_regions == ()
        with pytest.raises(AddressNotMappedError):
            address_space.read_memory(0x400000, 1)
