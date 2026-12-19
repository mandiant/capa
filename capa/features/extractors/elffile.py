# Copyright 2021 Google LLC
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
import logging
from typing import Iterator
from pathlib import Path

from elftools.elf.dynamic import DynamicSegment
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import Symbol, SymbolTableSection
from elftools.elf.sections import Section as ELFSection
from elftools.elf.segments import Segment
from elftools.common.exceptions import ELFError

import capa.features.extractors.common
from capa.features.file import Export, Import, Section
from capa.features.common import OS, FORMAT_ELF, Arch, Format, Feature
from capa.features.address import NO_ADDRESS, Address, AbsoluteVirtualAddress
from capa.features.extractors.base_extractor import SampleHashes, StaticFeatureExtractor

logger = logging.getLogger(__name__)


def _estimate_dynamic_symbol_count(segment: DynamicSegment) -> int:
    """Estimate a bounded dynamic symbol count when hash tables are missing or zeroed."""
    tab_ptr, tab_offset = segment.get_table_offset("DT_SYMTAB")
    if tab_ptr is None or tab_offset is None:
        return 0

    sym_size = segment._symbol_size
    if sym_size <= 0:
        return 0

    # Prefer an explicit symbol table section header covering DT_SYMTAB when present.
    for section in iter_sections(segment.elffile):
        if (
            isinstance(section, SymbolTableSection)
            and section["sh_addr"] == tab_ptr
            and section["sh_entsize"] == sym_size
        ):
            return section.num_symbols()

    # Otherwise bound DT_SYMTAB by the nearest strictly higher dynamic tag pointer
    # or the end of the enclosing PT_LOAD segment.
    nearest_ptr: int | None = None
    for tag in segment.iter_tags():
        tag_ptr = tag["d_ptr"]
        if tag_ptr > tab_ptr and (nearest_ptr is None or tag_ptr < nearest_ptr):
            nearest_ptr = tag_ptr

    if nearest_ptr is None:
        for load in iter_segments(segment.elffile):
            if load["p_type"] != "PT_LOAD":
                continue
            start = load["p_vaddr"]
            end = start + load["p_filesz"]
            if start <= tab_ptr < end:
                nearest_ptr = end
                break

    if nearest_ptr is None or nearest_ptr <= tab_ptr:
        return 0

    return (nearest_ptr - tab_ptr) // sym_size


def _get_dynamic_strtab_size(segment: DynamicSegment) -> int | None:
    strsz_tag = next(segment.iter_tags("DT_STRSZ"), None)
    if strsz_tag is not None:
        return int(strsz_tag["d_val"])
    return None


def iter_dynamic_symbols(segment: DynamicSegment) -> Iterator[tuple[int, Symbol]]:
    # pyelftools decodes dynamic symbol names strictly as UTF-8, so one invalid
    # byte aborts the iteration. A zeroed DT_GNU_HASH (e.g. after strip
    # --remove-section=.gnu.hash) raises ValueError in max([]), and a zeroed
    # DT_HASH returns 0 silently. Fall back to a bounded estimate in both cases.
    used_fallback = False
    try:
        num_symbols = segment.num_symbols()
    except UnicodeDecodeError as e:
        logger.debug("failed to read dynamic symbol table: %s", e)
        return
    except (ValueError, ELFError) as e:
        logger.debug("failed to recover dynamic symbol count from hash table: %s", e)
        num_symbols = _estimate_dynamic_symbol_count(segment)
        used_fallback = True

    if num_symbols == 0:
        fallback_count = _estimate_dynamic_symbol_count(segment)
        if fallback_count > 0:
            logger.debug("dynamic hash table reported 0 symbols; falling back to bounded count %d", fallback_count)
            num_symbols = fallback_count
            used_fallback = True

    strtab_size = _get_dynamic_strtab_size(segment) if used_fallback else None
    logger.debug("Dynamic segment contains %s symbols: ", num_symbols)

    for index in range(num_symbols):
        try:
            symbol = segment.get_symbol(index)
        except (UnicodeDecodeError, ValueError, ELFError) as e:
            logger.debug("failed to read dynamic symbol at index %d: %s", index, e)
            continue
        if strtab_size is not None and not (0 <= symbol.entry.st_name < strtab_size):
            continue
        yield index, symbol


def iter_sections(elf: ELFFile) -> Iterator[ELFSection]:
    # pyelftools raises when a section header references a missing section,
    # e.g. via sh_link. Skip unreadable headers instead of aborting.
    for index in range(elf.num_sections()):
        try:
            yield elf.get_section(index)
        except (ELFError, AttributeError) as e:
            logger.debug("failed to read section header at index %d: %s", index, e)


def iter_segments(elf: ELFFile) -> Iterator[Segment]:
    # constructing a segment may read section headers, which can be corrupt.
    for index in range(elf.num_segments()):
        try:
            yield elf.get_segment(index)
        except (ELFError, AttributeError) as e:
            logger.debug("failed to read program header at index %d: %s", index, e)


def extract_file_export_names(elf: ELFFile, **kwargs):
    for section in iter_sections(elf):
        if not isinstance(section, SymbolTableSection):
            continue

        if section["sh_entsize"] == 0:
            logger.debug("Symbol table '%s' has a sh_entsize of zero!", section.name)
            continue

        logger.debug(
            "Symbol table '%s' contains %s entries:",
            section.name,
            section.num_symbols(),
        )

        for symbol in section.iter_symbols():
            # The following conditions are based on the following article
            # http://www.m4b.io/elf/export/binary/analysis/2015/05/25/what-is-an-elf-export.html
            if not symbol.name:
                continue
            if symbol.entry.st_info.type not in ["STT_FUNC", "STT_OBJECT", "STT_IFUNC"]:
                continue
            if symbol.entry.st_value == 0:
                continue
            if symbol.entry.st_shndx == "SHN_UNDEF":
                continue

            yield Export(symbol.name), AbsoluteVirtualAddress(symbol.entry.st_value)

    for segment in iter_segments(elf):
        if not isinstance(segment, DynamicSegment):
            continue

        tab_ptr, tab_offset = segment.get_table_offset("DT_SYMTAB")
        if tab_ptr is None or tab_offset is None:
            logger.debug("Dynamic segment doesn't contain DT_SYMTAB")
            continue

        for _, symbol in iter_dynamic_symbols(segment):
            # The following conditions are based on the following article
            # http://www.m4b.io/elf/export/binary/analysis/2015/05/25/what-is-an-elf-export.html
            if not symbol.name:
                continue
            if symbol.entry.st_info.type not in ["STT_FUNC", "STT_OBJECT", "STT_IFUNC"]:
                continue
            if symbol.entry.st_value == 0:
                continue
            if symbol.entry.st_shndx == "SHN_UNDEF":
                continue

            yield Export(symbol.name), AbsoluteVirtualAddress(symbol.entry.st_value)


def extract_file_import_names(elf: ELFFile, **kwargs):
    symbol_name_by_index: dict[int, str] = {}

    # Extract symbol names and store them in the dictionary
    for segment in iter_segments(elf):
        if not isinstance(segment, DynamicSegment):
            continue

        tab_ptr, tab_offset = segment.get_table_offset("DT_SYMTAB")
        if tab_ptr is None or tab_offset is None:
            logger.debug("Dynamic segment doesn't contain DT_SYMTAB")
            continue

        for i, symbol in iter_dynamic_symbols(segment):
            # The following conditions are based on the following article
            # http://www.m4b.io/elf/export/binary/analysis/2015/05/25/what-is-an-elf-export.html
            if not symbol.name:
                continue
            if symbol.entry.st_info.type not in ["STT_FUNC", "STT_OBJECT", "STT_IFUNC"]:
                continue
            if symbol.entry.st_value != 0:
                continue
            if symbol.entry.st_shndx != "SHN_UNDEF":
                continue
            if symbol.entry.st_name == 0:
                continue

            symbol_name_by_index[i] = symbol.name

    for segment in iter_segments(elf):
        if not isinstance(segment, DynamicSegment):
            continue

        try:
            relocation_tables = segment.get_relocation_tables()
        except UnicodeDecodeError as e:
            logger.debug("failed to read dynamic relocation tables: %s", e)
            continue

        logger.debug("Dynamic Segment contains %s relocation tables:", len(relocation_tables))

        for relocation_table in relocation_tables.values():
            relocations = []
            for i in range(relocation_table.num_relocations()):
                try:
                    relocations.append(relocation_table.get_relocation(i))
                except TypeError:
                    # ELF is corrupt and the relocation table is invalid,
                    # so stop processing it.
                    break

            for relocation in relocations:
                if "r_info_sym" not in relocation.entry or "r_offset" not in relocation.entry:
                    continue

                symbol_address: int = relocation["r_offset"]
                symbol_index: int = relocation["r_info_sym"]

                if symbol_index not in symbol_name_by_index:
                    continue
                symbol_name = symbol_name_by_index[symbol_index]

                yield Import(symbol_name), AbsoluteVirtualAddress(symbol_address)


def extract_file_section_names(elf: ELFFile, **kwargs):
    for section in iter_sections(elf):
        if section.name:
            yield Section(section.name), AbsoluteVirtualAddress(section.header.sh_addr)
        elif section.is_null():
            yield Section("NULL"), AbsoluteVirtualAddress(section.header.sh_addr)


def extract_file_strings(buf, **kwargs):
    yield from capa.features.extractors.common.extract_file_strings(buf)


def extract_file_os(elf: ELFFile, buf, **kwargs):
    # our current approach does not always get an OS value, e.g. for packed samples
    # for file limitation purposes, we're more lax here
    try:
        os_tuple = next(capa.features.extractors.common.extract_os(buf))
        yield os_tuple
    except StopIteration:
        yield OS("unknown"), NO_ADDRESS


def extract_file_format(**kwargs):
    yield Format(FORMAT_ELF), NO_ADDRESS


def extract_file_arch(elf: ELFFile, **kwargs):
    arch = elf.get_machine_arch()
    if arch == "x86":
        yield Arch("i386"), NO_ADDRESS
    elif arch == "x64":
        yield Arch("amd64"), NO_ADDRESS
    elif arch == "ARM":
        yield Arch("arm"), NO_ADDRESS
    elif arch == "AArch64":
        yield Arch("aarch64"), NO_ADDRESS
    else:
        logger.warning("unsupported architecture: %s", arch)


def extract_file_features(elf: ELFFile, buf: bytes) -> Iterator[tuple[Feature, Address]]:
    for file_handler in FILE_HANDLERS:
        for feature, addr in file_handler(elf=elf, buf=buf):  # type: ignore
            yield feature, addr


FILE_HANDLERS = (
    extract_file_export_names,
    extract_file_import_names,
    extract_file_section_names,
    extract_file_strings,
    # no library matching
    extract_file_format,
)


def extract_global_features(elf: ELFFile, buf: bytes) -> Iterator[tuple[Feature, Address]]:
    for global_handler in GLOBAL_HANDLERS:
        for feature, addr in global_handler(elf=elf, buf=buf):  # type: ignore
            yield feature, addr


GLOBAL_HANDLERS = (
    extract_file_os,
    extract_file_arch,
)


class ElfFeatureExtractor(StaticFeatureExtractor):
    def __init__(self, path: Path):
        super().__init__(SampleHashes.from_bytes(path.read_bytes()))
        self.path: Path = path
        self.elf = ELFFile(io.BytesIO(path.read_bytes()))

    def get_base_address(self):
        for segment in iter_segments(self.elf):
            if segment.header.p_type == "PT_LOAD":
                return AbsoluteVirtualAddress(segment.header.p_vaddr)
        return NO_ADDRESS

    def extract_global_features(self) -> Iterator[tuple[Feature, Address]]:
        buf = self.path.read_bytes()

        for feature, addr in extract_global_features(self.elf, buf):
            yield feature, addr

    def extract_file_features(self) -> Iterator[tuple[Feature, Address]]:
        buf = self.path.read_bytes()

        for feature, addr in extract_file_features(self.elf, buf):
            yield feature, addr

    def get_functions(self):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def extract_function_features(self, fh):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def get_basic_blocks(self, fh):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def extract_basic_block_features(self, fh, bbh):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def get_instructions(self, fh, bbh):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def extract_insn_features(self, fh, bbh, ih):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def is_library_function(self, addr):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")

    def get_function_name(self, addr):
        raise NotImplementedError("ElfFeatureExtractor can only be used to extract file features")
