#!/usr/bin/env python3
"""
Generate a minimal 64-bit msxml3r.dll (resource-only DLL) for Wine compatibility.

The native msxml3.dll (from win7sp1) requires msxml3r.dll to load as a COM server.
The 64-bit version is not included in any publicly available Microsoft update.
This script generates a PE32+ DLL with MUI resource stub and VERSION_INFO
following the PE format specification.

Usage:
    python3 misc/generate_msxml3r.py [output_path]
    python3 misc/generate_msxml3r.py --base64

Default output: msxml3r.dll
"""

import argparse
import base64
import io
from pathlib import Path
import struct
import textwrap


def build_version_info():
    """Build VS_VERSION_INFO resource with StringFileInfo and VarFileInfo."""

    def wstr(s):
        return s.encode('utf-16-le')

    def pad4(d):
        while len(d) % 4:
            d += b'\0'
        return d

    def make_string(key, value):
        k = wstr(key + '\0')
        v = wstr(value + '\0')
        h = struct.pack('<HHH', 0, len(value) + 1, 1) + k
        h = pad4(h)
        r = h + v
        r = pad4(r)
        return struct.pack('<H', len(r)) + r[2:]

    strings = [
        ('CompanyName', 'Winetricks'),
        ('FileDescription', 'XML Resources'),
        ('FileVersion', '8.110.7600.16385'),
        ('InternalName', 'MSXML3R.dll'),
        ('LegalCopyright', 'Generated for Wine compatibility'),
        ('OriginalFilename', 'MSXML3R.dll'),
        ('ProductName', 'XML Core Services Resource Stub'),
        ('ProductVersion', '8.110.7600.16385'),
    ]

    # StringTable
    lang_cp = wstr('040904B0\0')
    st_c = b''
    for k, v in strings:
        st_c += make_string(k, v)
    st_h = struct.pack('<HHH', 0, 0, 1) + lang_cp
    st_h = pad4(st_h)
    st = struct.pack('<H', len(st_h + st_c)) + (st_h + st_c)[2:]

    # StringFileInfo
    sfi_k = wstr('StringFileInfo\0')
    sfi_h = struct.pack('<HHH', 0, 0, 1) + sfi_k
    sfi_h = pad4(sfi_h)
    sfi = struct.pack('<H', len(sfi_h + st)) + (sfi_h + st)[2:]

    # VarFileInfo / Translation
    var_k = wstr('Translation\0')
    var_v = struct.pack('<HH', 0x0409, 0x04B0)  # en-US, Unicode
    var_h = struct.pack('<HHH', 0, len(var_v), 0) + var_k
    var_h = pad4(var_h)
    var = struct.pack('<H', len(var_h + var_v)) + (var_h + var_v)[2:]
    var = pad4(var)
    vfi_k = wstr('VarFileInfo\0')
    vfi_h = struct.pack('<HHH', 0, 0, 1) + vfi_k
    vfi_h = pad4(vfi_h)
    vfi = struct.pack('<H', len(vfi_h + var)) + (vfi_h + var)[2:]

    # VS_FIXEDFILEINFO: version 8.110.7600.16385
    ffi = struct.pack('<II', 0xFEEF04BD, 0x00010000)
    ffi += struct.pack('<II', (8 << 16) | 110, (7600 << 16) | 16385)
    ffi += struct.pack('<II', (8 << 16) | 110, (7600 << 16) | 16385)
    ffi += struct.pack('<IIII', 0x3F, 0, 0x00040004, 2)  # VOS_NT_WINDOWS32, VFT_DLL
    ffi += struct.pack('<III', 0, 0, 0)

    # Root VS_VERSION_INFO
    key = wstr('VS_VERSION_INFO\0')
    rh = struct.pack('<HHH', 0, len(ffi), 0) + key
    rh = pad4(rh)
    body = rh + ffi
    body = pad4(body) + sfi
    body = pad4(body) + vfi
    body = pad4(body)
    return struct.pack('<H', len(body)) + body[2:]


def build_mui_resource():
    """Build MUI (Multilingual User Interface) resource data.

    Indicates that RT_STRING (6), RT_MESSAGETABLE (11), and RT_VERSION (16)
    are language-dependent resource types.
    """
    buf = bytearray(208)
    struct.pack_into('<I', buf, 0x00, 0xFECDFECD)  # MUI signature
    struct.pack_into('<I', buf, 0x04, 208)           # total size
    struct.pack_into('<I', buf, 0x08, 0x00010000)   # MUI resource format version
    struct.pack_into('<I', buf, 0x10, 0x11)          # language-neutral file type flags
    struct.pack_into('<I', buf, 0x18, 0x02)          # external fallback location

    # Offsets to variable-length data within MUI structure
    struct.pack_into('<II', buf, 0x54, 0x88, 14)     # MainNameType: "MUI"
    struct.pack_into('<II', buf, 0x5C, 0x98, 4)      # MainIDType: RT_VERSION
    struct.pack_into('<II', buf, 0x64, 0xa0, 14)     # MUINameType: "MUI"
    struct.pack_into('<II', buf, 0x6C, 0xb0, 12)     # MUIIDType: RT_STRING, RT_MESSAGETABLE, RT_VERSION
    struct.pack_into('<II', buf, 0x80, 0xc0, 12)     # Language: "en-US"

    # Variable data
    mui_str = 'MUI\0\0\0\0'.encode('utf-16-le')
    buf[0x88:0x88 + 14] = mui_str                    # MainNameType
    struct.pack_into('<I', buf, 0x98, 16)            # MainIDType: RT_VERSION
    buf[0xa0:0xa0 + 14] = mui_str                    # MUINameType
    struct.pack_into('<III', buf, 0xb0, 6, 11, 16)   # MUIIDType
    buf[0xc0:0xc0 + 12] = 'en-US\0'.encode('utf-16-le')

    return bytes(buf)


def generate_msxml3r():
    """Generate the complete PE32+ DLL."""
    vi = build_version_info()
    mui = build_mui_resource()

    pe = io.BytesIO()

    # DOS Header (0xB8 bytes, with stub)
    dos = bytearray(0xB8)
    dos[0:2] = b'MZ'
    dos[2:4] = struct.pack('<H', 0x90)
    dos[4:8] = struct.pack('<I', 3)
    dos[8:10] = struct.pack('<H', 4)
    dos[0x0C:0x0E] = struct.pack('<H', 0xFFFF)
    dos[0x10:0x14] = struct.pack('<I', 0xB8)
    dos[0x18:0x1C] = struct.pack('<I', 0x40)
    dos[0x3C:0x40] = struct.pack('<I', 0xB8)  # e_lfanew
    stub = (b'\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21'
            b'This program cannot be run in DOS mode.\r\r\n$')
    dos[0x40:0x40 + len(stub)] = stub
    pe.write(dos)

    # PE signature
    pe.write(b'PE\0\0')

    # COFF Header
    pe.write(struct.pack('<HHIIIHH',
                         0x8664,   # Machine: AMD64
                         1,        # NumberOfSections
                         0,        # TimeDateStamp
                         0, 0,     # SymbolTable, NumberOfSymbols
                         240,      # SizeOfOptionalHeader
                         0x2022))  # Characteristics: DLL | LARGE_ADDRESS_AWARE | EXECUTABLE

    # Resource section layout
    vi_off = 0xb0
    vi_padded = (len(vi) + 3) & ~3
    mui_off = vi_off + vi_padded
    rsrc_size = mui_off + len(mui)
    padded_rsrc = (rsrc_size + 0x1FF) & ~0x1FF
    image_size = 0x1000 + ((rsrc_size + 0xFFF) & ~0xFFF)

    # Optional Header (PE32+)
    pe.write(struct.pack('<HBB', 0x20B, 9, 0))              # Magic, LinkerVersion
    pe.write(struct.pack('<IIIII', 0, padded_rsrc, 0, 0, 0))          # Code/Data sizes, EntryPoint, BaseOfCode
    pe.write(struct.pack('<Q', 0x10000000))                      # ImageBase
    pe.write(struct.pack('<II', 0x1000, 0x200))              # Section/File Alignment
    pe.write(struct.pack('<HHHHHH', 6, 1, 6, 1, 6, 1))      # OS/Image/Subsystem Version (6.1)
    pe.write(struct.pack('<I', 0))                            # Win32VersionValue
    pe.write(struct.pack('<II', image_size, 0x200))           # SizeOfImage, SizeOfHeaders
    pe.write(struct.pack('<IHH', 0, 2, 0x0140))              # Checksum, Subsystem(GUI), DllCharacteristics
    pe.write(struct.pack('<QQQQ', 0x40000, 0x1000, 0x100000, 0x1000))  # Stack/Heap sizes
    pe.write(struct.pack('<II', 0, 16))                       # LoaderFlags, NumberOfRvaAndSizes

    # Data directories (16 entries)
    for i in range(16):
        if i == 2:  # Resource directory
            pe.write(struct.pack('<II', 0x1000, rsrc_size))
        else:
            pe.write(struct.pack('<II', 0, 0))

    # Section header: .rsrc
    pe.write(b'.rsrc\0\0\0')
    pe.write(struct.pack('<IIIIIIHHI',
                         rsrc_size,    # VirtualSize
                         0x1000,       # VirtualAddress
                         padded_rsrc,  # SizeOfRawData
                         0x200,        # PointerToRawData
                         0, 0, 0, 0,   # Relocations, Linenumbers
                         0x40000040))  # Characteristics: INITIALIZED_DATA | READ

    # Pad headers to FileAlignment
    pos = pe.tell()
    pe.write(b'\0' * (0x200 - pos))

    # Resource section at file offset 0x200, RVA 0x1000
    rsrc_rva = 0x1000
    rsrc = bytearray(rsrc_size)

    def w(off, fmt, *args):
        struct.pack_into(fmt, rsrc, off, *args)

    # Resource directory tree
    # L1: 1 named entry (MUI) + 1 ID entry (RT_VERSION=16)
    w(0x00, '<IIHHHH', 0, 0, 0, 0, 1, 1)
    w(0x10, '<II', 0x80000000 | 0xa0, 0x80000000 | 0x20)  # MUI -> L2
    w(0x18, '<II', 16, 0x80000000 | 0x38)                  # RT_VERSION -> L2

    # L2 for MUI @0x20
    w(0x20, '<IIHHHH', 0, 0, 0, 0, 0, 1)
    w(0x30, '<II', 1, 0x80000000 | 0x50)

    # L2 for RT_VERSION @0x38
    w(0x38, '<IIHHHH', 0, 0, 0, 0, 0, 1)
    w(0x48, '<II', 1, 0x80000000 | 0x68)

    # L3 for MUI @0x50 (language: 0x0409 = en-US)
    w(0x50, '<IIHHHH', 0, 0, 0, 0, 0, 1)
    w(0x60, '<II', 0x0409, 0x80)

    # L3 for RT_VERSION @0x68
    w(0x68, '<IIHHHH', 0, 0, 0, 0, 0, 1)
    w(0x78, '<II', 0x0409, 0x90)

    # Data entries
    w(0x80, '<IIII', rsrc_rva + mui_off, len(mui), 0, 0)   # MUI data
    w(0x90, '<IIII', rsrc_rva + vi_off, len(vi), 0, 0)     # VERSION_INFO data

    # Resource name "MUI" at 0xa0
    w(0xa0, '<H', 3)  # length in characters
    rsrc[0xa2:0xa8] = 'MUI'.encode('utf-16-le')

    # VERSION_INFO data
    rsrc[vi_off:vi_off + len(vi)] = vi

    # MUI resource data
    rsrc[mui_off:mui_off + len(mui)] = mui

    pe.write(rsrc)
    pe.write(b'\0' * (padded_rsrc - rsrc_size))

    return pe.getvalue()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('output', nargs='?', default='msxml3r.dll', type=Path)
    parser.add_argument('--base64', action='store_true', help='print the payload for src/winetricks')
    args = parser.parse_args()
    data = generate_msxml3r()
    if args.base64:
        print(textwrap.fill(base64.b64encode(data).decode('ascii'), width=76))
    else:
        args.output.write_bytes(data)
