"""Bounded DEX class definitions and URL literal sites. No execution or data-flow inference."""
import re
import struct

# Standard DEX 035–040 instruction widths in 16-bit code units. Reserved opcodes
# stop the scan rather than letting an operand masquerade as const-string.
WIDTH = bytearray(256)
for size, spans in {
    1: "00-01 04 07 0a-12 1d-1e 21 27-28 7b-8f b0-cf",
    2: "02 05 08 13 15-16 19-1a 1c 1f-20 22-23 29 2d-3d 44-6d 90-af d0-e2 fe-ff",
    3: "03 06 09 14 17 1b 24-26 2a-2c 6e-72 74-78 fc-fd",
    4: "fa-fb",
    5: "18",
}.items():
    for span in spans.split():
        ends = span.split("-")
        for opcode in range(int(ends[0], 16), int(ends[-1], 16) + 1):
            WIDTH[opcode] = size


def uleb(data, pos):
    value = 0
    for shift in range(0, 35, 7):
        if pos >= len(data):
            break
        byte = data[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError("Invalid DEX ULEB128")


def _word(data, pos):
    return struct.unpack_from("<I", data, pos)[0]


def _instructions(data, start, end):
    pos = start
    while pos < end:
        op = data[pos]
        width = WIDTH[op]
        if op == 0 and data[pos + 1]:
            kind = data[pos + 1]
            size = struct.unpack_from("<H", data, pos + 2)[0]
            if kind == 1:  # packed-switch
                width = 4 + 2 * size
            elif kind == 2:  # sparse-switch
                width = 2 + 4 * size
            elif kind == 3 and size in (1, 2, 4, 8):
                width = 4 + (size * _word(data, pos + 4) + 1) // 2
            else:
                raise ValueError("invalid payload")
        if not width or pos + width * 2 > end:
            raise ValueError("invalid instruction")
        if op == 0x1a:
            yield pos, struct.unpack_from("<H", data, pos + 2)[0]
        elif op == 0x1b:
            yield pos, _word(data, pos + 2)
        pos += width * 2


def _url_consumer(data, pos, end, methods, types, strings):
    """Recognize only adjacent invoke instructions using this exact string register."""
    reg = data[pos + 1]
    pos += 4 if data[pos] == 0x1a else 6
    if pos + 6 > end or data[pos] not in (0x6e, 0x70, 0x72, 0x74, 0x76, 0x78):
        return None
    op, count, idx, args = struct.unpack_from("<BBHH", data, pos)
    if op < 0x74:
        if count >> 4 != 2 or (args >> 4) & 15 != reg:
            return None
    elif count != 2 or args + 1 != reg:
        return None
    nm, base = methods
    nt, table = types
    if idx >= nm:
        raise ValueError("invalid invoke target")
    cls, _, name = struct.unpack_from("<HHI", data, base + idx * 8)
    if cls >= nt:
        raise ValueError("invalid invoke class")
    desc = strings[_word(data, table + cls * 4)]
    method = strings[name]
    if (desc, method) in {("Ljava/net/URL;", "<init>"), ("Lokhttp3/Request$Builder;", "url"),
                          ("Landroid/webkit/WebView;", "loadUrl")}:
        return desc[1:-1].replace("/", ".") + "." + method
    return None


def _static_strings(data, pos, fields):
    count, pos = uleb(data, pos)
    if count > len(fields):
        raise ValueError("invalid static field count")
    for i in range(count):
        tag = data[pos]
        kind, width = tag & 31, (tag >> 5) + 1
        pos += 1
        if kind in (0x1e, 0x1f):
            continue
        if kind in (0x1c, 0x1d) or pos + width > len(data):
            raise ValueError("unsupported nested value or truncated field")
        if kind == 0x17:
            yield fields[i], pos, int.from_bytes(data[pos:pos + width], "little")
        pos += width


def inspect(data, strings, targets, filename):
    """Return unique definitions, bounded sites and explicit coverage gaps."""
    definitions, sites, gaps = set(), [], set()
    budget = len(data)

    def table(offset, size, maximum=65536):
        count, pos = struct.unpack_from("<II", data, offset)
        if count > maximum or pos + count * size > len(data):
            raise ValueError("invalid table")
        return count, pos

    def add(idx, member, offset, kind, consumer=None):
        if idx not in targets:
            return
        if len(sites) >= 1000:
            gaps.add("site_limit")
            return
        if not re.fullmatch(r"[\w$<>-]{1,200}", member):
            member = "<other>"
        sites.append(dict(dex=filename, owner=owner, member=member, kind=kind,
                          offset=offset, string_index=idx, consumer=consumer))

    try:
        if data[4:7] not in (b"035", b"037", b"038", b"039", b"040"):
            raise ValueError("unsupported version")
        if _word(data, 0x38) > len(strings):
            gaps.add("string_limit")
        nt, types = table(0x40, 4)
        nf, fields = table(0x50, 8)
        nm, methods = table(0x58, 8)
        nc, classes = table(0x60, 32)
        if not nc and nt:
            gaps.add("no_definitions")
        for i in range(nc):
            row = classes + 32 * i
            cls = _word(data, row)
            if cls >= nt:
                raise ValueError("bad class")
            desc = strings[_word(data, types + 4 * cls)]
            if not re.fullmatch(r"L[\w$/-]{1,512};", desc):
                gaps.add("unsupported_descriptor")
                continue
            owner = desc[1:-1].replace("/", ".")
            definitions.add(owner)
            pos, values = struct.unpack_from("<II", data, row + 24)
            if not targets or not pos:
                continue
            counts = []
            for _ in range(4):
                count, pos = uleb(data, pos)
                counts.append(count)
            budget -= sum(counts)
            if budget < 0:
                raise ValueError("member limit")
            static = []
            for group, count in enumerate(counts):
                idx = 0
                for _ in range(count):
                    delta, pos = uleb(data, pos)
                    idx += delta
                    _, pos = uleb(data, pos)
                    limit, base = (nf, fields) if group < 2 else (nm, methods)
                    entry = base + idx * 8
                    if idx >= limit or struct.unpack_from("<H", data, entry)[0] != cls:
                        raise ValueError("bad member")
                    if group == 0:
                        static.append(entry)
                    if group < 2:
                        continue
                    code, pos = uleb(data, pos)
                    if not code:
                        continue
                    units = _word(data, code + 12)
                    end = code + 16 + 2 * units
                    budget -= units
                    if budget < 0 or end > len(data):
                        raise ValueError("code limit")
                    for offset, target in _instructions(data, code + 16, end):
                        if target in targets:
                            consumer = _url_consumer(data, offset, end, (nm, methods), (nt, types), strings)
                            add(target, strings[_word(data, entry + 4)], offset, "method", consumer)
            if values:
                for entry, offset, target in _static_strings(data, values, static):
                    add(target, strings[_word(data, entry + 4)], offset, "static_field")
    except (ValueError, IndexError, struct.error):
        gaps.add("invalid_or_unsupported_dex")
    return definitions, sites, sorted(gaps)
