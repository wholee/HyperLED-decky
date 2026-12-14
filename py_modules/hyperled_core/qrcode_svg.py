"""Zero-dependency ISO/IEC 18004 QR Code (Byte mode, Versions 1-10) SVG generator.

Used by HyperLED's Local Web UI and Decky Gaming Mode QR pairing modal so any
phone or tablet on the LAN can scan a single-use authenticated launch URL
without adding external Python or npm dependencies.
"""

from __future__ import annotations

# GF(256) with primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
_GF_EXP = [0] * 512
_GF_LOG = [0] * 256
_x = 1
for _i in range(255):
    _GF_EXP[_i] = _x
    _GF_LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _GF_EXP[_i] = _GF_EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator_poly(ec_len: int) -> list[int]:
    poly = [1]
    for i in range(ec_len):
        factor = [1, _GF_EXP[i]]
        nxt = [0] * (len(poly) + 1)
        for j, a in enumerate(poly):
            for k, b in enumerate(factor):
                nxt[j + k] ^= _gf_mul(a, b)
        poly = nxt
    return poly


def _rs_encode(data: list[int], ec_len: int) -> list[int]:
    gen = _rs_generator_poly(ec_len)
    rem = list(data) + [0] * ec_len
    for i in range(len(data)):
        coef = rem[i]
        if coef != 0:
            for j in range(1, len(gen)):
                rem[i + j] ^= _gf_mul(gen[j], coef)
    return rem[len(data):]


# Version specs for ECC Level M (format ec_bits=0b00):
# version: (total_data_codewords, ec_per_block, [(num_blocks, data_per_block), ...])
_VERSION_SPECS_M: dict[int, tuple[int, int, list[tuple[int, int]]]] = {
    1: (16, 10, [(1, 16)]),
    2: (28, 16, [(1, 28)]),
    3: (44, 26, [(1, 44)]),
    4: (64, 18, [(2, 32)]),
    5: (86, 24, [(2, 43)]),
    6: (108, 16, [(4, 27)]),
    7: (124, 18, [(4, 31)]),
    8: (154, 22, [(2, 38), (2, 39)]),
    9: (182, 22, [(3, 36), (2, 37)]),
    10: (216, 26, [(4, 43), (1, 44)]),
}

# Alignment pattern center coordinates per version (ISO 18004 Table E.1)
_ALIGNMENT_COORDS: dict[int, list[int]] = {
    1: [],
    2: [6, 18],
    3: [6, 22],
    4: [6, 26],
    5: [6, 30],
    6: [6, 34],
    7: [6, 22, 38],
    8: [6, 24, 42],
    9: [6, 26, 46],
    10: [6, 28, 50],
}

# Precomputed 18-bit version info strings for versions 7-10 (Golay(18,6))
_VERSION_INFO_BITS: dict[int, int] = {
    7: 0x07C94,
    8: 0x085BC,
    9: 0x09A99,
    10: 0x0A4D3,
}


def _format_info_bits(ec_bits: int, mask: int) -> int:
    """Compute 15-bit BCH(15,5) format string XORed with 0x5412."""
    data = (ec_bits << 3) | mask
    rem = data << 10
    for i in range(14, 9, -1):
        if rem & (1 << i):
            rem ^= 0x537 << (i - 10)
    return ((data << 10) | rem) ^ 0x5412


def _select_version_m(byte_len: int) -> int:
    for v in range(1, 11):
        cap_cw = _VERSION_SPECS_M[v][0]
        # Byte mode header: 4 bits mode + (8 if v<=9 else 16) bits length
        header_bits = 4 + (8 if v <= 9 else 16)
        max_bytes = (cap_cw * 8 - header_bits) // 8
        if byte_len <= max_bytes:
            return v
    raise ValueError(f"QR payload too long ({byte_len} bytes; max 213 bytes)")


def _encode_codewords(payload: bytes, version: int) -> list[int]:
    total_data_cw, ec_per_block, block_groups = _VERSION_SPECS_M[version]
    bits: list[int] = []

    def append_bits(val: int, count: int) -> None:
        for shift in range(count - 1, -1, -1):
            bits.append((val >> shift) & 1)

    # Mode indicator: Byte (0100)
    append_bits(0b0100, 4)
    # Character count indicator
    append_bits(len(payload), 8 if version <= 9 else 16)
    # Payload bytes
    for b in payload:
        append_bits(b, 8)
    # Terminator (up to 4 zero bits)
    max_bits = total_data_cw * 8
    term = min(4, max_bits - len(bits))
    append_bits(0, term)
    # Pad to byte boundary
    while len(bits) % 8 != 0:
        bits.append(0)

    data_cw: list[int] = []
    for i in range(0, len(bits), 8):
        val = 0
        for j in range(8):
            val = (val << 1) | bits[i + j]
        data_cw.append(val)

    # Pad codewords 0xEC, 0x11
    pad_bytes = (0xEC, 0x11)
    idx = 0
    while len(data_cw) < total_data_cw:
        data_cw.append(pad_bytes[idx & 1])
        idx += 1

    # Split into blocks and compute RS ECC
    data_blocks: list[list[int]] = []
    ec_blocks: list[list[int]] = []
    offset = 0
    for count, size in block_groups:
        for _ in range(count):
            blk = data_cw[offset : offset + size]
            offset += size
            data_blocks.append(blk)
            ec_blocks.append(_rs_encode(blk, ec_per_block))

    # Interleave data codewords, then ECC codewords
    out: list[int] = []
    max_data_len = max(len(b) for b in data_blocks)
    for i in range(max_data_len):
        for b in data_blocks:
            if i < len(b):
                out.append(b[i])
    for i in range(ec_per_block):
        for b in ec_blocks:
            out.append(b[i])
    return out


def _build_base_matrix(version: int) -> tuple[list[list[bool]], list[list[bool]]]:
    size = 17 + 4 * version
    modules = [[False] * size for _ in range(size)]
    is_func = [[False] * size for _ in range(size)]

    def set_func(r: int, c: int, dark: bool) -> None:
        if 0 <= r < size and 0 <= c < size:
            modules[r][c] = dark
            is_func[r][c] = True

    def place_finder(top: int, left: int) -> None:
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if 0 <= r < size and 0 <= c < size:
                    in_outer = 0 <= dr <= 6 and 0 <= dc <= 6
                    on_border = dr in (0, 6) or dc in (0, 6)
                    in_center = 2 <= dr <= 4 and 2 <= dc <= 4
                    set_func(r, c, in_outer and (on_border or in_center))

    place_finder(0, 0)
    place_finder(0, size - 7)
    place_finder(size - 7, 0)

    # Timing patterns
    for i in range(8, size - 8):
        dark = (i % 2) == 0
        set_func(6, i, dark)
        set_func(i, 6, dark)

    # Alignment patterns (skip only the 3 corners occupied by finder patterns)
    coords = _ALIGNMENT_COORDS[version]
    for r in coords:
        for c in coords:
            if (r == coords[0] and c == coords[0]) or (
                r == coords[0] and c == coords[-1]
            ) or (r == coords[-1] and c == coords[0]):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    dark = max(abs(dr), abs(dc)) != 1
                    set_func(r + dr, c + dc, dark)

    # Reserve format info areas
    for i in range(9):
        if not is_func[8][i]:
            set_func(8, i, False)
        if not is_func[i][8]:
            set_func(i, 8, False)
    for i in range(8):
        set_func(8, size - 1 - i, False)
        set_func(size - 1 - i, 8, False)

    # Dark module (always dark at (size - 8, 8) per ISO 18004)
    set_func(size - 8, 8, True)

    # Version info areas (versions >= 7)
    if version >= 7:
        vbits = _VERSION_INFO_BITS[version]
        for i in range(18):
            dark = bool((vbits >> i) & 1)
            r = i // 3
            c = size - 11 + (i % 3)
            set_func(r, c, dark)
            set_func(c, r, dark)

    return modules, is_func


def _place_data(
    modules: list[list[bool]],
    is_func: list[list[bool]],
    codewords: list[int],
) -> None:
    size = len(modules)
    bit_stream: list[bool] = []
    for cw in codewords:
        for shift in range(7, -1, -1):
            bit_stream.append(bool((cw >> shift) & 1))

    idx = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        rows = range(size - 1, -1, -1) if upward else range(size)
        for row in rows:
            for dc in (0, -1):
                c = col + dc
                if not is_func[row][c]:
                    modules[row][c] = bit_stream[idx] if idx < len(bit_stream) else False
                    idx += 1
        upward = not upward
        col -= 2


def _mask_bit(mask: int, r: int, c: int) -> bool:
    if mask == 0:
        return (r + c) % 2 == 0
    if mask == 1:
        return r % 2 == 0
    if mask == 2:
        return c % 3 == 0
    if mask == 3:
        return (r + c) % 3 == 0
    if mask == 4:
        return ((r // 2) + (c // 3)) % 2 == 0
    if mask == 5:
        return ((r * c) % 2) + ((r * c) % 3) == 0
    if mask == 6:
        return (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
    return (((r + c) % 2) + ((r * c) % 3)) % 2 == 0


def _apply_format_info(modules: list[list[bool]], mask: int) -> None:
    size = len(modules)
    fmt = _format_info_bits(0b00, mask)  # ECC Level M = 00
    for i in range(15):
        bit = bool((fmt >> i) & 1)
        # Vertical (left) & horizontal (bottom-left)
        if i < 6:
            modules[i][8] = bit
        elif i < 8:
            modules[i + 1][8] = bit
        else:
            modules[size - 15 + i][8] = bit

        if i < 8:
            modules[8][size - 1 - i] = bit
        elif i == 8:
            modules[8][7] = bit
        else:
            modules[8][14 - i] = bit


def _penalty_score(modules: list[list[bool]]) -> int:
    size = len(modules)
    score = 0

    # Rule 1: runs of >=5 same-colored modules
    for r in range(size):
        run_len = 1
        for c in range(1, size):
            if modules[r][c] == modules[r][c - 1]:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    for c in range(size):
        run_len = 1
        for r in range(1, size):
            if modules[r][c] == modules[r - 1][c]:
                run_len += 1
            else:
                if run_len >= 5:
                    score += run_len - 2
                run_len = 1
        if run_len >= 5:
            score += run_len - 2

    # Rule 2: 2x2 blocks
    for r in range(size - 1):
        for c in range(size - 1):
            v = modules[r][c]
            if modules[r][c + 1] == v and modules[r + 1][c] == v and modules[r + 1][c + 1] == v:
                score += 3

    # Rule 3: finder-like patterns 1011101 with 4 light modules on either side
    pat1 = (True, False, True, True, True, False, True, False, False, False, False)
    pat2 = (False, False, False, False, True, False, True, True, True, False, True)
    for r in range(size):
        row = modules[r]
        for c in range(size - 10):
            seg = tuple(row[c : c + 11])
            if seg == pat1 or seg == pat2:
                score += 40
    for c in range(size):
        for r in range(size - 10):
            seg = tuple(modules[r + k][c] for k in range(11))
            if seg == pat1 or seg == pat2:
                score += 40

    # Rule 4: dark module balance
    dark = sum(1 for r in modules for cell in r if cell)
    pct = (dark * 100) / (size * size)
    diff = int(abs(pct - 50) // 5)
    score += diff * 10
    return score


def generate_qr_matrix(text: str) -> list[list[bool]]:
    """Encode UTF-8 ``text`` as an ISO 18004 QR Code matrix (ECC Level M)."""
    payload = text.encode("utf-8")
    version = _select_version_m(len(payload))
    codewords = _encode_codewords(payload, version)
    base_modules, is_func = _build_base_matrix(version)
    _place_data(base_modules, is_func, codewords)

    size = len(base_modules)
    best_score = 10**9
    best_matrix: list[list[bool]] = base_modules
    for mask in range(8):
        cand = [
            [
                (not base_modules[r][c]) if (not is_func[r][c] and _mask_bit(mask, r, c)) else base_modules[r][c]
                for c in range(size)
            ]
            for r in range(size)
        ]
        _apply_format_info(cand, mask)
        sc = _penalty_score(cand)
        if sc < best_score:
            best_score = sc
            best_matrix = cand
    return best_matrix


def generate_qr_svg(text: str, *, quiet_zone: int = 4) -> str:
    """Return a crisp, self-contained SVG string for ``text`` with a white quiet zone."""
    matrix = generate_qr_matrix(text)
    size = len(matrix)
    qz = max(2, int(quiet_zone))
    total = size + 2 * qz
    paths: list[str] = []
    for r, row in enumerate(matrix):
        y = r + qz
        c = 0
        while c < size:
            if row[c]:
                start = c
                while c < size and row[c]:
                    c += 1
                width = c - start
                paths.append(f"M{start + qz},{y}h{width}v1h-{width}z")
            else:
                c += 1
    d = "".join(paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" '
        f'shape-rendering="crispEdges" role="img" aria-label="QR Code">'
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>'
        f'<path d="{d}" fill="#000000"/>'
        f"</svg>"
    )
