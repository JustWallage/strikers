// A QR Code for the join URL: byte mode, version 3 (29 x 29), error correction level M, best mask.
// A port of the parts of Project Nayuki's QR Code generator (MIT License, Copyright (c) Project
// Nayuki, https://www.nayuki.io/page/qr-code-generator-library) that one fixed version needs.
// "http://255.255.255.255:65535/" is 29 bytes; version 3-M holds 42.

#include "qr.h"

#include <cstdlib>
#include <cstring>

namespace phonepad
{
namespace
{

const int kSize = kQrSize;
const int kDataCodewords = 44;   // version 3-M: one block of 44 data + 26 ECC codewords
const int kEccCodewords = 26;
const int kAlign = 22;           // version 3's one alignment pattern centre

struct Grid
{
    bool dark[kSize][kSize];
    bool func[kSize][kSize];
};

void set_func(Grid& g, int x, int y, bool d)
{
    g.dark[y][x] = d;
    g.func[y][x] = true;
}

bool bit(unsigned v, int i) { return ((v >> i) & 1) != 0; }

void draw_format(Grid& g, int mask)
{
    const int data = 0 << 3 | mask;   // level M's format bits are 00
    int rem = data;
    for (int i = 0; i < 10; i++)
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    const unsigned bits = (unsigned)((data << 10 | rem) ^ 0x5412);
    for (int i = 0; i < 6; i++)
        set_func(g, 8, i, bit(bits, i));
    set_func(g, 8, 7, bit(bits, 6));
    set_func(g, 8, 8, bit(bits, 7));
    set_func(g, 7, 8, bit(bits, 8));
    for (int i = 9; i < 15; i++)
        set_func(g, 14 - i, 8, bit(bits, i));
    for (int i = 0; i < 8; i++)
        set_func(g, kSize - 1 - i, 8, bit(bits, i));
    for (int i = 8; i < 15; i++)
        set_func(g, 8, kSize - 15 + i, bit(bits, i));
    set_func(g, 8, kSize - 8, true);
}

void draw_function_patterns(Grid& g)
{
    for (int i = 0; i < kSize; i++)
    {
        set_func(g, 6, i, i % 2 == 0);
        set_func(g, i, 6, i % 2 == 0);
    }
    const int finders[3][2] = { { 3, 3 }, { kSize - 4, 3 }, { 3, kSize - 4 } };
    for (const auto& f : finders)
    {
        for (int dy = -4; dy <= 4; dy++)
            for (int dx = -4; dx <= 4; dx++)
            {
                int x = f[0] + dx, y = f[1] + dy;
                if (x < 0 || x >= kSize || y < 0 || y >= kSize)
                    continue;
                int d = std::abs(dx) > std::abs(dy) ? std::abs(dx) : std::abs(dy);
                set_func(g, x, y, d != 2 && d != 4);
            }
    }
    for (int dy = -2; dy <= 2; dy++)
        for (int dx = -2; dx <= 2; dx++)
        {
            int d = std::abs(dx) > std::abs(dy) ? std::abs(dx) : std::abs(dy);
            set_func(g, kAlign + dx, kAlign + dy, d != 1);
        }
    draw_format(g, 0);
}

uint8_t gf_mul(uint8_t x, uint8_t y)
{
    int z = 0;
    for (int i = 7; i >= 0; i--)
    {
        z = (z << 1) ^ ((z >> 7) * 0x11D);
        z ^= ((y >> i) & 1) * x;
    }
    return (uint8_t)z;
}

void reed_solomon(const uint8_t* data, int n, uint8_t* ecc)
{
    uint8_t div[kEccCodewords];
    std::memset(div, 0, sizeof div);
    div[kEccCodewords - 1] = 1;
    uint8_t root = 1;
    for (int i = 0; i < kEccCodewords; i++)
    {
        for (int j = 0; j < kEccCodewords; j++)
        {
            div[j] = gf_mul(div[j], root);
            if (j + 1 < kEccCodewords)
                div[j] ^= div[j + 1];
        }
        root = gf_mul(root, 0x02);
    }
    std::memset(ecc, 0, kEccCodewords);
    for (int k = 0; k < n; k++)
    {
        uint8_t factor = data[k] ^ ecc[0];
        std::memmove(ecc, ecc + 1, kEccCodewords - 1);
        ecc[kEccCodewords - 1] = 0;
        for (int i = 0; i < kEccCodewords; i++)
            ecc[i] ^= gf_mul(div[i], factor);
    }
}

void draw_codewords(Grid& g, const uint8_t* data, int n)
{
    int i = 0;
    for (int right = kSize - 1; right >= 1; right -= 2)
    {
        if (right == 6)
            right = 5;
        for (int vert = 0; vert < kSize; vert++)
            for (int j = 0; j < 2; j++)
            {
                int x = right - j;
                bool upward = ((right + 1) & 2) == 0;
                int y = upward ? kSize - 1 - vert : vert;
                if (!g.func[y][x] && i < n * 8)
                {
                    g.dark[y][x] = ((data[i >> 3] >> (7 - (i & 7))) & 1) != 0;
                    i++;
                }
            }
    }
}

bool mask_bit(int mask, int x, int y)
{
    switch (mask)
    {
    case 0: return (x + y) % 2 == 0;
    case 1: return y % 2 == 0;
    case 2: return x % 3 == 0;
    case 3: return (x + y) % 3 == 0;
    case 4: return (x / 3 + y / 2) % 2 == 0;
    case 5: return x * y % 2 + x * y % 3 == 0;
    case 6: return (x * y % 2 + x * y % 3) % 2 == 0;
    default: return ((x + y) % 2 + x * y % 3) % 2 == 0;
    }
}

void apply_mask(Grid& g, int mask)
{
    for (int y = 0; y < kSize; y++)
        for (int x = 0; x < kSize; x++)
            if (!g.func[y][x] && mask_bit(mask, x, y))
                g.dark[y][x] = !g.dark[y][x];
}

// The finder-like pattern penalty keeps a history of the last seven run lengths, newest first.
struct Runs
{
    int h[7];
    void add(int len)
    {
        if (h[0] == 0)
            len += kSize;   // light border before the first run
        std::memmove(h + 1, h, 6 * sizeof(int));
        h[0] = len;
    }
    int count() const
    {
        int n = h[1];
        bool core = n > 0 && h[2] == n && h[4] == n && h[5] == n && h[3] == n * 3;
        return (core && h[0] >= n * 4 && h[6] >= n ? 1 : 0) +
               (core && h[6] >= n * 4 && h[0] >= n ? 1 : 0);
    }
    int finish(bool color, int len)
    {
        if (color)
        {
            add(len);
            len = 0;
        }
        add(len + kSize);
        return count();
    }
};

long penalty(const Grid& g)
{
    long result = 0;
    for (int pass = 0; pass < 2; pass++)
    {
        for (int a = 0; a < kSize; a++)
        {
            bool color = false;
            int run = 0;
            Runs r;
            std::memset(&r, 0, sizeof r);
            for (int b = 0; b < kSize; b++)
            {
                bool d = pass == 0 ? g.dark[a][b] : g.dark[b][a];
                if (d == color)
                {
                    run++;
                    if (run == 5)
                        result += 3;
                    else if (run > 5)
                        result += 1;
                }
                else
                {
                    r.add(run);
                    if (!color)
                        result += r.count() * 40;
                    color = d;
                    run = 1;
                }
            }
            result += r.finish(color, run) * 40;
        }
    }
    for (int y = 0; y < kSize - 1; y++)
        for (int x = 0; x < kSize - 1; x++)
        {
            bool c = g.dark[y][x];
            if (c == g.dark[y][x + 1] && c == g.dark[y + 1][x] && c == g.dark[y + 1][x + 1])
                result += 3;
        }
    int dark = 0;
    for (int y = 0; y < kSize; y++)
        for (int x = 0; x < kSize; x++)
            dark += g.dark[y][x] ? 1 : 0;
    const int total = kSize * kSize;
    int k = (std::abs(dark * 20 - total * 10) + total - 1) / total - 1;
    result += k * 10;
    return result;
}

}   // namespace

bool QrEncode(const char* text, int forceMask, bool out[kQrSize][kQrSize])
{
    const size_t len = std::strlen(text);
    if (len > 42)
        return false;

    // Mode 0100, an 8-bit count, the bytes, a terminator, then 0xEC 0x11 padding.
    uint8_t data[kDataCodewords];
    std::memset(data, 0, sizeof data);
    int pos = 0;
    auto put = [&](unsigned v, int n) {
        for (int i = n - 1; i >= 0; i--, pos++)
            if ((v >> i) & 1)
                data[pos >> 3] |= (uint8_t)(0x80 >> (pos & 7));
    };
    put(4, 4);
    put((unsigned)len, 8);
    for (size_t i = 0; i < len; i++)
        put((uint8_t)text[i], 8);
    const int cap = kDataCodewords * 8;
    put(0, cap - pos < 4 ? cap - pos : 4);
    pos = (pos + 7) / 8 * 8;
    unsigned pad = 0xEC;
    while (pos < cap)
    {
        put(pad, 8);   // advances pos
        pad ^= 0xEC ^ 0x11;
    }

    uint8_t all[kDataCodewords + kEccCodewords];
    std::memcpy(all, data, kDataCodewords);
    reed_solomon(data, kDataCodewords, all + kDataCodewords);

    Grid* g = new Grid;
    std::memset(g, 0, sizeof *g);
    draw_function_patterns(*g);
    draw_codewords(*g, all, (int)sizeof all);

    int mask = forceMask;
    if (mask < 0 || mask > 7)
    {
        long best = -1;
        for (int m = 0; m < 8; m++)
        {
            apply_mask(*g, m);
            draw_format(*g, m);
            long p = penalty(*g);
            if (best < 0 || p < best)
            {
                best = p;
                mask = m;
            }
            apply_mask(*g, m);
        }
    }
    apply_mask(*g, mask);
    draw_format(*g, mask);
    for (int y = 0; y < kSize; y++)
        for (int x = 0; x < kSize; x++)
            out[y][x] = g->dark[y][x];
    delete g;
    return true;
}

}   // namespace phonepad
