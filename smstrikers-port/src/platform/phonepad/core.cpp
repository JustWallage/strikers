// Phones as controllers: protocol and port table, with no sockets (see core.h).

#include "core.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace phonepad
{

// --- HTTP ---------------------------------------------------------------------------------------

size_t HttpHeadLength(const char* data, size_t size)
{
    for (size_t i = 3; i < size; i++)
    {
        if (data[i - 3] == '\r' && data[i - 2] == '\n' && data[i - 1] == '\r' && data[i] == '\n')
            return i + 1;
    }
    return 0;
}

namespace
{

char lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

bool ieq(const std::string& a, const char* b)
{
    size_t n = std::strlen(b);
    if (a.size() != n)
        return false;
    for (size_t i = 0; i < n; i++)
        if (lower(a[i]) != lower(b[i]))
            return false;
    return true;
}

// True when the comma-separated header value has `token` among its items, case-insensitively.
bool has_token(const std::string& value, const char* token)
{
    size_t start = 0;
    while (start <= value.size())
    {
        size_t end = value.find(',', start);
        if (end == std::string::npos)
            end = value.size();
        size_t a = start, b = end;
        while (a < b && (value[a] == ' ' || value[a] == '\t'))
            a++;
        while (b > a && (value[b - 1] == ' ' || value[b - 1] == '\t'))
            b--;
        if (ieq(value.substr(a, b - a), token))
            return true;
        start = end + 1;
    }
    return false;
}

std::string trim(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t'))
        a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r'))
        b--;
    return s.substr(a, b - a);
}

}   // namespace

bool HttpParse(const char* data, size_t size, HttpRequest* out)
{
    std::string head(data, size);
    size_t eol = head.find("\r\n");
    if (eol == std::string::npos)
        return false;

    std::string line = head.substr(0, eol);
    size_t sp1 = line.find(' ');
    size_t sp2 = sp1 == std::string::npos ? std::string::npos : line.find(' ', sp1 + 1);
    if (sp1 == std::string::npos || sp2 == std::string::npos)
        return false;
    out->method = line.substr(0, sp1);
    out->path = line.substr(sp1 + 1, sp2 - sp1 - 1);
    if (out->path.empty() || out->path[0] != '/')
        return false;
    size_t q = out->path.find('?');
    if (q != std::string::npos)
        out->path.resize(q);
    if (line.compare(sp2 + 1, 5, "HTTP/") != 0)
        return false;

    bool upgradeHeader = false, connectionUpgrade = false;
    size_t pos = eol + 2;
    while (pos < head.size())
    {
        size_t end = head.find("\r\n", pos);
        if (end == std::string::npos || end == pos)
            break;
        std::string h = head.substr(pos, end - pos);
        pos = end + 2;
        size_t colon = h.find(':');
        if (colon == std::string::npos)
            continue;
        std::string name = trim(h.substr(0, colon));
        std::string value = trim(h.substr(colon + 1));
        if (ieq(name, "upgrade"))
            upgradeHeader = has_token(value, "websocket");
        else if (ieq(name, "connection"))
            connectionUpgrade = has_token(value, "upgrade");
        else if (ieq(name, "sec-websocket-key"))
            out->wsKey = value;
    }
    out->upgrade = upgradeHeader && connectionUpgrade && !out->wsKey.empty();
    return true;
}

// --- SHA-1 and base64, for the handshake only ---------------------------------------------------

namespace
{

uint32_t rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

void sha1_block(uint32_t h[5], const uint8_t* p)
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[i * 4] << 24 | (uint32_t)p[i * 4 + 1] << 16 | (uint32_t)p[i * 4 + 2] << 8 |
               (uint32_t)p[i * 4 + 3];
    for (int i = 16; i < 80; i++)
        w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 80; i++)
    {
        uint32_t f, k;
        if (i < 20)
        {
            f = (b & c) | (~b & d);
            k = 0x5A827999;
        }
        else if (i < 40)
        {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1;
        }
        else if (i < 60)
        {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDC;
        }
        else
        {
            f = b ^ c ^ d;
            k = 0xCA62C1D6;
        }
        uint32_t t = rol(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol(b, 30);
        b = a;
        a = t;
    }
    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
}

}   // namespace

void Sha1(const uint8_t* data, size_t size, uint8_t out[20])
{
    uint32_t h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t full = size / 64 * 64;
    for (size_t i = 0; i < full; i += 64)
        sha1_block(h, data + i);

    uint8_t tail[128];
    size_t rest = size - full;
    std::memset(tail, 0, sizeof tail);
    if (rest > 0)
        std::memcpy(tail, data + full, rest);
    tail[rest] = 0x80;
    size_t blocks = rest + 1 + 8 <= 64 ? 1 : 2;
    uint64_t bits = (uint64_t)size * 8;
    for (int i = 0; i < 8; i++)
        tail[blocks * 64 - 1 - i] = (uint8_t)(bits >> (i * 8));
    for (size_t b = 0; b < blocks; b++)
        sha1_block(h, tail + b * 64);

    for (int i = 0; i < 5; i++)
    {
        out[i * 4] = (uint8_t)(h[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
        out[i * 4 + 3] = (uint8_t)h[i];
    }
}

std::string Base64(const uint8_t* data, size_t size)
{
    static const char kAlphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < size; i += 3)
    {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < size)
            v |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < size)
            v |= data[i + 2];
        out += kAlphabet[(v >> 18) & 63];
        out += kAlphabet[(v >> 12) & 63];
        out += i + 1 < size ? kAlphabet[(v >> 6) & 63] : '=';
        out += i + 2 < size ? kAlphabet[v & 63] : '=';
    }
    return out;
}

std::string WsAccept(const std::string& key)
{
    std::string s = key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t digest[20];
    Sha1((const uint8_t*)s.data(), s.size(), digest);
    return Base64(digest, sizeof digest);
}

// --- WebSocket frames ---------------------------------------------------------------------------

WsParse WsDecode(const uint8_t* data, size_t size, size_t maxPayload, WsFrame* out, size_t* used)
{
    if (size < 2)
        return WS_NEED_MORE;
    if (data[0] & 0x70)
        return WS_ERROR;
    const bool masked = (data[1] & 0x80) != 0;
    if (!masked)
        return WS_ERROR;   // RFC 6455 5.1: a client always masks

    uint64_t len = data[1] & 0x7F;
    size_t pos = 2;
    if (len == 126)
    {
        if (size < 4)
            return WS_NEED_MORE;
        len = (uint64_t)data[2] << 8 | data[3];
        pos = 4;
    }
    else if (len == 127)
    {
        if (size < 10)
            return WS_NEED_MORE;
        len = 0;
        for (int i = 0; i < 8; i++)
            len = len << 8 | data[2 + i];
        pos = 10;
    }
    if (len > maxPayload)
        return WS_ERROR;
    if (size < pos + 4 + len)
        return WS_NEED_MORE;

    const uint8_t* mask = data + pos;
    pos += 4;
    out->fin = (data[0] & 0x80) != 0;
    out->opcode = data[0] & 0x0F;
    out->payload.resize((size_t)len);
    for (size_t i = 0; i < len; i++)
        out->payload[i] = (char)(data[pos + i] ^ mask[i & 3]);
    *used = pos + (size_t)len;
    return WS_OK;
}

std::string WsEncode(int opcode, const std::string& payload)
{
    std::string out;
    out += (char)(0x80 | (opcode & 0x0F));
    size_t n = payload.size();
    if (n < 126)
    {
        out += (char)n;
    }
    else if (n <= 0xFFFF)
    {
        out += (char)126;
        out += (char)(n >> 8);
        out += (char)(n & 0xFF);
    }
    else
    {
        out += (char)127;
        for (int i = 7; i >= 0; i--)
            out += (char)((uint64_t)n >> (i * 8));
    }
    out += payload;
    return out;
}

// --- Line protocol ------------------------------------------------------------------------------

std::string CleanName(const std::string& in)
{
    std::string out;
    for (char c : in)
    {
        unsigned char u = (unsigned char)c;
        if (u < 0x20 || u == 0x7F || c == '"' || c == '\\' || c == '<' || c == '>')
            continue;
        out += c;
    }
    std::string t = trim(out);
    if (t.size() > 24)
    {
        // Cut on a UTF-8 boundary.
        size_t n = 24;
        while (n > 0 && ((unsigned char)t[n] & 0xC0) == 0x80)
            n--;
        t.resize(n);
    }
    return t;
}

namespace
{

bool parse_int(const char*& p, long lo, long hi, long* out)
{
    while (*p == ' ')
        p++;
    if (*p == '\0')
        return false;
    char* end = nullptr;
    long v = std::strtol(p, &end, 10);
    if (end == p || (*end != ' ' && *end != '\0') || v < lo || v > hi)
        return false;
    p = end;
    *out = v;
    return true;
}

bool valid_id(const std::string& id)
{
    if (id.empty() || id.size() > 32)
        return false;
    for (char c : id)
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_'))
            return false;
    return true;
}

}   // namespace

bool ParseMsg(const std::string& line, Msg* out)
{
    *out = Msg();
    size_t sp = line.find(' ');
    std::string verb = line.substr(0, sp);
    std::string rest = sp == std::string::npos ? std::string() : line.substr(sp + 1);
    const char* p = rest.c_str();
    long v[5];

    if (verb == "p")
    {
        // Buttons limited to the twelve GameCube bits.
        if (!parse_int(p, 0, 0x1F7F, &v[0]))
            return false;
        for (int i = 1; i < 5; i++)
            if (!parse_int(p, -127, 127, &v[i]))
                return false;
        out->kind = MSG_PAD;
        out->pad.buttons = (uint32_t)v[0];
        out->pad.stickX = (int8_t)v[1];
        out->pad.stickY = (int8_t)v[2];
        out->pad.substickX = (int8_t)v[3];
        out->pad.substickY = (int8_t)v[4];
        return true;
    }
    if (verb == "k" && rest.empty())
    {
        out->kind = MSG_KEEPALIVE;
        return true;
    }
    if (verb == "hello")
    {
        size_t s2 = rest.find(' ');
        out->id = rest.substr(0, s2);
        if (!valid_id(out->id))
            return false;
        out->text = CleanName(s2 == std::string::npos ? std::string() : rest.substr(s2 + 1));
        out->kind = MSG_HELLO;
        return true;
    }
    if (verb == "vis")
    {
        if (!parse_int(p, 0, 1, &v[0]))
            return false;
        out->kind = MSG_VISIBLE;
        out->a = (int)v[0];
        return true;
    }
    if (verb == "join" && rest.empty())
    {
        out->kind = MSG_JOIN;
        return true;
    }
    if (verb == "leave" && rest.empty())
    {
        out->kind = MSG_LEAVE;
        return true;
    }
    if (verb == "kick")
    {
        if (!parse_int(p, 0, kPorts - 1, &v[0]))
            return false;
        out->kind = MSG_KICK;
        out->a = (int)v[0];
        return true;
    }
    if (verb == "move")
    {
        if (!parse_int(p, 0, kPorts - 1, &v[0]) || !parse_int(p, 0, kPorts - 1, &v[1]))
            return false;
        out->kind = MSG_MOVE;
        out->a = (int)v[0];
        out->b = (int)v[1];
        return true;
    }
    if (verb == "name")
    {
        out->text = CleanName(rest);
        if (out->text.empty())
            return false;
        out->kind = MSG_NAME;
        return true;
    }
    return false;
}

// --- Port table ---------------------------------------------------------------------------------

int Table::FirstFree() const
{
    for (int i = 0; i < kPorts; i++)
        if (m_slots[i].id.empty())
            return i;
    return -1;
}

void Table::Free(int port) { m_slots[port] = Slot(); }

void Table::Take(int port, int client, double now)
{
    const Client& c = m_clients[client];
    Slot& s = m_slots[port];
    s = Slot();
    s.client = client;
    s.id = c.id;
    s.name = c.name;
    s.lastInput = now;
}

int Table::PortOf(int client) const
{
    if (client < 0)
        return -1;
    for (int i = 0; i < kPorts; i++)
        if (m_slots[i].client == client)
            return i;
    return -1;
}

int Table::Hello(int client, const std::string& id, const std::string& name, double now)
{
    Client& c = m_clients[client];
    c.id = id;
    c.name = name.empty() ? std::string("Phone") : name;

    // The same page coming back (a reload, a screen that slept): its port, if still held.
    for (int i = 0; i < kPorts; i++)
    {
        Slot& s = m_slots[i];
        if (!s.id.empty() && s.id == id)
        {
            if (s.client >= 0 && s.client != client)
                m_clients.erase(s.client);   // the old connection is a ghost of this one
            s.client = client;
            s.name = c.name;
            s.hidden = false;
            s.pad = PadState();
            s.lastInput = now;
            return i;
        }
    }
    int port = FirstFree();
    if (port >= 0)
        Take(port, client, now);
    return port;
}

void Table::Disconnected(int client, double now)
{
    m_clients.erase(client);
    int port = PortOf(client);
    if (port < 0)
        return;
    Slot& s = m_slots[port];
    s.client = -1;
    s.pad = PadState();
    s.lostAt = now;
}

bool Table::Expire(double now)
{
    bool changed = false;
    for (int i = 0; i < kPorts; i++)
    {
        Slot& s = m_slots[i];
        if (!s.id.empty() && s.client < 0 && now - s.lostAt >= m_timing.reconnectGrace)
        {
            Free(i);
            changed = true;
        }
    }
    return changed;
}

bool Table::Apply(int client, const Msg& msg, double now, int* kicked)
{
    *kicked = -1;
    if (m_clients.find(client) == m_clients.end())
        return false;   // nothing counts before hello
    int mine = PortOf(client);

    switch (msg.kind)
    {
    case MSG_PAD:
        if (mine < 0)
            return false;
        {
            Slot& s = m_slots[mine];
            PadState& p = s.pad;
            if (p.buttons != msg.pad.buttons || p.stickX != msg.pad.stickX ||
                p.stickY != msg.pad.stickY || p.substickX != msg.pad.substickX ||
                p.substickY != msg.pad.substickY)
            {
                bool wasIdle = now - s.lastInput >= m_timing.idleAfter;
                p = msg.pad;
                s.lastInput = now;
                return wasIdle;
            }
        }
        return false;
    case MSG_VISIBLE:
        if (mine < 0)
            return false;
        m_slots[mine].hidden = msg.a == 0;
        if (m_slots[mine].hidden)
            m_slots[mine].pad = PadState();
        else
            m_slots[mine].lastInput = now;
        return true;
    case MSG_JOIN:
    {
        if (mine >= 0)
            return false;
        int port = FirstFree();
        if (port < 0)
            return false;
        Take(port, client, now);
        return true;
    }
    case MSG_LEAVE:
        if (mine < 0)
            return false;
        Free(mine);
        return true;
    case MSG_KICK:
    {
        Slot& s = m_slots[msg.a];
        if (s.id.empty())
            return false;
        *kicked = s.client;
        Free(msg.a);
        return true;
    }
    case MSG_MOVE:
    {
        if (msg.a == msg.b || m_slots[msg.a].id.empty())
            return false;
        Slot tmp = m_slots[msg.a];
        m_slots[msg.a] = m_slots[msg.b];
        m_slots[msg.b] = tmp;
        // Both start from a neutral pad on their new port, so nothing stays held across the swap.
        m_slots[msg.a].pad = PadState();
        m_slots[msg.b].pad = PadState();
        return true;
    }
    case MSG_NAME:
        m_clients[client].name = msg.text;
        if (mine >= 0)
            m_slots[mine].name = msg.text;
        return true;
    default:
        return false;
    }
}

SlotState Table::StateOf(int port, double now) const
{
    const Slot& s = m_slots[port];
    if (s.id.empty())
        return SLOT_FREE;
    if (s.client < 0)
        return SLOT_LOST;
    if (s.hidden)
        return SLOT_HIDDEN;
    if (now - s.lastInput >= m_timing.idleAfter)
        return SLOT_IDLE;
    return SLOT_PLAYING;
}

bool Table::GamePad(int port, PadState* out) const
{
    const Slot& s = m_slots[port];
    if (s.id.empty())
        return false;
    *out = (s.client < 0 || s.hidden) ? PadState() : s.pad;
    return true;
}

unsigned Table::OwnedMask() const
{
    unsigned m = 0;
    for (int i = 0; i < kPorts; i++)
        if (!m_slots[i].id.empty())
            m |= 1u << i;
    return m;
}

std::string Table::StateJson(int client, double now) const
{
    static const char* kStates[] = { "free", "playing", "idle", "hidden", "lost" };
    std::string out = "{\"t\":\"state\",\"you\":";
    out += std::to_string(PortOf(client));
    out += ",\"slots\":[";
    for (int i = 0; i < kPorts; i++)
    {
        const Slot& s = m_slots[i];
        SlotState st = StateOf(i, now);
        if (i > 0)
            out += ',';
        out += "{\"st\":\"";
        out += kStates[st];
        out += "\",\"name\":\"";
        out += s.name;   // CleanName keeps quotes and backslashes out
        out += "\",\"idle\":";
        long idle = st == SLOT_FREE ? 0 : (long)(now - (st == SLOT_LOST ? s.lostAt : s.lastInput));
        out += std::to_string(idle < 0 ? 0 : idle);
        out += '}';
    }
    out += "]}";
    return out;
}

}   // namespace phonepad
