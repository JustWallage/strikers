// Phones as controllers: the parts with no sockets, so tests reach them. The HTTP request, the
// WebSocket handshake and frames, the line protocol the page speaks, and the table of who holds
// which pad port. src/platform/phonepad.cpp puts a socket loop and the game around them.

#ifndef PORT_PHONEPAD_CORE_H
#define PORT_PHONEPAD_CORE_H

#include <cstddef>
#include <cstdint>
#include <map>
#include <string>

namespace phonepad
{

const int kPorts = 4;

// --- HTTP and WebSocket -------------------------------------------------------------------------

struct HttpRequest
{
    std::string method;
    std::string path;      // without the query
    std::string wsKey;     // Sec-WebSocket-Key, when the request asks to upgrade
    bool upgrade = false;  // Upgrade: websocket
};

// Bytes of `data` up to and including the blank line, or 0 when the head is not complete yet.
size_t HttpHeadLength(const char* data, size_t size);

// Parses a request head (the bytes HttpHeadLength measured); false when malformed.
bool HttpParse(const char* data, size_t size, HttpRequest* out);

// The Sec-WebSocket-Accept value for a key: base64(SHA-1(key + the RFC 6455 GUID)).
std::string WsAccept(const std::string& key);

void Sha1(const uint8_t* data, size_t size, uint8_t out[20]);
std::string Base64(const uint8_t* data, size_t size);

enum WsOpcode
{
    WS_CONT = 0x0,
    WS_TEXT = 0x1,
    WS_BINARY = 0x2,
    WS_CLOSE = 0x8,
    WS_PING = 0x9,
    WS_PONG = 0xA,
};

struct WsFrame
{
    int opcode = 0;
    bool fin = true;
    std::string payload;   // unmasked
};

enum WsParse
{
    WS_NEED_MORE = 0,
    WS_OK = 1,
    WS_ERROR = -1,   // unmasked client frame, too large, or a reserved bit set
};

// One frame from the front of `data`; `used` is how many bytes it took.
WsParse WsDecode(const uint8_t* data, size_t size, size_t maxPayload, WsFrame* out, size_t* used);

// An unmasked server frame.
std::string WsEncode(int opcode, const std::string& payload);

// --- The page's line protocol -------------------------------------------------------------------

// What a phone sends. Everything is one short text frame of space-separated fields:
//   hello <id> <name...>          once, after connecting; <id> is the page's stored id
//   p <buttons> <sx> <sy> <cx> <cy>   the whole pad, on every change and as the keepalive
//   k                              keepalive with no change
//   vis <0|1>                      the page went to the background (0) or came back (1)
//   join | leave                   take the first free port, or give mine up
//   kick <port>                    free someone's port (0..3)
//   move <from> <to>               move a player to another port, swapping if it is taken
//   name <text>                    rename myself
struct PadState
{
    uint32_t buttons = 0;   // PAD_BUTTON_* / PAD_TRIGGER_* bits
    int8_t stickX = 0, stickY = 0, substickX = 0, substickY = 0;
};

enum MsgKind
{
    MSG_NONE = 0,
    MSG_HELLO,
    MSG_PAD,
    MSG_KEEPALIVE,
    MSG_VISIBLE,
    MSG_JOIN,
    MSG_LEAVE,
    MSG_KICK,
    MSG_MOVE,
    MSG_NAME,
};

struct Msg
{
    MsgKind kind = MSG_NONE;
    std::string id;     // hello
    std::string text;   // hello's and name's name, cleaned
    PadState pad;       // p
    int a = 0, b = 0;   // vis flag, kick port, move from/to
};

// False for anything malformed; the caller ignores those.
bool ParseMsg(const std::string& line, Msg* out);

// A name as the page may show it: printable, no quotes or backslashes, at most 24 bytes.
std::string CleanName(const std::string& in);

// --- Who holds which port -----------------------------------------------------------------------

struct Timing
{
    double heartbeatTimeout = 3.5;   // seconds without any message before a phone counts as gone
    double reconnectGrace = 10.0;    // a gone phone's port is kept this long for it to come back
    double idleAfter = 45.0;         // seconds without a pad change before a player shows as idle
};

enum SlotState
{
    SLOT_FREE = 0,
    SLOT_PLAYING,
    SLOT_IDLE,      // connected, no input for a while
    SLOT_HIDDEN,    // the page is in the background
    SLOT_LOST,      // connection gone, held for the grace period
};

struct Slot
{
    int client = -1;   // connection number, -1 when the phone is gone (SLOT_LOST) or free
    std::string id;    // the page's stored id, to give a returning phone its port back
    std::string name;
    PadState pad;
    bool hidden = false;
    double lastInput = 0;   // last pad change
    double lostAt = 0;
};

// The port table. Not thread-safe: the server holds a lock around it.
class Table
{
  public:
    explicit Table(const Timing& timing = Timing()) : m_timing(timing) {}

    // A phone said hello: give it back the port it held, else the first free one. Returns the
    // port or -1 when all four are taken (it can still manage).
    int Hello(int client, const std::string& id, const std::string& name, double now);

    // The connection closed: its port is held for the grace period with a neutral pad.
    void Disconnected(int client, double now);

    // Applies one message from `client`. Returns true when the table changed in a way the phones
    // should see. `kicked` is set to the client whose port was taken away, or -1.
    bool Apply(int client, const Msg& msg, double now, int* kicked);

    // Frees ports whose grace has run out. True when something changed.
    bool Expire(double now);

    int PortOf(int client) const;
    const Slot& At(int port) const { return m_slots[port]; }
    SlotState StateOf(int port, double now) const;

    // The pad the game should see on `port`: neutral while hidden or lost. False when free.
    bool GamePad(int port, PadState* out) const;

    // Bit n set when port n is held (including a lost phone's grace).
    unsigned OwnedMask() const;

    // The state the phones are sent, as JSON, from the point of view of `client`.
    std::string StateJson(int client, double now) const;

    const Timing& timing() const { return m_timing; }

  private:
    struct Client
    {
        std::string id;
        std::string name;
    };

    int FirstFree() const;
    void Free(int port);
    void Take(int port, int client, double now);

    Timing m_timing;
    Slot m_slots[kPorts];
    std::map<int, Client> m_clients;   // every phone that said hello, with or without a port
};

}   // namespace phonepad

#endif   // PORT_PHONEPAD_CORE_H
