// Phones as controllers: handshake, frames, the line protocol and the port table, with no sockets.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <string>

#include "../src/platform/phonepad/core.h"
#include "../src/platform/phonepad/qr.h"

using namespace phonepad;

static int cases;

static void check(bool result, const char* name)
{
    ++cases;
    if (!result)
    {
        fprintf(stderr, "FAIL: %s\n", name);
        exit(1);
    }
}

static Msg msg(const char* line)
{
    Msg m;
    check(ParseMsg(line, &m), line);
    return m;
}

static std::string mask_frame(int opcode, const std::string& payload)
{
    const uint8_t key[4] = { 0x12, 0x34, 0x56, 0x78 };
    std::string f;
    f += (char)(0x80 | opcode);
    if (payload.size() < 126)
    {
        f += (char)(0x80 | payload.size());
    }
    else
    {
        f += (char)(0x80 | 126);
        f += (char)(payload.size() >> 8);
        f += (char)(payload.size() & 0xFF);
    }
    f.append((const char*)key, 4);
    for (size_t i = 0; i < payload.size(); i++)
        f += (char)(payload[i] ^ key[i & 3]);
    return f;
}

static void test_handshake()
{
    // RFC 6455 section 1.3's example.
    check(WsAccept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", "rfc accept");

    uint8_t d[20];
    Sha1((const uint8_t*)"abc", 3, d);
    check(d[0] == 0xA9 && d[1] == 0x99 && d[19] == 0x9D, "sha1 abc");
    std::string longer(1000, 'a');
    Sha1((const uint8_t*)longer.data(), longer.size(), d);
    check(d[0] == 0x29 && d[1] == 0x1E && d[19] == 0xBA, "sha1 1000 a");   // 291e9a6c...ba
    check(Base64((const uint8_t*)"fo", 2) == "Zm8=", "base64 pad");

    const char* req = "GET /ws?x=1 HTTP/1.1\r\nHost: 10.0.0.2:8099\r\nUpgrade: WebSocket\r\n"
                      "Connection: keep-alive, Upgrade\r\nSec-WebSocket-Key: abc==\r\n\r\nextra";
    size_t head = HttpHeadLength(req, strlen(req));
    check(head == strlen(req) - 5, "head length");
    check(HttpHeadLength(req, 20) == 0, "head incomplete");
    HttpRequest r;
    check(HttpParse(req, head, &r), "parse");
    check(r.method == "GET" && r.path == "/ws" && r.upgrade && r.wsKey == "abc==", "upgrade req");

    const char* plain = "GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    HttpRequest p;
    check(HttpParse(plain, strlen(plain), &p) && p.path == "/" && !p.upgrade, "plain req");
    check(!HttpParse("nonsense\r\n\r\n", 12, &p), "malformed req");
}

static void test_frames()
{
    std::string f = mask_frame(WS_TEXT, "p 256 0 127 0 0");
    WsFrame fr;
    size_t used = 0;
    check(WsDecode((const uint8_t*)f.data(), 3, 4096, &fr, &used) == WS_NEED_MORE, "need more");
    check(WsDecode((const uint8_t*)f.data(), f.size(), 4096, &fr, &used) == WS_OK, "decode");
    check(used == f.size() && fr.opcode == WS_TEXT && fr.payload == "p 256 0 127 0 0", "payload");

    std::string big(300, 'x');
    f = mask_frame(WS_TEXT, big);
    check(WsDecode((const uint8_t*)f.data(), f.size(), 4096, &fr, &used) == WS_OK &&
              fr.payload == big,
          "16-bit length");
    check(WsDecode((const uint8_t*)f.data(), f.size(), 100, &fr, &used) == WS_ERROR, "too big");

    std::string unmasked = WsEncode(WS_TEXT, "hi");
    check(unmasked.size() == 4 && (uint8_t)unmasked[0] == 0x81 && unmasked[1] == 2, "encode");
    check(WsDecode((const uint8_t*)unmasked.data(), unmasked.size(), 4096, &fr, &used) == WS_ERROR,
          "unmasked client frame refused");
    std::string e = WsEncode(WS_TEXT, std::string(70000, 'y'));
    check((uint8_t)e[1] == 127 && e.size() == 70010, "64-bit length encode");
}

static void test_messages()
{
    Msg m = msg("p 3328 -127 64 0 5");
    check(m.kind == MSG_PAD && m.pad.buttons == 3328 && m.pad.stickX == -127 && m.pad.stickY == 64 &&
              m.pad.substickY == 5,
          "pad msg");
    Msg bad;
    check(!ParseMsg("p 1 2 3", &bad), "short pad");
    check(!ParseMsg("p 1 200 0 0 0", &bad), "stick out of range");
    check(!ParseMsg("p 65535 0 0 0 0", &bad), "unknown buttons");
    check(!ParseMsg("kick 4", &bad), "kick out of range");
    check(!ParseMsg("hello bad/id name", &bad), "bad id");
    check(!ParseMsg("rm -rf", &bad), "unknown verb");
    m = msg("hello abc123 Just's \"phone\"\\ <b>");
    check(m.kind == MSG_HELLO && m.id == "abc123" && m.text == "Just's phone b", "hello cleans name");
    m = msg("move 0 3");
    check(m.kind == MSG_MOVE && m.a == 0 && m.b == 3, "move");
    check(msg("vis 0").a == 0 && msg("k").kind == MSG_KEEPALIVE && msg("join").kind == MSG_JOIN,
          "small msgs");
    check(CleanName(std::string(40, 'n')).size() == 24, "name cut");
    // A cut never splits a UTF-8 sequence: 23 ASCII bytes and a 2-byte character.
    check(CleanName(std::string(23, 'n') + "\xC3\xA9xyz").size() == 23, "name cut on boundary");
}

static void test_table()
{
    Timing t;
    t.reconnectGrace = 10;
    t.idleAfter = 45;
    Table tab(t);
    int kicked = -1;

    // Joins take the first free port, P1 included.
    check(tab.Hello(1, "a", "A", 0) == 0, "first phone is P1");
    check(tab.Hello(2, "b", "B", 0) == 1, "second phone is P2");
    check(tab.Hello(3, "c", "C", 0) == 2 && tab.Hello(4, "d", "D", 0) == 3, "P3, P4");
    check(tab.Hello(5, "e", "E", 0) == -1, "fifth phone waits");
    check(tab.OwnedMask() == 0xF, "all owned");

    // Leaving frees the port for the next join.
    check(tab.Apply(2, msg("leave"), 1, &kicked) && tab.PortOf(2) == -1, "leave");
    check(tab.Apply(5, msg("join"), 1, &kicked) && tab.PortOf(5) == 1, "join takes freed P2");

    // Input reaches the game; hidden or lost reads neutral.
    tab.Apply(1, msg("p 256 10 20 0 0"), 2, &kicked);
    PadState p;
    check(tab.GamePad(0, &p) && p.buttons == 256 && p.stickY == 20, "pad applied");
    tab.Apply(1, msg("vis 0"), 3, &kicked);
    check(tab.StateOf(0, 3) == SLOT_HIDDEN && tab.GamePad(0, &p) && p.buttons == 0, "hidden");
    tab.Apply(1, msg("vis 1"), 4, &kicked);
    check(tab.StateOf(0, 4) == SLOT_PLAYING, "visible again");

    // Idle after no input changes.
    check(tab.StateOf(2, 100) == SLOT_IDLE, "idle");
    check(tab.Apply(3, msg("p 1 0 0 0 0"), 100, &kicked), "waking from idle tells the phones");
    check(tab.StateOf(2, 100) == SLOT_PLAYING, "active again");

    // Kick frees the port and names the kicked connection.
    check(tab.Apply(1, msg("kick 3"), 101, &kicked) && kicked == 4 && tab.PortOf(4) == -1, "kick");
    check(tab.Apply(4, msg("join"), 102, &kicked) && tab.PortOf(4) == 3, "kicked phone rejoins");

    // Move swaps two players, or moves to a free port.
    check(tab.Apply(1, msg("move 0 2"), 103, &kicked), "swap");
    check(tab.PortOf(1) == 2 && tab.PortOf(3) == 0, "swapped");
    tab.Apply(4, msg("leave"), 104, &kicked);
    check(tab.Apply(1, msg("move 2 3"), 105, &kicked) && tab.PortOf(1) == 3 &&
              tab.StateOf(2, 105) == SLOT_FREE,
          "move to free port");

    // A lost phone keeps its port for the grace period, and gets it back with the same id.
    tab.Disconnected(1, 200);
    check(tab.StateOf(3, 201) == SLOT_LOST && (tab.OwnedMask() & 8), "lost keeps port");
    check(tab.GamePad(3, &p) && p.buttons == 0, "lost is neutral");
    check(tab.Hello(9, "a", "A again", 205) == 3, "reconnect gets the same port");
    tab.Disconnected(9, 300);
    check(!tab.Expire(309), "grace not over");
    check(tab.Expire(310) && tab.StateOf(3, 310) == SLOT_FREE, "grace over frees port");

    // The state the page reads.
    std::string js = tab.StateJson(3, 311);
    check(js.find("\"you\":0") != std::string::npos, "json you");
    check(js.find("\"st\":\"free\"") != std::string::npos, "json free slot");

    // Nothing counts before hello.
    check(!tab.Apply(77, msg("kick 0"), 312, &kicked), "no hello, no kick");
}

static void test_qr()
{
    // Project Nayuki's reference encoder, version 3-M with automatic mask, gives these modules.
    static const char* kExpected[kQrSize] = {
        "#######..####.#..#.##.#######",
        "#.....#.#.##.#...#.#..#.....#",
        "#.###.#...#.#..#....#.#.###.#",
        "#.###.#..#..##..#..##.#.###.#",
        "#.###.#.#.#..#..##.##.#.###.#",
        "#.....#..####.####.#..#.....#",
        "#######.#.#.#.#.#.#.#.#######",
        ".........##....#.###.........",
        "#.#.#.#....##...####....#..#.",
        ".#####.#...#.#.##.....##.#..#",
        ".#.#..#.#.#.#.####..#####.###",
        "...#......#.###.###..###.#.#.",
        "###...##..###.##..##..##.#.##",
        ".###.#.....##.##......##.##.#",
        "..#.####..####...#..#......##",
        "#.#.##.#.......#...#.#..##.#.",
        "##..#.##.#.##...#.....#....##",
        ".#..##...##..#.###...###..#.#",
        "#.###.##.##.#.###.#.##...#.##",
        ".#...#..#..#.##.###..###.#.#.",
        "#.#.#.#.....#.##..#.#####....",
        "........#.#.#.##..#.#...#.###",
        "#######...##.#...#.##.#.##.##",
        "#.....#..####..#...##...##...",
        "#.###.#.###.....#...######...",
        "#.###.#..#.##..###.###..##...",
        "#.###.#.#.##.####.##.#..###.#",
        "#.....#...##....######...#.#.",
        "#######.##..#.##..#.###..#.##",
    };
    static bool g[kQrSize][kQrSize];
    check(QrEncode("http://192.168.1.20:8099/", -1, g), "qr encodes");
    bool same = true;
    for (int y = 0; y < kQrSize; y++)
        for (int x = 0; x < kQrSize; x++)
            same = same && g[y][x] == (kExpected[y][x] == '#');
    check(same, "qr matches the reference");
    check(!QrEncode(std::string(43, 'x').c_str(), -1, g), "qr too long");
}

int main()
{
    test_handshake();
    test_frames();
    test_messages();
    test_table();
    test_qr();
    printf("phonepad: %d checks passed\n", cases);
    return 0;
}
