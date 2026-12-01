// Phones as controllers. A small HTTP server on the LAN serves the pad page and upgrades /ws to a
// WebSocket; each phone that says hello takes the first free pad port (P1 included), and its latest
// pad state reaches the game through PADSetVirtualStatus once a frame. The protocol and the port
// table live in phonepad/core.cpp; this file is the socket loop, its thread, and the game side.

#include "port/phonepad.h"

// Aurora's PAD and a desktop socket API are needed; the Switch and non-Aurora builds get stubs.
#if !defined(PORT_USE_AURORA) || defined(__SWITCH__)

extern "C" void PortPhonepadFrame(void) {}
extern "C" int PortPhonepadOwnsPort(unsigned int) { return 0; }
extern "C" int PortPhonepadUrl(char*, size_t) { return 0; }
extern "C" int PortPhonepadPlayers(void) { return 0; }

#else

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET PadSocket;
#define PAD_BAD_SOCKET INVALID_SOCKET
#else
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int PadSocket;
#define PAD_BAD_SOCKET (-1)
#endif

#include "dolphin/pad.h"

#include "online/pipe.h"
#include "phonepad/core.h"

namespace
{

using namespace phonepad;

#include "phonepad/page.inc"   // const char kPage[]

const uint16_t kDefaultPort = 8099;
const int kMaxConnections = 16;
const size_t kMaxHead = 8192;
const size_t kMaxFrame = 1024;

// --- sockets ------------------------------------------------------------------------------------

void close_socket(PadSocket s)
{
#if defined(_WIN32)
    closesocket(s);
#else
    close(s);
#endif
}

bool would_block()
{
#if defined(_WIN32)
    return WSAGetLastError() == WSAEWOULDBLOCK;
#else
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
#endif
}

void set_nonblocking(PadSocket s)
{
#if defined(_WIN32)
    u_long on = 1;
    ioctlsocket(s, FIONBIO, &on);
#else
    int flags = fcntl(s, F_GETFL, 0);
    fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
}

void set_nodelay(PadSocket s)
{
    int on = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char*)&on, sizeof on);
#if defined(SO_NOSIGPIPE)
    // macOS has no MSG_NOSIGNAL: a phone that vanished mid-send must not raise SIGPIPE.
    setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, (const char*)&on, sizeof on);
#endif
}

double now_seconds()
{
    using namespace std::chrono;
    return duration<double>(steady_clock::now().time_since_epoch()).count();
}

const char* cfg(const char* name)
{
    const char* v = std::getenv(name);
    return (v != nullptr && *v != '\0') ? v : nullptr;
}

bool cfg_off(const char* v)
{
    return v != nullptr && (std::strcmp(v, "0") == 0 || std::strcmp(v, "false") == 0 ||
                            std::strcmp(v, "off") == 0 || std::strcmp(v, "no") == 0);
}

// --- server -------------------------------------------------------------------------------------

struct Conn
{
    PadSocket sock = PAD_BAD_SOCKET;
    int id = 0;
    std::string in, out;
    bool ws = false;        // upgraded
    bool hello = false;     // in the table
    bool closing = false;   // close once `out` is sent
    double lastMsg = 0;
};

class Server
{
  public:
    ~Server() { Stop(); }

    bool Start(uint16_t port);
    void Stop();

    // Game thread.
    void Apply();
    unsigned Owned() const { return m_owned.load(); }
    uint16_t Port() const { return m_port; }
    bool Running() const { return m_running.load(); }

  private:
    void Loop();
    void Accept();
    void Read(Conn& c);
    void Write(Conn& c);
    void HandleHttp(Conn& c);
    void HandleFrames(Conn& c);
    void HandleText(Conn& c, const std::string& text);
    void Drop(Conn& c);
    void Broadcast();
    void Send(Conn& c, const std::string& json) { c.out += WsEncode(WS_TEXT, json); }

    PadSocket m_listen = PAD_BAD_SOCKET;
    uint16_t m_port = 0;
    std::thread m_thread;
    std::atomic<bool> m_running{ false };
    std::atomic<bool> m_stop{ false };
    std::atomic<unsigned> m_owned{ 0 };

    // The table is shared with the game thread; the connections are the server thread's alone.
    std::mutex m_lock;
    Table m_table;
    std::vector<Conn> m_conns;
    int m_nextId = 1;
    unsigned m_applied = 0;   // game thread: ports it set a virtual status on
};

bool Server::Start(uint16_t port)
{
    if (!online::NetStartup())
        return false;
    m_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (m_listen == PAD_BAD_SOCKET)
        return false;
    int on = 1;
    setsockopt(m_listen, SOL_SOCKET, SO_REUSEADDR, (const char*)&on, sizeof on);
    sockaddr_in addr;
    std::memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(m_listen, (const sockaddr*)&addr, sizeof addr) != 0 || listen(m_listen, 8) != 0)
    {
        std::fprintf(stderr, "phonepad: cannot listen on port %u; phone controllers are off\n",
                     (unsigned)port);
        close_socket(m_listen);
        m_listen = PAD_BAD_SOCKET;
        return false;
    }
    set_nonblocking(m_listen);
    m_port = port;
    m_running = true;
    m_thread = std::thread([this] { Loop(); });
    return true;
}

void Server::Stop()
{
    if (!m_thread.joinable())
        return;
    m_stop = true;
    m_thread.join();
    for (Conn& c : m_conns)
        close_socket(c.sock);
    m_conns.clear();
    close_socket(m_listen);
    m_listen = PAD_BAD_SOCKET;
    m_running = false;
}

void Server::Loop()
{
    double lastTick = 0;
    while (!m_stop.load())
    {
        fd_set rd, wr;
        FD_ZERO(&rd);
        FD_ZERO(&wr);
        FD_SET(m_listen, &rd);
        PadSocket top = m_listen;
        for (const Conn& c : m_conns)
        {
            FD_SET(c.sock, &rd);
            if (!c.out.empty())
                FD_SET(c.sock, &wr);
            if (c.sock > top)
                top = c.sock;
        }
        timeval tv;
        tv.tv_sec = 0;
        tv.tv_usec = 100 * 1000;
        int n = select((int)top + 1, &rd, &wr, nullptr, &tv);
        if (n < 0 && !would_block())
            break;

        if (n > 0 && FD_ISSET(m_listen, &rd))
            Accept();
        for (size_t i = 0; i < m_conns.size(); i++)
        {
            Conn& c = m_conns[i];
            if (n > 0 && FD_ISSET(c.sock, &rd))
                Read(c);
            if (!c.out.empty())
                Write(c);
        }

        const double now = now_seconds();
        for (Conn& c : m_conns)
        {
            if (c.ws && !c.closing && now - c.lastMsg > m_table.timing().heartbeatTimeout)
            {
                c.closing = true;   // gone quiet: drop it now
                c.out.clear();
            }
            if (!c.ws && now - c.lastMsg > 10)
                c.closing = true;                  // an HTTP request that never finished
        }

        // Remove finished connections.
        bool changed = false;
        for (size_t i = 0; i < m_conns.size();)
        {
            Conn& c = m_conns[i];
            if (c.closing && c.out.empty())
            {
                if (c.hello)
                {
                    std::lock_guard<std::mutex> g(m_lock);
                    m_table.Disconnected(c.id, now);
                    changed = true;
                }
                close_socket(c.sock);
                m_conns.erase(m_conns.begin() + (long)i);
            }
            else
            {
                i++;
            }
        }

        // Once a second: expire lost ports and refresh everyone's idle counters.
        if (now - lastTick >= 1.0)
        {
            lastTick = now;
            std::lock_guard<std::mutex> g(m_lock);
            m_table.Expire(now);
            changed = true;
        }
        if (changed)
            Broadcast();
    }
}

void Server::Accept()
{
    for (;;)
    {
        PadSocket s = accept(m_listen, nullptr, nullptr);
        if (s == PAD_BAD_SOCKET)
            return;
        if ((int)m_conns.size() >= kMaxConnections
#if !defined(_WIN32)
            || s >= FD_SETSIZE
#endif
        )
        {
            close_socket(s);
            continue;
        }
        set_nonblocking(s);
        set_nodelay(s);
        Conn c;
        c.sock = s;
        c.id = m_nextId++;
        c.lastMsg = now_seconds();
        m_conns.push_back(c);
    }
}

void Server::Read(Conn& c)
{
    char buf[4096];
    for (;;)
    {
        int n = (int)recv(c.sock, buf, sizeof buf, 0);
        if (n > 0)
        {
            c.in.append(buf, (size_t)n);
            if (c.in.size() > kMaxHead + 4 * kMaxFrame)
            {
                c.closing = true;
                return;
            }
            continue;
        }
        if (n == 0 || !would_block())
        {
            c.closing = true;
            c.out.clear();
        }
        break;
    }
    if (c.closing)
        return;
    if (!c.ws)
        HandleHttp(c);
    if (c.ws)
        HandleFrames(c);
}

void Server::Write(Conn& c)
{
    while (!c.out.empty())
    {
        int n = (int)send(c.sock, c.out.data(), (int)c.out.size(),
#if defined(MSG_NOSIGNAL)
                          MSG_NOSIGNAL
#else
                          0
#endif
        );
        if (n > 0)
        {
            c.out.erase(0, (size_t)n);
            continue;
        }
        if (n < 0 && !would_block())
        {
            c.out.clear();
            c.closing = true;
        }
        break;
    }
}

void Server::HandleHttp(Conn& c)
{
    size_t head = HttpHeadLength(c.in.data(), c.in.size());
    if (head == 0)
    {
        if (c.in.size() > kMaxHead)
            c.closing = true;
        return;
    }
    HttpRequest req;
    bool ok = HttpParse(c.in.data(), head, &req);
    c.in.erase(0, head);

    if (ok && req.method == "GET" && req.path == "/ws" && req.upgrade)
    {
        c.out += "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                 "Connection: Upgrade\r\nSec-WebSocket-Accept: ";
        c.out += WsAccept(req.wsKey);
        c.out += "\r\n\r\n";
        c.ws = true;
        c.lastMsg = now_seconds();
        return;
    }

    std::string status = "404 Not Found", type = "text/plain", body = "not found\n";
    if (ok && req.method == "GET" && (req.path == "/" || req.path == "/index.html"))
    {
        status = "200 OK";
        type = "text/html; charset=utf-8";
        body = kPage;
    }
    else if (!ok)
    {
        status = "400 Bad Request";
        body = "bad request\n";
    }
    c.out += "HTTP/1.1 " + status + "\r\nContent-Type: " + type +
             "\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: " +
             std::to_string(body.size()) + "\r\n\r\n" + body;
    c.closing = true;
}

void Server::HandleFrames(Conn& c)
{
    size_t pos = 0;
    while (!c.closing)
    {
        WsFrame f;
        size_t used = 0;
        WsParse r = WsDecode((const uint8_t*)c.in.data() + pos, c.in.size() - pos, kMaxFrame, &f,
                             &used);
        if (r == WS_NEED_MORE)
            break;
        if (r == WS_ERROR || !f.fin)
        {
            c.closing = true;
            break;
        }
        pos += used;
        c.lastMsg = now_seconds();
        switch (f.opcode)
        {
        case WS_TEXT:
            HandleText(c, f.payload);
            break;
        case WS_PING:
            c.out += WsEncode(WS_PONG, f.payload);
            break;
        case WS_CLOSE:
            c.out += WsEncode(WS_CLOSE, std::string());
            c.closing = true;
            break;
        default:
            break;
        }
    }
    c.in.erase(0, pos);
}

void Server::HandleText(Conn& c, const std::string& text)
{
    Msg m;
    if (!ParseMsg(text, &m))
        return;
    const double now = now_seconds();
    bool changed = false;
    int kicked = -1;
    {
        std::lock_guard<std::mutex> g(m_lock);
        if (m.kind == MSG_HELLO)
        {
            m_table.Hello(c.id, m.id, m.text, now);
            c.hello = true;
            changed = true;
        }
        else if (m.kind != MSG_KEEPALIVE)
        {
            changed = m_table.Apply(c.id, m, now, &kicked);
        }
        m_owned = m_table.OwnedMask();
    }
    if (kicked >= 0)
    {
        for (Conn& k : m_conns)
            if (k.id == kicked)
                Send(k, "{\"t\":\"kicked\"}");
    }
    if (changed)
        Broadcast();
}

void Server::Broadcast()
{
    const double now = now_seconds();
    std::lock_guard<std::mutex> g(m_lock);
    m_owned = m_table.OwnedMask();
    for (Conn& c : m_conns)
        if (c.ws && c.hello && !c.closing)
            Send(c, m_table.StateJson(c.id, now));
}

void Server::Apply()
{
    std::lock_guard<std::mutex> g(m_lock);
    for (int port = 0; port < kPorts; port++)
    {
        PadState p;
        const unsigned bit = 1u << port;
        if (m_table.GamePad(port, &p))
        {
            PADStatus st;
            std::memset(&st, 0, sizeof st);
            st.button = (u16)p.buttons;
            st.stickX = p.stickX;
            st.stickY = p.stickY;
            st.substickX = p.substickX;
            st.substickY = p.substickY;
            // L and R are analog on a GameCube pad; the game reads L's pressure to aim.
            st.triggerLeft = (p.buttons & PAD_TRIGGER_L) ? 255 : 0;
            st.triggerRight = (p.buttons & PAD_TRIGGER_R) ? 255 : 0;
            st.analogA = (p.buttons & PAD_BUTTON_A) ? 255 : 0;
            st.analogB = (p.buttons & PAD_BUTTON_B) ? 255 : 0;
            st.err = PAD_ERR_NONE;
            PADSetVirtualStatus((u32)port, &st);
            m_applied |= bit;
        }
        else if (m_applied & bit)
        {
            PADClearVirtualStatus((u32)port);
            m_applied &= ~bit;
        }
    }
    m_owned = m_table.OwnedMask();
}

Server* s_server = nullptr;
bool s_started = false;

void start_once()
{
    if (s_started)
        return;
    s_started = true;
    if (cfg_off(cfg("STRIKERS_PHONEPAD")))
        return;
    long port = kDefaultPort;
    if (const char* v = cfg("STRIKERS_PHONEPAD_PORT"))
    {
        long p = std::strtol(v, nullptr, 10);
        if (p > 0 && p < 65536)
            port = p;
    }
    // A static whose destructor stops the thread at exit, so no joinable std::thread is destroyed.
    static Server server;
    if (server.Start((uint16_t)port))
    {
        s_server = &server;
        char url[64];
        if (PortPhonepadUrl(url, sizeof url))
            std::printf("phonepad: phones join at %s\n", url);
    }
}

}   // namespace

extern "C" void PortPhonepadFrame(void)
{
    start_once();
    if (s_server != nullptr)
        s_server->Apply();
}

extern "C" int PortPhonepadOwnsPort(unsigned int port)
{
    return s_server != nullptr && port < (unsigned)kPorts && (s_server->Owned() & (1u << port));
}

extern "C" int PortPhonepadUrl(char* out, size_t size)
{
    if (s_server == nullptr || !s_server->Running())
        return 0;
    char ip[64];
    if (!online::NetLanAddress(ip, sizeof ip))
        std::snprintf(ip, sizeof ip, "127.0.0.1");
    std::snprintf(out, size, "http://%s:%u/", ip, (unsigned)s_server->Port());
    return 1;
}

extern "C" int PortPhonepadPlayers(void)
{
    if (s_server == nullptr)
        return 0;
    unsigned m = s_server->Owned();
    int n = 0;
    for (int i = 0; i < kPorts; i++)
        n += (m >> i) & 1;
    return n;
}

#endif
