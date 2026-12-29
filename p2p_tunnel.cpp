#include <iostream>
#include <string>
#include <vector>
#include <cstring>
#include <cstdint>
#include <random>
#include <thread>
#include <chrono>
#include <mutex>
#include <atomic>
#include <sstream>

extern "C" {
    #include "ikcp.h"
}

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #pragma comment(lib, "ws2_32.lib")
    using socklen_t = int;
#else
    #include <sys/socket.h>
    #include <netinet/in.h>
    #include <arpa/inet.h>
    #include <netdb.h>
    #include <unistd.h>
    #define SOCKET int
    #define INVALID_SOCKET -1
    #define SOCKET_ERROR -1
    #define closesocket close
#endif

constexpr const char* STUN_HOST = "stun.cloudflare.com";
constexpr uint16_t STUN_PORT = 3478;
constexpr uint32_t MAGIC_COOKIE = 0x2112A442;
constexpr const char* NTFY_HOST = "ntfy.sh";

struct Context {
    SOCKET sock;
    sockaddr_in peer;
    ikcpcb* kcp = nullptr;
    std::mutex mtx;
    std::atomic<bool> run{true};
};

uint32_t iclock() {
    using namespace std::chrono;
    return static_cast<uint32_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

void set_timeout(SOCKET s, int ms) {
#ifdef _WIN32
    DWORD tv = ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv{ms / 1000, (ms % 1000) * 1000};
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
#endif
}

int kcp_out(const char* buf, int len, ikcpcb*, void* user) {
    auto* c = static_cast<Context*>(user);
    std::vector<char> p(len + 4);
    std::memcpy(p.data(), "KCP:", 4);
    std::memcpy(p.data() + 4, buf, len);
    sendto(c->sock, p.data(), static_cast<int>(p.size()), 0, reinterpret_cast<sockaddr*>(&c->peer), sizeof(c->peer));
    return 0;
}

std::string ntfy_http(const std::string& method, const std::string& path, const std::string& body = "") {
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(NTFY_HOST, "80", &hints, &res) != 0 || !res) return "";

    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    set_timeout(s, 3000);
    if (connect(s, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen)) == SOCKET_ERROR) {
        closesocket(s); freeaddrinfo(res); return "";
    }
    freeaddrinfo(res);

    std::stringstream req;
    req << method << " " << path << " HTTP/1.1\r\nHost: " << NTFY_HOST << "\r\nConnection: close\r\n";
    if (!body.empty()) req << "Content-Length: " << body.size() << "\r\n\r\n" << body;
    else req << "\r\n";

    std::string r = req.str();
    send(s, r.c_str(), static_cast<int>(r.size()), 0);

    std::string resp;
    char buf[2048];
    int n;
    while ((n = recv(s, buf, sizeof(buf) - 1, 0)) > 0) {
        buf[n] = '\0';
        resp += buf;
    }
    closesocket(s);
    size_t pos = resp.find("\r\n\r\n");
    return (pos != std::string::npos) ? resp.substr(pos + 4) : "";
}

bool get_stun_ep(SOCKET s, std::string& ip, uint16_t& port) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_DGRAM;
    if (getaddrinfo(STUN_HOST, std::to_string(STUN_PORT).c_str(), &hints, &res) != 0 || !res) return false;

    uint8_t req[20] = {0}, buf[512];
    uint16_t type = htons(0x0001);
    uint32_t cookie = htonl(MAGIC_COOKIE);
    std::memcpy(req, &type, 2);
    std::memcpy(req + 4, &cookie, 4);
    std::random_device rd;
    for (int i = 8; i < 20; ++i) req[i] = static_cast<uint8_t>(rd() & 0xFF);

    set_timeout(s, 2000);
    for (int i = 0; i < 3; ++i) {
        sendto(s, reinterpret_cast<char*>(req), 20, 0, res->ai_addr, static_cast<socklen_t>(res->ai_addrlen));
        int n = recvfrom(s, reinterpret_cast<char*>(buf), sizeof(buf), 0, nullptr, nullptr);
        if (n >= 20 && std::memcmp(req + 8, buf + 8, 12) == 0) {
            for (int p = 20; p + 4 <= n;) {
                uint16_t at, al;
                std::memcpy(&at, buf + p, 2);
                std::memcpy(&al, buf + p + 2, 2);
                at = ntohs(at); al = ntohs(al);
                if (at == 0x0020 && al >= 8) {
                    uint16_t xp; uint32_t xip;
                    std::memcpy(&xp, buf + p + 6, 2);
                    std::memcpy(&xip, buf + p + 8, 4);
                    port = ntohs(xp) ^ (MAGIC_COOKIE >> 16);
                    uint32_t net_ip = htonl(ntohl(xip) ^ MAGIC_COOKIE);
                    char str[INET_ADDRSTRLEN];
                    inet_ntop(AF_INET, &net_ip, str, sizeof(str));
                    ip = str;
                    freeaddrinfo(res);
                    return true;
                }
                p += 4 + ((al + 3) & ~3);
            }
        }
    }
    freeaddrinfo(res);
    return false;
}

void run_udp(Context& c, int role, uint16_t port) {
    SOCKET loc = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in b{AF_INET, (role == 2) ? htons(port) : uint16_t(0), {}};
    inet_pton(AF_INET, "127.0.0.1", &b.sin_addr);
    if (bind(loc, reinterpret_cast<sockaddr*>(&b), sizeof(b)) == SOCKET_ERROR) return;

    sockaddr_in target{AF_INET, htons(port), {}};
    inet_pton(AF_INET, "127.0.0.1", &target.sin_addr);
    bool ready = (role == 1);

    std::thread t_in([&]() {
        std::vector<char> buf(65535);
        std::memcpy(buf.data(), "UDP:", 4);
        while (c.run) {
            sockaddr_in src{}; socklen_t l = sizeof(src);
            int n = recvfrom(loc, buf.data() + 4, 65530, 0, reinterpret_cast<sockaddr*>(&src), &l);
            if (n > 0) {
                if (role == 2) { std::lock_guard<std::mutex> lk(c.mtx); target = src; ready = true; }
                sendto(c.sock, buf.data(), n + 4, 0, reinterpret_cast<sockaddr*>(&c.peer), sizeof(c.peer));
            }
        }
    });

    std::cout << (role == 2 ? "[+] ГОТОВО! Заходите в игру: 127.0.0.1:" : "[+] Туннель активен на порту: ") << port << "\n";
    std::vector<char> buf(65535);
    while (c.run) {
        sockaddr_in src{}; socklen_t l = sizeof(src);
        int n = recvfrom(c.sock, buf.data(), 65535, 0, reinterpret_cast<sockaddr*>(&src), &l);
        if (n > 4 && src.sin_addr.s_addr == c.peer.sin_addr.s_addr && src.sin_port == c.peer.sin_port && std::memcmp(buf.data(), "UDP:", 4) == 0) {
            std::lock_guard<std::mutex> lk(c.mtx);
            if (ready) sendto(loc, buf.data() + 4, n - 4, 0, reinterpret_cast<sockaddr*>(&target), sizeof(target));
        }
    }
    t_in.join(); closesocket(loc);
}

void run_tcp(Context& c, int role, uint16_t port) {
    c.kcp = ikcp_create(0x11223344, &c);
    c.kcp->output = kcp_out;
    ikcp_nodelay(c.kcp, 1, 10, 2, 1);

    std::thread t_upd([&]() {
        while (c.run) {
            { std::lock_guard<std::mutex> lk(c.mtx); ikcp_update(c.kcp, iclock()); }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });

    std::thread t_udp([&]() {
        char buf[65535];
        while (c.run) {
            sockaddr_in src{}; socklen_t l = sizeof(src);
            int n = recvfrom(c.sock, buf, sizeof(buf), 0, reinterpret_cast<sockaddr*>(&src), &l);
            if (n > 4 && src.sin_addr.s_addr == c.peer.sin_addr.s_addr && src.sin_port == c.peer.sin_port && std::memcmp(buf, "KCP:", 4) == 0) {
                std::lock_guard<std::mutex> lk(c.mtx);
                ikcp_input(c.kcp, buf + 4, n - 4);
            }
        }
    });

    SOCKET tcp = INVALID_SOCKET;
    if (role == 2) {
        SOCKET lst = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in b{AF_INET, htons(port), {}};
        inet_pton(AF_INET, "127.0.0.1", &b.sin_addr);
        bind(lst, reinterpret_cast<sockaddr*>(&b), sizeof(b));
        listen(lst, 1);
        std::cout << "[+] ГОТОВО! Заходите в игру: 127.0.0.1:" << port << "\n";
        tcp = accept(lst, nullptr, nullptr);
        closesocket(lst);
    } else {
        std::cout << "[*] Ожидание игрока...\n";
        while (c.run) {
            int pk = 0;
            { std::lock_guard<std::mutex> lk(c.mtx); pk = ikcp_peeksize(c.kcp); }
            if (pk > 0) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        tcp = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in srv{AF_INET, htons(port), {}};
        inet_pton(AF_INET, "127.0.0.1", &srv.sin_addr);
        if (connect(tcp, reinterpret_cast<sockaddr*>(&srv), sizeof(srv)) == SOCKET_ERROR) return;
        std::cout << "[+] Игрок подключен!\n";
    }

    std::thread t_send([&]() {
        char buf[4096];
        while (c.run) {
            int n = recv(tcp, buf, sizeof(buf), 0);
            if (n <= 0) break;
            std::lock_guard<std::mutex> lk(c.mtx);
            ikcp_send(c.kcp, buf, n);
            ikcp_flush(c.kcp);
        }
    });

    char kbuf[8192];
    while (c.run) {
        int n = 0;
        { std::lock_guard<std::mutex> lk(c.mtx); n = ikcp_recv(c.kcp, kbuf, sizeof(kbuf)); }
        if (n > 0) send(tcp, kbuf, n, 0);
        else std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    closesocket(tcp); t_send.join(); t_upd.join(); t_udp.join(); ikcp_release(c.kcp);
}

int main() {
#ifdef _WIN32
    SetConsoleOutputCP(CP_UTF8);
    WSADATA wsa; WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    int role, proto; uint16_t port; std::string room;
    std::cout << "Роль (1-Хост, 2-Игрок): "; std::cin >> role;
    std::cout << "Тип порта (1-UDP, 2-TCP): "; std::cin >> proto;
    std::cout << "Порт игры (27015 / 25565): "; std::cin >> port;
    std::cout << "Имя комнаты (латиницей): "; std::cin >> room;

    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
    sockaddr_in b{AF_INET, 0, {INADDR_ANY}};
    bind(s, reinterpret_cast<sockaddr*>(&b), sizeof(b));

    std::string my_ip; uint16_t my_port;
    if (!get_stun_ep(s, my_ip, my_port)) { std::cerr << "[-] Ошибка STUN\n"; return 1; }
    std::string my_ep = my_ip + ":" + std::to_string(my_port);
    std::cout << "ВАШ КОД ПОДКЛЮЧЕНИЯ: " << my_ep << "\n[*] Ожидание друга (до 60 сек)...\n";

    // Обмен через ntfy.sh с защитой от подключения к самому себе (ждем чужой IP:PORT 60 сек)
    std::string peer_ep;
    for (int i = 0; i < 30; ++i) {
        ntfy_http("POST", "/" + room, my_ep);
        std::istringstream ss(ntfy_http("GET", "/" + room + "/raw?poll=1&since=60s"));
        std::string line;
        while (std::getline(ss, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            // Если строка не пустая, содержит ':' и НЕ совпадает с нашим адресом
            if (line.find(':') != std::string::npos && line != my_ep) {
                peer_ep = line;
                break;
            }
        }
        if (!peer_ep.empty()) break;
        std::this_thread::sleep_for(std::chrono::seconds(2));
    }

    if (peer_ep.empty()) { std::cerr << "[-] Друг не найден за 60 сек.\n"; return 1; }
    std::cout << "[+] Найден собеседник: " << peer_ep << "\n";

    Context ctx{s};
    size_t colon = peer_ep.find(':');
    ctx.peer.sin_family = AF_INET;
    ctx.peer.sin_port = htons(static_cast<uint16_t>(std::stoi(peer_ep.substr(colon + 1))));
    inet_pton(AF_INET, peer_ep.substr(0, colon).c_str(), &ctx.peer.sin_addr);

    // Пробитие NAT + Keep-Alive
    set_timeout(s, 500);
    char pbuf[64];
    while (true) {
        sendto(s, "__PUNCH__", 9, 0, reinterpret_cast<sockaddr*>(&ctx.peer), sizeof(ctx.peer));
        sockaddr_in from{}; socklen_t fl = sizeof(from);
        if (recvfrom(s, pbuf, sizeof(pbuf), 0, reinterpret_cast<sockaddr*>(&from), &fl) > 0 &&
            from.sin_addr.s_addr == ctx.peer.sin_addr.s_addr && from.sin_port == ctx.peer.sin_port) break;
    }
    set_timeout(s, 0);

    std::thread ping([&]() {
        while (ctx.run) {
            std::this_thread::sleep_for(std::chrono::seconds(10));
            sendto(s, "__PING__", 8, 0, reinterpret_cast<sockaddr*>(&ctx.peer), sizeof(ctx.peer));
        }
    });

    if (proto == 1) run_udp(ctx, role, port);
    else run_tcp(ctx, role, port);

    ctx.run = false; ping.join(); closesocket(s);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
