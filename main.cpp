#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <format>
#include <fstream>
#include <memory>
#include <optional>
#include <print>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace std::literals;

#include <arpa/inet.h>
#include <boost/asio.hpp>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <botan/auto_rng.h>
#include <botan/base64.h>
#include <botan/certstor.h>
#include <botan/credentials_manager.h>
#include <botan/ocsp.h>
#include <botan/tls_alert.h>
#include <botan/tls_callbacks.h>
#include <botan/tls_client.h>
#include <botan/tls_policy.h>
#include <botan/tls_server_info.h>
#include <botan/tls_session_manager_memory.h>
#include <botan/tls_version.h>
#include <botan/x509cert.h>
#include <botan/x509path.h>

namespace HFT
{

static constexpr std::size_t kSize = 1uz << 20;
static constexpr std::size_t kMask = kSize - 1;
static constexpr std::size_t kChunk = 1uz << 20;

static unsigned char g_queue[kSize]{};

struct alignas(64) Agent final
{
    std::atomic< std::size_t > size{0};
};

static Agent g_producer;
static Agent g_consumer;
static std::atomic< bool > g_finished{false};

static std::vector< std::uint8_t > g_initial_data;
static Botan::AutoSeeded_RNG g_rng;

struct Connection final
{
    int socket = -1;
    std::unique_ptr< Botan::TLS::Client > client;
};

static Connection g_connection;

static inline void Pause() noexcept
{
#if defined(__x86_64__) || defined(__i386__)
    __builtin_ia32_pause();
#elif defined(__aarch64__)
    asm volatile("yield");
#endif
}

[[gnu::hot]] static inline void Produce(std::uint8_t const * data, std::size_t count) noexcept
{
    auto p = g_producer.size.load(std::memory_order_relaxed);
    std::size_t pos = 0;

    while (pos < count)
    {
        auto c = g_consumer.size.load(std::memory_order_acquire);
        auto free = kSize - (p - c);

        while (free == 0)
        {
            if (g_finished.load(std::memory_order_acquire))
                return;

            Pause();

            c = g_consumer.size.load(std::memory_order_acquire);
            free = kSize - (p - c);
        }

        auto amount = std::min(free, count - pos);
        auto first = std::min(amount, kSize - (p & kMask));

        std::memcpy(g_queue + (p & kMask), data + pos, first);

        std::memcpy(g_queue, data + pos + first, amount - first);

        p += amount;
        pos += amount;

        g_producer.size.store(p, std::memory_order_release);
    }
}

[[gnu::cold]] static void Collect(std::uint8_t const * data, std::size_t count) noexcept
{
    g_initial_data.insert(g_initial_data.end(), data, data + count);
}

static void (*g_handler)(std::uint8_t const *, std::size_t) noexcept = Collect;

[[gnu::hot]] static void Handle() noexcept
{
    static constexpr std::size_t kCount = 3000;

    struct Record
    {
        std::int64_t timestamp;
        std::string json;
    };

    std::array< Record, kCount > records;
    std::size_t count = 0;
    std::size_t c = 0;

    while (count < kCount)
    {
        auto const finished = g_finished.load(std::memory_order_acquire);

        auto const p = g_producer.size.load(std::memory_order_acquire);

        auto const available = p - c;

        if (available < 4)
        {
            if (finished)
                break;

            Pause();
            continue;
        }

        auto const b0 = g_queue[c & kMask];

        auto const len = (std::uint64_t(g_queue[(c + 2) & kMask]) << 8) |
                         std::uint64_t(g_queue[(c + 3) & kMask]);

        auto const frame_size = 4 + len;

        if (available < frame_size)
        {
            if (finished)
                break;

            Pause();
            continue;
        }

        auto const opcode = b0 & 0x0F;
        auto const payload_pos = c + 4;

        auto const first_size =
            std::min(static_cast< std::size_t >(len), kSize - (payload_pos & kMask));

        auto const second_size = static_cast< std::size_t >(len) - first_size;

        auto const * first = g_queue + (payload_pos & kMask);
        auto const * second = g_queue;

        switch (opcode)
        {
            [[likely]] case 0x1 :
            {
                auto const timestamp = std::chrono::steady_clock::now();

                records[count].timestamp = std::chrono::duration_cast< std::chrono::nanoseconds >(
                                               timestamp.time_since_epoch())
                                               .count();

                records[count].json.assign(reinterpret_cast< char const * >(first), first_size);

                records[count].json.append(reinterpret_cast< char const * >(second), second_size);

                ++count;

                break;
            }

            [[unlikely]] case 0x8 :
                g_finished.store(true, std::memory_order_release);
                break;
        }

        c += frame_size;

        g_consumer.size.store(c, std::memory_order_release);

        if (opcode == 0x8)
            break;
    }

    g_finished.store(true, std::memory_order_release);
    shutdown(g_connection.socket, SHUT_RDWR);

    std::ofstream out("../OUTPUT/data_CPP.txt");

    for (std::size_t i = 0; i < count; ++i)
    {
        out << records[i].json << ' ' << records[i].timestamp << '\n';
    }
}


[[nodiscard, gnu::cold]] static auto resolve(std::string_view host, std::string_view port)
{
    boost::asio::io_context context;

    boost::asio::ip::tcp::resolver resolver(context);

    std::vector< boost::asio::ip::tcp::endpoint > endpoints;

    for (auto const & result : resolver.resolve(host, port))
    {
        if (auto endpoint = result.endpoint(); endpoint.address().is_v4()) [[likely]]
        {
            endpoints.push_back(endpoint);
        }
    }

    return endpoints;
}

[[nodiscard, gnu::cold]] static auto
make_socket(boost::asio::ip::tcp::endpoint const & endpoint) noexcept
{
    sockaddr_in address{};

    address.sin_family = AF_INET;
    address.sin_port = htons(endpoint.port());

    address.sin_addr.s_addr = htonl(endpoint.address().to_v4().to_uint());

    auto const socket = ::socket(AF_INET, SOCK_STREAM, 0);

    connect(socket, reinterpret_cast< sockaddr const * >(&address), sizeof(address));

    return socket;
}

class Callbacks final : public Botan::TLS::Callbacks
{
public:

    [[gnu::cold]] explicit Callbacks(int socket) noexcept : m_socket(socket) {}

    [[gnu::hot]] void tls_emit_data(std::span< std::uint8_t const > data) noexcept override
    {
        while (!data.empty())
        {
            auto const size = send(m_socket, data.data(), data.size(), 0);

            if (size > 0) [[likely]]
                data = data.subspan(size);
        }
    }

    [[gnu::hot]] void tls_record_received(std::uint64_t,
                                          std::span< std::uint8_t const > data) noexcept override
    {
        g_handler(data.data(), data.size());
    }

    [[gnu::cold]] void tls_alert(Botan::TLS::Alert) noexcept override {}

    [[gnu::cold]] void
    tls_verify_cert_chain(std::vector< Botan::X509_Certificate > const & certificates,

                          std::vector< std::optional< Botan::OCSP::Response > > const & responses,

                          std::vector< Botan::Certificate_Store * > const & roots,

                          Botan::Usage_Type usage, std::string_view host,
                          Botan::TLS::Policy const & policy) noexcept override
    {
        Botan::x509_path_validate(
            certificates,

            Botan::Path_Validation_Restrictions(false, policy.minimum_signature_strength()),

            roots, host, usage, tls_current_timestamp(), 1000ms, responses);
    }

private:

    int m_socket = -1;
};

class Policy final : public Botan::TLS::Policy
{
public:

    [[nodiscard, gnu::cold]]
    std::vector< std::string > allowed_ciphers() const noexcept override
    {
        return {"AES-128/GCM"};
    }
};

[[nodiscard, gnu::cold]] static auto make_client(std::string_view host, std::uint16_t port,
                                                 int socket)
{
    auto const engine = std::make_shared< Botan::AutoSeeded_RNG >();

    auto client = std::make_unique< Botan::TLS::Client >(
        std::make_shared< Callbacks >(socket),

        std::make_shared< Botan::TLS::Session_Manager_In_Memory >(engine),

        std::make_shared< Botan::Credentials_Manager >(),

        std::make_shared< Policy >(),

        engine,

        Botan::TLS::Server_Information(host, port),

        Botan::TLS::Protocol_Version::TLS_V12);

    std::uint8_t array[kChunk];

    while (!client->is_active())
    {
        auto const size = recv(socket, array, sizeof(array), 0);

        if (size > 0) [[likely]]
            client->received_data(array, size);
    }

    return client;
}

[[gnu::cold]] static void upgrade(std::string_view path, std::string_view host, std::uint16_t port)
{
    std::uint8_t key[16];

    g_rng.randomize(key, sizeof(key));

    g_connection.client->send(std::format("GET {} HTTP/1.1\r\n"

                                          "Host: {}:{}\r\n"

                                          "Connection: Upgrade\r\n"

                                          "Upgrade: websocket\r\n"

                                          "Sec-WebSocket-Key: {}\r\n"

                                          "Sec-WebSocket-Version: 13\r\n\r\n",

                                          path, host, port,
                                          Botan::base64_encode(key, sizeof(key))));

    std::uint8_t array[kChunk];

    static constexpr std::string_view end = "\r\n\r\n";

    while (true)
    {
        auto const size = recv(g_connection.socket, array, sizeof(array), 0);

        if (size > 0) [[likely]]
            g_connection.client->received_data(array, size);

        auto const it =
            std::search(g_initial_data.begin(), g_initial_data.end(), end.begin(), end.end());

        if (it != g_initial_data.end())
        {
            g_initial_data.erase(g_initial_data.begin(), it + end.size());

            break;
        }
    }
}

[[gnu::cold]] static void initialize(std::string_view host, std::uint16_t port,
                                     std::string_view path)
{
    g_connection.socket = make_socket(resolve(host, std::to_string(port)).front());

    g_connection.client = make_client(host, port, g_connection.socket);

    upgrade(path, host, port);
}

static void SendFrame(std::uint8_t opcode, std::string_view data)
{
    std::uint8_t frame[131];

    frame[0] = 0x80 | opcode;

    frame[1] = static_cast< std::uint8_t >(0x80 | data.size());

    g_rng.randomize(frame + 2, 4);

    for (std::size_t i = 0; i < data.size(); ++i)
    {
        frame[i + 6] = static_cast< std::uint8_t >(data[i]) ^ frame[2 + i % 4];
    }

    g_connection.client->send(frame, data.size() + 6);
}

[[gnu::cold]] static void subscribe(std::string_view channel, std::string_view payload)
{
    auto const data = std::format(R"({{"channel":"{}","event":"subscribe","payload":["{}"]}})",

                                  channel, payload);

    SendFrame(0x1, data);

    std::uint8_t array[kChunk];

    while (g_initial_data.size() < 4)
    {
        auto const size = recv(g_connection.socket, array, sizeof(array), 0);

        if (size > 0) [[likely]]
            g_connection.client->received_data(array, size);
    }

    auto const len = (std::uint64_t(g_initial_data[2]) << 8) | std::uint64_t(g_initial_data[3]);

    auto const frame_size = 4 + len;

    while (g_initial_data.size() < frame_size)
    {
        auto const size = recv(g_connection.socket, array, sizeof(array), 0);

        if (size > 0) [[likely]]
            g_connection.client->received_data(array, size);
    }

    g_initial_data.erase(g_initial_data.begin(), g_initial_data.begin() + frame_size);

    g_handler = Produce;
}

[[gnu::hot]] static void receive()
{
    Produce(g_initial_data.data(), g_initial_data.size());

    g_initial_data.clear();

    std::uint8_t array[kChunk];

    while (!g_finished.load(std::memory_order_acquire))
    {
        auto const size = recv(g_connection.socket, array, sizeof(array), 0);

        if (size <= 0)
            break;

        g_connection.client->received_data(array, size);
    }

    g_finished.store(true, std::memory_order_release);
}

} // namespace HFT

int main()
{
    HFT::initialize("fx-ws.gateio.ws", 443, "/v4/ws/usdt");

    HFT::subscribe("futures.book_ticker", "BTC_USDT");

    std::jthread consumer(HFT::Handle);

    HFT::receive();

    consumer.join();

    close(HFT::g_connection.socket);
}
