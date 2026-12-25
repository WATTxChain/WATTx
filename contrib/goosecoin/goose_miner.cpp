// Copyright (c) 2026 The WATTx Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// CPU miner for the WATTx merged stratum's GooseCoin port. Stock XMRig cannot mine
// GooseCoin: the header has an 8-byte nonce at byte 186 and the hash is compared as a
// big-endian number. Build and usage: README.md beside this file.

#include <randomx.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define close closesocket
#define MSG_NOSIGNAL 0
#else
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <random>
#include <shared_mutex>
#include <string>
#include <thread>
#include <vector>

using Bytes = std::vector<uint8_t>;

static Bytes FromHex(const std::string& s)
{
    Bytes out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        unsigned v;
        if (sscanf(s.c_str() + i, "%2x", &v) != 1) return {};
        out.push_back(v);
    }
    return out;
}

static std::string ToHex(const uint8_t* p, size_t n)
{
    std::string s(2 * n, '0');
    for (size_t i = 0; i < n; ++i) snprintf(&s[2 * i], 3, "%02x", p[i]);
    return s;
}

// The value of `key` in one flat stratum line; enough for this server's messages.
static std::string Field(const std::string& line, const std::string& key)
{
    size_t p = line.find("\"" + key + "\":");
    if (p == std::string::npos) return "";
    p += key.size() + 3;
    if (p < line.size() && line[p] == '"') return line.substr(p + 1, line.find('"', p + 1) - p - 1);
    return line.substr(p, line.find_first_of(",}", p) - p);
}

struct Job {
    std::string id;
    Bytes blob, target, seed;
    size_t nonce_offset{0};
};

static std::shared_mutex g_rx_mutex;  // exclusive to re-key, shared to hash
static std::atomic<bool> g_rekeying{false};  // hashing threads step aside, or the lock would starve
static std::mutex g_job_mutex, g_send_mutex;
static Job g_job;
static std::atomic<uint64_t> g_job_serial{0}, g_hashes{0}, g_accepted{0}, g_rejected{0};
static std::atomic<int> g_sock{-1};

static randomx_flags g_flags;
static randomx_cache* g_cache{nullptr};
static randomx_dataset* g_dataset{nullptr};
static Bytes g_seed;

static void SetSeed(const Bytes& seed, unsigned threads)
{
    if (seed == g_seed) return;  // only this thread writes g_seed
    g_rekeying = true;
    std::unique_lock lock(g_rx_mutex);
    g_rekeying = false;
    fprintf(stderr, "new RandomX key, preparing %s...\n", g_dataset ? "dataset" : "cache");
    randomx_init_cache(g_cache, seed.data(), seed.size());
    if (g_dataset) {
        const unsigned long items = randomx_dataset_item_count();
        std::vector<std::thread> pool;
        for (unsigned i = 0; i < threads; ++i) {
            const unsigned long a = items * i / threads, b = items * (i + 1) / threads;
            pool.emplace_back([=] { randomx_init_dataset(g_dataset, g_cache, a, b - a); });
        }
        for (auto& t : pool) t.join();
    }
    g_seed = seed;
}

static void Send(const std::string& line)
{
    std::lock_guard lock(g_send_mutex);
    const int fd = g_sock;
    for (size_t off = 0; fd >= 0 && off < line.size();) {
        const ssize_t n = send(fd, line.data() + off, line.size() - off, MSG_NOSIGNAL);
        if (n <= 0) return;
        off += n;
    }
}

static void Mine()
{
    randomx_vm* vm = nullptr;
    Bytes vm_seed;
    std::mt19937_64 rng{std::random_device{}()};
    Job job;
    uint64_t serial = 0, nonce = 0;
    uint8_t hash[RANDOMX_HASH_SIZE];
    for (;;) {
        if (serial != g_job_serial) {
            std::lock_guard lock(g_job_mutex);
            serial = g_job_serial;
            job = g_job;
            nonce = rng();  // 64 bits: threads and miners do not meet
        }
        if (job.id.empty()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            continue;
        }
        bool hit;
        while (g_rekeying) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        {
            std::shared_lock lock(g_rx_mutex);
            if (g_seed != job.seed) {
                lock.unlock();
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                continue;
            }
            if (!vm) {
                vm = randomx_create_vm(g_flags, g_cache, g_dataset);
                if (!vm) { fprintf(stderr, "cannot create a RandomX VM\n"); exit(1); }
            } else if (vm_seed != g_seed && !g_dataset) {
                randomx_vm_set_cache(vm, g_cache);
            }
            vm_seed = g_seed;
            ++nonce;
            for (int i = 0; i < 8; ++i) job.blob[job.nonce_offset + i] = nonce >> (8 * i);
            randomx_calculate_hash(vm, job.blob.data(), job.blob.size(), hash);
            ++g_hashes;
            hit = memcmp(hash, job.target.data(), 32) <= 0;  // big-endian
        }
        if (hit) {
            Send("{\"id\":2,\"jsonrpc\":\"2.0\",\"method\":\"submit\",\"params\":[\"" + job.id + "\",\"" +
                 ToHex(&job.blob[job.nonce_offset], 8) + "\",\"" + ToHex(hash, 32) + "\"]}\n");
        }
    }
}

static void OnLine(const std::string& line, unsigned threads)
{
    if (line.find("\"blob\":") != std::string::npos) {
        Job j;
        j.id = Field(line, "job_id");
        j.blob = FromHex(Field(line, "blob"));
        j.target = FromHex(Field(line, "share_target"));
        j.seed = FromHex(Field(line, "seed_hash"));
        j.nonce_offset = strtoul(Field(line, "nonce_offset").c_str(), nullptr, 10);
        if (j.id.empty() || j.blob.empty()) return;  // logged in before the first job
        if (Field(line, "algo") != "rx/goose" || j.target.size() != 32 || j.seed.size() != 32 ||
            j.nonce_offset + 8 > j.blob.size()) {
            fprintf(stderr, "this port does not serve GooseCoin jobs\n");
            exit(1);
        }
        SetSeed(j.seed, threads);
        std::lock_guard lock(g_job_mutex);
        g_job = std::move(j);
        ++g_job_serial;
    } else if (Field(line, "id") == "2") {
        if (line.find("\"error\":null") != std::string::npos) ++g_accepted;
        else { ++g_rejected; fprintf(stderr, "rejected: %s\n", line.c_str()); }
    } else if (Field(line, "id") == "1" && line.find("\"error\":{") != std::string::npos) {
        fprintf(stderr, "login refused: %s\n", line.c_str());
    }
}

static int Connect(const std::string& host, const std::string& port)
{
    addrinfo hints{}, *res = nullptr;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), port.c_str(), &hints, &res) != 0) return -1;
    int fd = -1;
    for (auto* a = res; a && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd >= 0 && connect(fd, a->ai_addr, a->ai_addrlen) != 0) { close(fd); fd = -1; }
    }
    freeaddrinfo(res);
    return fd;
}

int main(int argc, char** argv)
{
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;
#endif
    std::string light_flag = argc > 5 ? argv[5] : "";
    if (argc < 4 || (!light_flag.empty() && light_flag != "--light")) {
        fprintf(stderr, "usage: goose_miner HOST PORT GOOSE_ADDRESS+WATTX_ADDRESS[.WORKER] [THREADS] [--light]\n"
                        "  --light: 256 MB of memory instead of 2.3 GB, several times slower\n");
        return 2;
    }
    const std::string login = argv[3];
    if (login.find_first_of("\"\\") != std::string::npos) return 2;
    const int asked = argc > 4 ? atoi(argv[4]) : 0;
    const unsigned threads = asked > 0 ? asked : std::max(1u, std::thread::hardware_concurrency() / 2);
    const bool light = !light_flag.empty();

    g_flags = randomx_get_flags();
    g_cache = randomx_alloc_cache(g_flags);
    if (!g_cache) { fprintf(stderr, "no memory for the RandomX cache\n"); return 1; }
    if (!light) {
        g_dataset = randomx_alloc_dataset(g_flags);
        if (g_dataset) g_flags = static_cast<randomx_flags>(g_flags | RANDOMX_FLAG_FULL_MEM);
        else fprintf(stderr, "no memory for the dataset, using light mode\n");
    }
    for (unsigned i = 0; i < threads; ++i) std::thread(Mine).detach();
    std::thread([] {
        for (uint64_t last = 0;;) {
            std::this_thread::sleep_for(std::chrono::seconds(10));
            const uint64_t now = g_hashes;
            printf("%.1f H/s, shares accepted %lu, rejected %lu\n", (now - last) / 10.0,
                   (unsigned long)g_accepted, (unsigned long)g_rejected);
            fflush(stdout);
            last = now;
            Send("{\"id\":3,\"jsonrpc\":\"2.0\",\"method\":\"keepalived\",\"params\":[]}\n");
        }
    }).detach();

    for (;;) {
        const int fd = Connect(argv[1], argv[2]);
        if (fd >= 0) {
            { std::lock_guard lock(g_send_mutex); g_sock = fd; }
            fprintf(stderr, "connected to %s:%s, %u threads\n", argv[1], argv[2], threads);
            Send("{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"login\",\"params\":[\"" + login + "\",\"x\",\"goose_miner/1.0\"]}\n");
            std::string buf;
            char chunk[4096];
            for (ssize_t n; (n = recv(fd, chunk, sizeof(chunk), 0)) > 0;) {
                buf.append(chunk, n);
                for (size_t nl; (nl = buf.find('\n')) != std::string::npos; buf.erase(0, nl + 1)) {
                    OnLine(buf.substr(0, nl), threads);
                }
            }
            { std::lock_guard lock(g_send_mutex); g_sock = -1; }
            close(fd);
        }
        {   // no work for a pool that is gone
            std::lock_guard lock(g_job_mutex);
            g_job = {};
            ++g_job_serial;
        }
        fprintf(stderr, "no connection, trying again in 5 s\n");
        std::this_thread::sleep_for(std::chrono::seconds(5));
    }
}
