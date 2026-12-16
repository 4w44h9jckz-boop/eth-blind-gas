// r4: Pool's oblivious PRF run for one purchase of a 0x05 ticket by R4.
//
// Pool is Davidson, Deo and Tremblay Thibault's OPRF from learning with
// rounding (ACM CCS 2025, ePrint 2025/1816). Its preprocessing and online
// phase below follow main.cpp of github.com/tremblaythibaultl/ot-pq-oprf at
// 80e2e396e5fa883bd34f4b8262149f1a8d5108f0, which is MIT-licensed:
//
//   MIT License. Copyright (c) 2025 Louis Tremblay Thibault.
//   Permission is hereby granted, free of charge, to any person obtaining a
//   copy of this software and associated documentation files (the
//   "Software"), to deal in the Software without restriction, including
//   without limitation the rights to use, copy, modify, merge, publish,
//   distribute, sublicense, and/or sell copies of the Software, and to permit
//   persons to whom the Software is furnished to do so, subject to the
//   following conditions: The above copyright notice and this permission
//   notice shall be included in all copies or substantial portions of the
//   Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
//
// What differs from that file (docs/spec/10-hash-ticket.md, section 5):
// - the random oracle: main.cpp asks Blake2b for 2n = 964 bytes, beyond the
//   64 it can give; here a 16-byte Blake2b of the input seeds AES-CTR
//   (cryptoTools' PRNG), which gives the 2n bytes;
// - every message after the preprocessing, the server's correction bits
//   included, crosses a socket, so its bytes are counted, not computed;
// - each output is checked against the PRF computed in the clear, by a test
//   that the release build keeps;
// - a run serves one purchase: for each of k trees, the 16 rows of one leaf's
//   128-bit mask, with one PRF key per tree or one for all trees.
//
// Usage: r4 K A INDICES OUT [one]
//   K, A     the key's shape: K trees of 2^A leaves;
//   INDICES  K leaf indices, comma-separated, one per tree;
//   OUT      file for the issuer's masks: K * 2^A * 18 bytes, tree by tree;
//   one      one PRF key for all trees, instead of one per tree.
// Prints one JSON object on stdout. Both parties run in this process and talk
// over localhost; the port is R4_PORT, default 1213.

#include "libOTe/Base/MasnyRindalKyber.h"
#include "libOTe/TwoChooseOne/Iknp/IknpOtExtReceiver.h"
#include "libOTe/TwoChooseOne/Iknp/IknpOtExtSender.h"
#include "libOTe/NChooseOne/Kkrt/KkrtNcoOtReceiver.h"
#include "libOTe/NChooseOne/Kkrt/KkrtNcoOtSender.h"
#include "libOTe/Tools/Coproto.h"
#include "cryptoTools/Common/BitVector.h"
#include "cryptoTools/Crypto/PRNG.h"
#include "cryptoTools/Crypto/RandomOracle.h"
#include "coproto/Socket/AsioSocket.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using osuCrypto::block;
using osuCrypto::u8;
using osuCrypto::u64;
typedef uint32_t u32;

// Pool's 128-bit parameters, as in main.cpp.
const u32 n = 482;
const u32 lg_q = 12;
const u32 q = 1 << lg_q;
const u32 lg_p = 8;
const u32 p = 1 << lg_p;
const u32 lg_delta = lg_q - lg_p;
const u32 delta = 1 << lg_delta;
const u32 ROWS = 128 / lg_p; // rows of one 128-bit mask
const u32 N = 18;            // bytes of a mask, the FORS hash size
const u32 REQ_BYTES = (n * lg_q) / 8 + 1; // e_1 packed by 12 bits, then bpr_bar
const u32 RESP_BYTES = delta * lg_p / 8;  // y_0 .. y_{delta-1}

static std::string addr()
{
    const char *port = std::getenv("R4_PORT");
    return std::string("localhost:") + (port ? port : "1213");
}

static double since(std::chrono::steady_clock::time_point t)
{
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - t).count();
}

static u32 low32(const block &b)
{
    u32 v;
    std::memcpy(&v, &b, sizeof(v));
    return v;
}

// a = RO(c, i, j): n values in Z_q.
static void ro(u32 c, u32 i, u32 j, std::vector<u32> &a)
{
    osuCrypto::RandomOracle h(sizeof(block));
    const char tag[] = "ETH_BLIND_GAS_R4_POOL_RO";
    h.Update((const u8 *)tag, sizeof(tag) - 1);
    h.Update(c);
    h.Update(i);
    h.Update(j);
    block seed;
    h.Final(seed);
    osuCrypto::PRNG prng(seed);
    std::vector<u8> bytes(2 * n);
    prng.get(bytes.data(), bytes.size());
    for (u32 l = 0; l < n; l++)
        a[l] = ((u32(bytes[2 * l]) << 8) | bytes[2 * l + 1]) & (q - 1);
}

// The PRF in the clear: the top lg_p bits of <a, sk> mod q.
static u32 prf(const osuCrypto::BitVector &sk, const std::vector<u32> &a)
{
    u32 sum = 0;
    for (u32 l = 0; l < n; l++)
        if (sk[l])
            sum += a[l];
    return (sum >> lg_delta) & (p - 1);
}

// The 18-byte mask of entry (c, i) from its 16 rows.
static void mask(u32 c, u32 i, const u8 z[ROWS], u8 out[N])
{
    osuCrypto::RandomOracle h(N);
    const char tag[] = "ETH_BLIND_GAS_R4_MASK";
    h.Update((const u8 *)tag, sizeof(tag) - 1);
    h.Update(c);
    h.Update(i);
    h.Update(z, ROWS);
    h.Final(out);
}

struct Bytes
{
    u64 client_sent = 0, server_sent = 0;
};

// One key's preprocessing (Pool's Figure 3), for tau rows.
struct Server
{
    osuCrypto::BitVector sk, b;
    osuCrypto::AlignedUnVector<block> Rs_r;
    osuCrypto::Matrix<block> Ss;
    u32 ctr = 0;
};
struct Client
{
    osuCrypto::BitVector b_bar;
    osuCrypto::AlignedUnVector<std::array<block, 2>> Sc;
    std::vector<u64> bpr;
    osuCrypto::AlignedVector<block> Rc_r;
    u32 ctr = 0;
};

static void preprocess(u32 tau, Server &s, Client &c, Bytes &bytes)
{
    s.b.resize(n * tau);
    s.Rs_r.resize(n * tau);
    c.Sc.resize(n * tau);
    c.bpr.resize(tau);
    c.Rc_r.resize(tau);
    s.Ss.resize(tau, delta);

    // Phase one: n * tau random 1-out-of-2 OTs by IKNP over MR-Kyber base
    // OTs; the server receives, with its n choice bits repeated tau times.
    std::thread server1([&] {
        osuCrypto::PRNG prng(osuCrypto::sysRandomSeed());
        auto sock = coproto::asioConnect(addr(), false);
        osuCrypto::IknpOtExtReceiver receiver;
        std::vector<std::array<block, 2>> base(receiver.baseOtCount());
        osuCrypto::MasnyRindalKyber baseOt;
        coproto::sync_wait(baseOt.send(base, prng, sock));
        receiver.setBaseOts(base);
        osuCrypto::BitVector b_n(n);
        b_n.randomize(prng);
        for (u32 j = 0; j < tau; j++)
            for (u32 l = 0; l < n; l++)
                s.b[j * n + l] = b_n[l];
        coproto::sync_wait(receiver.receive(s.b, s.Rs_r, prng, sock));
        coproto::sync_wait(sock.flush());
        bytes.server_sent += sock.bytesSent();
    });
    {
        osuCrypto::PRNG prng(osuCrypto::sysRandomSeed());
        auto sock = coproto::asioConnect(addr(), true);
        osuCrypto::IknpOtExtSender sender;
        osuCrypto::MasnyRindalKyber baseOt;
        osuCrypto::BitVector baseBv(sender.baseOtCount());
        baseBv.randomize(prng);
        std::vector<block> base(sender.baseOtCount());
        coproto::sync_wait(baseOt.receive(baseBv, base, prng, sock));
        sender.setBaseOts(base, baseBv);
        coproto::sync_wait(sender.send(c.Sc, prng, sock));
        coproto::sync_wait(sock.flush());
        bytes.client_sent += sock.bytesSent();
    }
    server1.join();

    // Phase two: tau random 1-out-of-delta OTs by KKRT; the client receives.
    const u32 stat = 40;
    std::thread client2([&] {
        osuCrypto::PRNG prng(osuCrypto::sysRandomSeed());
        osuCrypto::KkrtNcoOtReceiver receiver;
        auto sock = coproto::asioConnect(addr(), false);
        auto routine = [&]() -> coproto::task<> {
            receiver.configure(false, stat, lg_delta);
            co_await receiver.init(tau, prng, sock);
            for (u32 i = 0; i < tau; i++)
            {
                c.bpr[i] = u64(prng.get<u8>() & (delta - 1));
                receiver.encode(i, &c.bpr[i], &c.Rc_r[i]);
            }
            co_await receiver.sendCorrection(sock, tau);
            co_await receiver.check(sock, prng.get<block>());
            co_await sock.flush();
        };
        coproto::sync_wait(routine());
        bytes.client_sent += sock.bytesSent();
    });
    {
        osuCrypto::PRNG prng(osuCrypto::sysRandomSeed());
        osuCrypto::KkrtNcoOtSender sender;
        auto sock = coproto::asioConnect(addr(), true);
        auto routine = [&]() -> coproto::task<> {
            sender.configure(false, stat, lg_delta);
            co_await sender.init(tau, prng, sock);
            co_await sender.recvCorrection(sock, tau);
            for (u32 i = 0; i < tau; i++)
                for (u32 k = 0; k < delta; k++)
                {
                    block choice = block(k);
                    sender.encode(i, &choice, &s.Ss[i][k]);
                }
            co_await sender.check(sock, osuCrypto::ZeroBlock);
            co_await sock.flush();
        };
        coproto::sync_wait(routine());
        bytes.server_sent += sock.bytesSent();
    }
    client2.join();

    // The server's key, and its correction bits b_bar = b XOR sk, sent once.
    osuCrypto::PRNG prng(osuCrypto::sysRandomSeed());
    s.sk.resize(n);
    s.sk.randomize(prng);
    osuCrypto::BitVector b_bar(n);
    for (u32 l = 0; l < n; l++)
        b_bar[l] = s.b[l] ^ s.sk[l];
    std::thread server3([&] {
        auto sock = coproto::asioConnect(addr(), false);
        std::vector<u8> msg(b_bar.sizeBytes());
        std::memcpy(msg.data(), b_bar.data(), msg.size());
        coproto::sync_wait(sock.send(std::move(msg)));
        coproto::sync_wait(sock.flush());
        bytes.server_sent += sock.bytesSent();
    });
    {
        auto sock = coproto::asioConnect(addr(), true);
        std::vector<u8> msg(osuCrypto::BitVector(n).sizeBytes());
        coproto::sync_wait(sock.recv(msg));
        c.b_bar.resize(n);
        std::memcpy(c.b_bar.data(), msg.data(), msg.size());
    }
    server3.join();
}

// One row of the online phase (Pool's Figure 4), client side: the request.
struct Pending
{
    u32 c_sum, ctr;
};
static void request(Client &c, const std::vector<u32> &a, u8 *out, Pending &st)
{
    u32 c_sum = 0;
    std::vector<u32> e1(n);
    for (u32 l = 0; l < n; l++)
    {
        u32 c_l = (0 - low32(c.Sc[c.ctr * n + l][c.b_bar[l]])) & (q - 1);
        e1[l] = (a[l] + c_l + low32(c.Sc[c.ctr * n + l][1 - c.b_bar[l]])) & (q - 1);
        c_sum += c_l;
    }
    c_sum &= q - 1;
    u32 bpr_bar = ((c_sum & (delta - 1)) - u32(c.bpr[c.ctr])) & (delta - 1);
    for (u32 l = 0; l < n; l += 2)
    {
        out[(l / 2) * 3] = u8(e1[l] >> 4);
        out[(l / 2) * 3 + 1] = u8(((e1[l] & 15) << 4) | (e1[l + 1] >> 8));
        out[(l / 2) * 3 + 2] = u8(e1[l + 1]);
    }
    out[REQ_BYTES - 1] = u8(bpr_bar);
    st.c_sum = c_sum;
    st.ctr = c.ctr++;
}

// Server side: BlindEval.
static void blind_eval(Server &s, const u8 *in, u8 *out)
{
    u32 atil_sum = 0;
    for (u32 l = 0; l < n; l += 2)
    {
        u32 e0 = (u32(in[(l / 2) * 3]) << 4) | (in[(l / 2) * 3 + 1] >> 4);
        u32 e1 = (u32(in[(l / 2) * 3 + 1] & 15) << 8) | in[(l / 2) * 3 + 2];
        u32 ev[2] = {e0, e1};
        for (u32 d = 0; d < 2; d++)
        {
            u32 r = low32(s.Rs_r[s.ctr * n + l + d]);
            u32 e = s.sk[l + d] ? ev[d] : 0;
            atil_sum += (e - r) & (q - 1);
        }
    }
    atil_sum &= q - 1;
    u32 bpr_bar = in[REQ_BYTES - 1] & (delta - 1);
    for (u32 i = 0; i < delta; i++)
    {
        u32 ss = low32(s.Ss[s.ctr][(i - bpr_bar) & (delta - 1)]);
        out[i] = u8(((((atil_sum - i) & (q - 1)) >> lg_delta) + ss) & (p - 1));
    }
    s.ctr++;
}

// Client side: Finalize.
static u32 finalize(Client &c, const u8 *y, const Pending &st)
{
    u32 y_c = y[st.c_sum & (delta - 1)];
    u32 y_final = y_c - low32(c.Rc_r[st.ctr]);
    u32 temp = (st.c_sum - (st.c_sum & (delta - 1))) >> lg_delta;
    return (y_final - temp) & (p - 1);
}

int main(int argc, char **argv)
{
    if (argc < 5)
    {
        std::cerr << "usage: r4 K A INDICES OUT [one]" << std::endl;
        return 2;
    }
    const u32 K = std::stoul(argv[1]), A = std::stoul(argv[2]);
    const u64 T = u64(1) << A;
    std::vector<u32> idx;
    {
        std::stringstream ss(argv[3]);
        std::string item;
        while (std::getline(ss, item, ','))
            idx.push_back(std::stoul(item));
    }
    if (idx.size() != K)
    {
        std::cerr << "need K indices" << std::endl;
        return 2;
    }
    const bool one = argc > 5 && std::string(argv[5]) == "one";
    const u32 keys = one ? 1 : K;
    const u32 tau = one ? ROWS * K : ROWS; // rows each key serves for one ticket

    // Preprocessing, one per key.
    std::vector<Server> servers(keys);
    std::vector<Client> clients(keys);
    Bytes pre;
    auto t0 = std::chrono::steady_clock::now();
    for (u32 key = 0; key < keys; key++)
        preprocess(tau, servers[key], clients[key], pre);
    double pre_s = since(t0);

    // Online: one request with every row, one response.
    const u32 rows = K * ROWS;
    std::vector<Pending> pend(rows);
    std::vector<u8> z(rows);
    Bytes on;
    double client_s = 0, server_s = 0;
    auto t1 = std::chrono::steady_clock::now();
    std::thread server([&] {
        auto sock = coproto::asioConnect(addr(), false);
        std::vector<u8> req(rows * REQ_BYTES);
        coproto::sync_wait(sock.recv(req));
        auto ts = std::chrono::steady_clock::now();
        std::vector<u8> resp(rows * RESP_BYTES);
        for (u32 c = 0; c < K; c++)
            for (u32 j = 0; j < ROWS; j++)
            {
                u32 r = c * ROWS + j;
                blind_eval(servers[one ? 0 : c], &req[r * REQ_BYTES], &resp[r * RESP_BYTES]);
            }
        server_s = since(ts);
        coproto::sync_wait(sock.send(std::move(resp)));
        coproto::sync_wait(sock.flush());
        on.server_sent += sock.bytesSent();
    });
    {
        auto sock = coproto::asioConnect(addr(), true);
        auto tc = std::chrono::steady_clock::now();
        std::vector<u8> req(rows * REQ_BYTES);
        std::vector<u32> a(n);
        for (u32 c = 0; c < K; c++)
            for (u32 j = 0; j < ROWS; j++)
            {
                u32 r = c * ROWS + j;
                ro(c, idx[c], j, a);
                request(clients[one ? 0 : c], a, &req[r * REQ_BYTES], pend[r]);
            }
        client_s = since(tc);
        coproto::sync_wait(sock.send(std::move(req)));
        std::vector<u8> resp(rows * RESP_BYTES);
        coproto::sync_wait(sock.recv(resp));
        auto tf = std::chrono::steady_clock::now();
        for (u32 c = 0; c < K; c++)
            for (u32 j = 0; j < ROWS; j++)
            {
                u32 r = c * ROWS + j;
                z[r] = u8(finalize(clients[one ? 0 : c], &resp[r * RESP_BYTES], pend[r]));
            }
        client_s += since(tf);
        coproto::sync_wait(sock.flush());
        on.client_sent += sock.bytesSent();
    }
    server.join();
    double online_s = since(t1);

    // The check: every row against the PRF in the clear.
    u32 wrong = 0;
    {
        std::vector<u32> a(n);
        for (u32 c = 0; c < K; c++)
            for (u32 j = 0; j < ROWS; j++)
            {
                ro(c, idx[c], j, a);
                if (prf(servers[one ? 0 : c].sk, a) != z[c * ROWS + j])
                    wrong++;
            }
    }

    // The buyer's masks.
    std::vector<std::array<u8, N>> mine(K);
    for (u32 c = 0; c < K; c++)
        mask(c, idx[c], &z[c * ROWS], mine[c].data());

    // The issuer's masks for every entry, in the clear, on every thread.
    auto t2 = std::chrono::steady_clock::now();
    std::vector<u8> table(u64(K) * T * N);
    {
        u32 threads = std::max(1u, std::thread::hardware_concurrency());
        u64 total = u64(K) * T;
        std::vector<std::thread> pool;
        for (u32 w = 0; w < threads; w++)
            pool.emplace_back([&, w] {
                std::vector<u32> a(n);
                u8 zz[ROWS];
                for (u64 g = w; g < total; g += threads)
                {
                    u32 c = u32(g / T), i = u32(g % T);
                    for (u32 j = 0; j < ROWS; j++)
                    {
                        ro(c, i, j, a);
                        zz[j] = u8(prf(servers[one ? 0 : c].sk, a));
                    }
                    mask(c, i, zz, &table[g * N]);
                }
            });
        for (auto &t : pool)
            t.join();
    }
    double table_s = since(t2);
    {
        std::ofstream f(argv[4], std::ios::binary);
        f.write((const char *)table.data(), table.size());
    }

    std::cout << "{\"k\":" << K << ",\"a\":" << A << ",\"prf_keys\":\"" << (one ? "one" : "per-tree")
              << "\",\"keys\":" << keys << ",\"rows_per_mask\":" << ROWS << ",\"rows_per_key\":" << tau
              << ",\"preprocessing\":{\"client_sent\":" << pre.client_sent << ",\"server_sent\":" << pre.server_sent
              << ",\"seconds\":" << pre_s << "}"
              << ",\"online\":{\"client_sent\":" << on.client_sent << ",\"server_sent\":" << on.server_sent
              << ",\"round_trips\":1,\"client_s\":" << client_s << ",\"server_s\":" << server_s
              << ",\"wall_s\":" << online_s << "}"
              << ",\"rows_checked\":" << rows << ",\"rows_wrong\":" << wrong
              << ",\"table\":{\"entries\":" << u64(K) * T << ",\"issuer_s\":" << table_s << "}"
              << ",\"buyer_masks\":[";
    for (u32 c = 0; c < K; c++)
    {
        std::cout << (c ? ",\"" : "\"");
        for (u32 x = 0; x < N; x++)
        {
            char hex[3];
            std::snprintf(hex, sizeof(hex), "%02x", mine[c][x]);
            std::cout << hex;
        }
        std::cout << "\"";
    }
    std::cout << "]}" << std::endl;
    return wrong == 0 ? 0 : 1;
}
