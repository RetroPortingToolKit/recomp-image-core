// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Synthetic nested XDVDFS volumes; no game content is used.
#include "recomp_image/xdvdfs_volume.hpp"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>
#define CHECK(x) do { if (!(x)) throw std::runtime_error("check failed: " #x); } while (false)
namespace {
constexpr uint64_t S = 2048;
void put32(std::vector<unsigned char> &d, uint64_t at, uint32_t v) { for (int i = 0; i < 4; ++i) d[at + i] = (v >> (8 * i)) & 255; }
void put16(std::vector<unsigned char> &d, uint64_t at, uint32_t v) { d[at] = v & 255; d[at + 1] = (v >> 8) & 255; }
uint32_t record(std::vector<unsigned char> &d, uint64_t table, uint32_t at, uint16_t left, uint16_t right,
                uint32_t sector, uint32_t size, bool directory, const std::string &name) {
    put16(d, table + at, left); put16(d, table + at + 2, right);
    put32(d, table + at + 4, sector); put32(d, table + at + 8, size);
    d[table + at + 12] = directory ? 0x10 : 0x20; d[table + at + 13] = (unsigned char)name.size();
    std::memcpy(&d[table + at + 14], name.data(), name.size());
    return (at + 14 + uint32_t(name.size()) + 3) & ~3u;
}
struct Layout { std::string xex = "default.xex", media = "Media", deep = "deep.bin"; uint32_t sub_sector = 35, deep_size = 3000, logo_size = 100; bool node_cycle = false; };
// Root: default.xex (sector 36, 512 B) and Media/. Media: Sub/ and logo.png
// (sector 37, 100 B). Media/Sub: deep.bin (sectors 38-39).
std::vector<unsigned char> image(const Layout &l) {
    std::vector<unsigned char> d(40 * S, 0);
    std::memcpy(&d[32 * S], "MICROSOFT*XBOX*MEDIA", 20);
    std::memcpy(&d[33 * S - 20], "MICROSOFT*XBOX*MEDIA", 20);
    put32(d, 32 * S + 20, 33); put32(d, 32 * S + 24, uint32_t(S));
    const uint32_t second = record(d, 33 * S, 0, 0, 0, 36, 512, false, l.xex);
    put16(d, 33 * S + 2, second / 4);
    record(d, 33 * S, second, 0, 0, 34, uint32_t(S), true, l.media);
    const uint32_t logo = record(d, 34 * S, 0, 0, 0, l.sub_sector, uint32_t(S), true, "Sub");
    put16(d, 34 * S + 2, logo / 4);
    record(d, 34 * S, logo, 0, l.node_cycle ? uint16_t(logo / 4) : 0, 37, l.logo_size, false, "logo.png");
    record(d, 35 * S, 0, 0, 0, 38, l.deep_size, false, l.deep);
    for (uint32_t i = 0; i < 512; ++i) d[36 * S + i] = (unsigned char)(i * 7);
    for (uint32_t i = 0; i < 3000; ++i) d[38 * S + i] = (unsigned char)(i * 13 + 1);
    return d;
}
void write(const std::filesystem::path &path, const std::vector<unsigned char> &d, uint64_t base = 0) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (base) { f.seekp(std::streamoff(base)); }
    f.write(reinterpret_cast<const char *>(d.data()), std::streamsize(d.size()));
    CHECK(f.good());
}
void expect_error(const std::filesystem::path &path, const std::string &needle) {
    try { recomp_image::XdvdfsVolume volume(path); }
    catch (const std::runtime_error &e) {
        if (std::string(e.what()).find(needle) != std::string::npos) return;
        throw std::runtime_error("unexpected error '" + std::string(e.what()) + "' for " + needle);
    }
    throw std::runtime_error("volume opened despite " + needle);
}
}
int main() {
    try {
        const auto root = std::filesystem::temp_directory_path() /
            ("recomp-image-xdvdfs-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
        CHECK(std::filesystem::create_directory(root));
        struct Cleanup { std::filesystem::path p; ~Cleanup() { std::error_code ec; std::filesystem::remove_all(p, ec); } } cleanup{root};
        const auto path = root / "volume.iso";
        write(path, image({}));
        {
            recomp_image::XdvdfsVolume volume(path);
            CHECK(volume.partition_base() == 0);
            CHECK(volume.entries().size() == 5);
            std::map<std::string, bool> seen;
            for (const auto &e : volume.entries()) seen[e.path] = e.directory;
            CHECK(seen.size() == 5 && seen["Media"] && seen["Media/Sub"] && !seen["Media/Sub/deep.bin"]);
            const auto *deep = volume.find("\\media\\SUB//Deep.BIN");
            CHECK(deep && deep->path == "Media/Sub/deep.bin" && deep->size == 3000 && !deep->directory);
            CHECK(volume.find("/Default.XEX/") && volume.find("Media")->directory);
            CHECK(!volume.find("missing") && !volume.find("") && !volume.find("/") && !volume.find("Media/Sub/deep.bin/x"));
            unsigned char part[100];
            volume.read(*deep, 2040, part, 100);  // crosses the sector boundary
            for (uint32_t i = 0; i < 100; ++i) CHECK(part[i] == (unsigned char)((2040 + i) * 13 + 1));
            const auto xex = volume.read_file(*volume.find("default.xex"));
            CHECK(xex.size() == 512 && xex[511] == (unsigned char)(511 * 7));
            bool refused = false;
            try { volume.read(*deep, 2990, part, 11); } catch (const std::runtime_error &) { refused = true; }
            CHECK(refused);
            refused = false;
            try { volume.read(*volume.find("Media"), 0, part, 1); } catch (const std::runtime_error &) { refused = true; }
            CHECK(refused);
        }
        // Xbox 360 XGD3 game partition location.
        const auto xgd3 = root / "xgd3.iso";
        write(xgd3, image({}), 0x02080000);
        {
            recomp_image::XdvdfsVolume volume(xgd3);
            CHECK(volume.partition_base() == 0x02080000);
            const auto *deep = volume.find("Media/Sub/deep.bin");
            CHECK(deep && deep->offset == 0x02080000 + 38 * S);
        }
        std::filesystem::remove(xgd3);
        const auto bad = root / "bad.iso";
        auto variant = [&](std::function<void(Layout &)> edit, const std::string &needle) {
            Layout l; edit(l); write(bad, image(l)); expect_error(bad, needle);
        };
        variant([](Layout &l) { l.media = "DEFAULT.XEX"; }, "colliding");
        variant([](Layout &l) { l.sub_sector = 34; }, "cycle");
        variant([](Layout &l) { l.node_cycle = true; }, "cycle");
        variant([](Layout &l) { l.deep_size = 0x7fffffff; }, "out-of-bounds");
        variant([](Layout &l) { l.deep = "con.txt"; }, "unsafe");
        variant([](Layout &l) { l.deep = "a:b"; }, "unsafe");
        variant([](Layout &l) { l.deep = "trailing."; }, "unsafe");
        variant([](Layout &l) { l.deep = "x\x81"; }, "encoding");
        variant([](Layout &l) { l.logo_size = 4096; }, "overlap");
        auto plain = image({}); plain[32 * S] = 'X'; write(bad, plain); expect_error(bad, "Not an Xbox");
        std::puts("xdvdfs volume: ok");
        return 0;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "%s\n", e.what());
        return 1;
    }
}
