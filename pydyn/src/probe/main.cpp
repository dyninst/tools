// pydyn-probe: the gdb-friendly front end over pydyn_core (DESIGN.md §2.3).
//   pydyn-probe info
//   pydyn-probe cfg BIN [--threads N] [--insns]
//   pydyn-probe insn --arch A HEX [--base A] [--ctx]
//   pydyn-probe insn BIN --addr A [--count N] [--ctx]
//   pydyn-probe insn BIN --func F [--threads N] [--ctx]
// Records go to stdout as JSON Lines; diagnostics to stderr.
#include "pydyn_core.h"

#include <cctype>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

static int usage() {
  std::cerr << "usage: pydyn-probe info | cfg BIN [--threads N] [--insns] | insn (--arch A HEX | BIN --addr A "
               "[--count N] | BIN --func F) [--ctx] [--base A]\n";
  return 2;
}

static std::vector<uint8_t> unhex(const std::string &s) {
  std::vector<uint8_t> v;
  std::string d;
  for (char c : s)
    if (std::isxdigit(static_cast<unsigned char>(c))) d.push_back(c);
  if (d.size() % 2) throw std::runtime_error("odd number of hex digits");
  for (size_t i = 0; i < d.size(); i += 2) v.push_back(static_cast<uint8_t>(std::stoul(d.substr(i, 2), nullptr, 16)));
  return v;
}

int main(int argc, char **argv) try {
  if (argc < 2) return usage();
  std::string cmd = argv[1];
  std::vector<std::string> pos;
  int threads = 1, count = 1;
  bool insns = false, ctx = false;
  std::string arch, func;
  unsigned long long addr = 0, base = 0;
  bool have_addr = false;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&]() -> std::string {
      if (i + 1 >= argc) throw std::runtime_error(a + " needs a value");
      return argv[++i];
    };
    if (a == "--threads") threads = std::stoi(next());
    else if (a == "--insns") insns = true;
    else if (a == "--ctx") ctx = true;
    else if (a == "--arch") arch = next();
    else if (a == "--func") func = next();
    else if (a == "--count") count = std::stoi(next());
    else if (a == "--addr") { addr = std::stoull(next(), nullptr, 0); have_addr = true; }
    else if (a == "--base") base = std::stoull(next(), nullptr, 0);
    else pos.push_back(a);
  }
  if (cmd == "info") {
    for (auto &kv : pydyn::build_info()) std::cout << kv.first << "=" << kv.second << "\n";
    return 0;
  }
  if (cmd == "cfg") {
    if (pos.size() != 1) return usage();
    pydyn::Session s(pos[0]);
    pydyn::ParseOptions o;
    o.threads = threads;
    o.count_insns = insns;
    s.parse(o);
    s.write_cfg(std::cout);
    for (auto &kv : s.timings()) std::cerr << "pydyn-timing " << kv.first << "=" << kv.second << "\n";
    return 0;
  }
  if (cmd == "insn") {
    if (!arch.empty()) {
      std::string hex;
      for (auto &p : pos) hex += p;
      pydyn::write_insns_bytes(std::cout, arch, unhex(hex), base, ctx);
      return 0;
    }
    if (pos.size() != 1) return usage();
    pydyn::Session s(pos[0]);
    if (have_addr) {
      s.write_insns_at(std::cout, addr, count, ctx);
    } else if (!func.empty()) {
      pydyn::ParseOptions o;
      o.threads = threads;
      s.parse(o);
      s.write_insns_func(std::cout, func, ctx);
    } else {
      return usage();
    }
    return 0;
  }
  return usage();
} catch (std::exception &e) {
  std::cerr << "pydyn-probe: error: " << e.what() << "\n";
  return 2;
}
