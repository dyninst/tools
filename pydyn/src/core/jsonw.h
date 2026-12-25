// Minimal streaming JSON-object writer: one object per line (JSON Lines).
#pragma once

#include <cstdint>
#include <cstdio>
#include <map>
#include <ostream>
#include <string>
#include <vector>

namespace pydyn {

inline std::string hexaddr(uint64_t a) {
  char buf[24];
  std::snprintf(buf, sizeof buf, "0x%llx", static_cast<unsigned long long>(a));
  return buf;
}

inline std::string hexbytes(const unsigned char *p, size_t n) {
  static const char *d = "0123456789abcdef";
  std::string s;
  s.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    s.push_back(d[p[i] >> 4]);
    s.push_back(d[p[i] & 15]);
  }
  return s;
}

inline void jstr(std::ostream &o, const std::string &s) {
  o << '"';
  for (unsigned char c : s) {
    switch (c) {
    case '"': o << "\\\""; break;
    case '\\': o << "\\\\"; break;
    case '\n': o << "\\n"; break;
    case '\t': o << "\\t"; break;
    case '\r': o << "\\r"; break;
    default:
      if (c < 0x20) {
        char b[8];
        std::snprintf(b, sizeof b, "\\u%04x", c);
        o << b;
      } else {
        o << c;
      }
    }
  }
  o << '"';
}

class JsonObj {
public:
  explicit JsonObj(std::ostream &o) : o_(o) { o_ << '{'; }
  ~JsonObj() { o_ << "}\n"; }
  JsonObj &s(const char *k, const std::string &v) { key(k); jstr(o_, v); return *this; }
  JsonObj &a(const char *k, uint64_t v) { key(k); jstr(o_, hexaddr(v)); return *this; }
  JsonObj &u(const char *k, uint64_t v) { key(k); o_ << v; return *this; }
  JsonObj &i(const char *k, long long v) { key(k); o_ << v; return *this; }
  JsonObj &b(const char *k, bool v) { key(k); o_ << (v ? "true" : "false"); return *this; }
  JsonObj &raw(const char *k, const std::string &json) { key(k); o_ << json; return *this; }
  JsonObj &list(const char *k, const std::vector<std::string> &v) {
    key(k);
    o_ << '[';
    for (size_t n = 0; n < v.size(); ++n) {
      if (n) o_ << ',';
      jstr(o_, v[n]);
    }
    o_ << ']';
    return *this;
  }
  template <class M> JsonObj &pairs(const char *k, const M &m) {
    key(k);
    o_ << '[';
    bool first = true;
    for (auto &kv : m) {
      if (!first) o_ << ',';
      first = false;
      o_ << '[';
      jstr(o_, hexaddr(kv.first));
      o_ << ',';
      jstr(o_, hexaddr(kv.second));
      o_ << ']';
    }
    o_ << ']';
    return *this;
  }

private:
  void key(const char *k) {
    if (!first_) o_ << ',';
    first_ = false;
    jstr(o_, k);
    o_ << ':';
  }
  std::ostream &o_;
  bool first_ = true;
};

} // namespace pydyn
