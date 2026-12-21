// Thin pybind11 layer over pydyn_core (DESIGN.md §2.3). All work happens without the GIL.
#include "pydyn_core.h"

#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

#include <fstream>
#include "pydyn_features.h"
#include "jsonw.h"
#include <sstream>

namespace py = pybind11;
using pydyn::Session;

static pydyn::SnipExpr to_snip(const py::handle &h) {
  py::dict d = py::reinterpret_borrow<py::dict>(h);
  pydyn::SnipExpr e;
  e.kind = d["kind"].cast<std::string>();
  if (d.contains("ival")) e.ival = d["ival"].cast<long long>();
  if (d.contains("sval")) e.sval = d["sval"].cast<std::string>();
  if (d.contains("args"))
    for (auto a : d["args"]) e.args.push_back(to_snip(a));
  return e;
}

PYBIND11_MODULE(_pydyn, m) {
  m.doc() = "pydyn native core (one Dyninst install per process)";
  m.def("build_info", &pydyn::build_info);
  m.def("arch_names", &pydyn::arch_names);

  py::class_<Session, std::shared_ptr<Session>>(m, "Session")
      .def(py::init([](const std::string &path) {
             py::gil_scoped_release nogil;
             return std::make_shared<Session>(path);
           }),
           py::arg("path"))
      .def(py::init([](const std::string &arch, py::bytes data, uint64_t base,
                       const std::vector<std::pair<std::string, uint64_t>> &funcs) {
             std::string raw = data;
             std::vector<uint8_t> v(raw.begin(), raw.end());
             py::gil_scoped_release nogil;
             return std::make_shared<Session>(arch, v, base, funcs);
           }),
           py::arg("arch"), py::arg("data"), py::arg("base"), py::arg("funcs"))
      .def(
          "parse",
          [](Session &s, int threads, bool count_insns) {
            pydyn::ParseOptions o;
            o.threads = threads;
            o.count_insns = count_insns;
            py::gil_scoped_release nogil;
            s.parse(o);
          },
          py::arg("threads") = 1, py::arg("count_insns") = false)
      .def_property_readonly("path", &Session::path)
      .def("timings", &Session::timings)
      .def("meta", &Session::meta)
      .def(
          "write_cfg",
          [](const Session &s, const std::string &out_path) {
            py::gil_scoped_release nogil;
            std::ofstream f(out_path, std::ios::app);
            if (!f) throw std::runtime_error("cannot open " + out_path);
            s.write_cfg(f);
          },
          py::arg("out_path"))
      .def(
          "cfg_jsonl",
          [](const Session &s) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_cfg(o);
            }
            return o.str();
          })
      .def(
          "insns_at",
          [](const Session &s, uint64_t addr, int count, bool ctx) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_insns_at(o, addr, count, ctx);
            }
            return o.str();
          },
          py::arg("addr"), py::arg("count") = 1, py::arg("check_context") = false)
      .def(
          "insns_func",
          [](const Session &s, const std::string &key, bool ctx) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_insns_func(o, key, ctx);
            }
            return o.str();
          },
          py::arg("func"), py::arg("check_context") = false)
      .def(
          "insns_range",
          [](const Session &s, uint64_t start, uint64_t end, bool ctx, const std::string &tag) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_insns_range(o, start, end, ctx, tag);
            }
            return o.str();
          },
          py::arg("start"), py::arg("end"), py::arg("check_context") = false, py::arg("tag") = "")
      .def(
          "syms",
          [](const Session &s, const std::string &what, const std::vector<std::string> &deps, bool sizes) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_syms(o, what, deps, sizes);
            }
            return o.str();
          },
          py::arg("what"), py::arg("deps") = std::vector<std::string>(), py::arg("sizes") = false)
      .def(
          "live",
          [](const Session &s, uint64_t addr, bool after, const std::string &rules, bool why,
             const std::vector<std::string> &regs) {
            pydyn::LiveOptions lo;
            lo.after = after;
            lo.rules = rules;
            lo.why = why;
            lo.regs = regs;
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_live(o, addr, lo);
            }
            return o.str();
          },
          py::arg("addr"), py::arg("after") = false, py::arg("rules") = "master", py::arg("why") = false,
          py::arg("regs") = std::vector<std::string>())
      .def(
          "live_check",
          [](const Session &s, const std::string &func, const std::string &rules, int max_mismatch, bool shared) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_live_check(o, func, rules, max_mismatch, shared);
            }
            return o.str();
          },
          py::arg("func") = "", py::arg("rules") = "master", py::arg("max_mismatch") = 200,
          py::arg("shared") = false)
      .def(
          "ipa_ra",
          [](const Session &s, const std::string &func) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_ipa_ra(o, func);
            }
            return o.str();
          },
          py::arg("func") = "")
      .def(
          "slice",
          [](const Session &s, uint64_t addr, bool forward, const std::string &reg, bool all, bool follow,
             int max_nodes) {
            pydyn::SliceOptions so;
            so.forward = forward;
            so.reg = reg;
            so.all = all;
            so.follow_calls = follow;
            so.max_nodes = max_nodes;
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_slice(o, addr, so);
            }
            return o.str();
          },
          py::arg("addr"), py::arg("forward") = false, py::arg("reg") = "", py::arg("all") = false,
          py::arg("follow_calls") = false, py::arg("max_nodes") = 2000)
      .def(
          "jt",
          [](const Session &s, uint64_t addr, bool all) {
            std::ostringstream o;
            {
              py::gil_scoped_release nogil;
              s.write_jt(o, addr, all);
            }
            return o.str();
          },
          py::arg("addr"), py::arg("all") = false);

  m.def("install_crash_stop", &pydyn::install_crash_stop);
  m.def("tramps", [](const std::string &path, const std::vector<uint64_t> &funcs,
                     const std::vector<std::string> &names) {
    std::ostringstream o;
    {
      py::gil_scoped_release nogil;
      pydyn::write_tramps(o, path, funcs, names);
    }
    return o.str();
  });
#if PYDYN_HAVE_BPATCH
  m.def("rewrite", [](const std::string &in, const std::string &out, const py::list &points,
                      const std::vector<std::string> &libs, bool liveness) {
    std::vector<pydyn::PointSpec> ps;
    for (auto h : points) {
      py::dict d = py::reinterpret_borrow<py::dict>(h);
      pydyn::PointSpec p;
      p.where = d["where"].cast<std::string>();
      p.func = d["func"].cast<std::string>();
      if (d.contains("addr")) p.addr = d["addr"].cast<uint64_t>();
      p.snip = to_snip(d["snip"]);
      ps.push_back(p);
    }
    std::ostringstream o;
    try {
      py::gil_scoped_release nogil;
      pydyn::write_rewrite(o, in, out, ps, libs, liveness);
    } catch (const std::exception &e) {
      pydyn::JsonObj j(o);
      j.s("r", "RWERR").s("error", e.what());
    }
    return o.str();
  }, py::arg("in"), py::arg("out"), py::arg("points"), py::arg("libs"), py::arg("liveness") = true);
#endif
  m.def("abi", [](const std::string &arch) {
    std::ostringstream o;
    pydyn::write_abi(o, arch);
    return o.str();
  });

  m.def(
      "insns_bytes",
      [](const std::string &arch, py::bytes data, uint64_t base, bool ctx) {
        std::string raw = data;
        std::vector<uint8_t> v(raw.begin(), raw.end());
        std::ostringstream o;
        {
          py::gil_scoped_release nogil;
          pydyn::write_insns_bytes(o, arch, v, base, ctx);
        }
        return o.str();
      },
      py::arg("arch"), py::arg("data"), py::arg("base") = 0, py::arg("check_context") = false);
}
