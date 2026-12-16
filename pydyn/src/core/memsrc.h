// In-memory CodeSource over hand-encoded bytes (DESIGN.md §7.8), the same pattern as the
// #2641 branch's tests/unit/parseAPI/memory_code_source.h, built only on public interfaces.
#pragma once
#include <CodeSource.h>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace pydyn {

class MemRegion : public Dyninst::ParseAPI::CodeRegion {
  Dyninst::Address base_;
  std::vector<uint8_t> bytes_;
  Dyninst::Architecture arch_;

public:
  MemRegion(Dyninst::Address base, std::vector<uint8_t> bytes, Dyninst::Architecture arch)
      : base_(base), bytes_(std::move(bytes)), arch_(arch) {}
  bool isValidAddress(const Dyninst::Address a) const override { return a >= base_ && a < base_ + bytes_.size(); }
  void *getPtrToInstruction(const Dyninst::Address a) const override {
    return isValidAddress(a) ? const_cast<uint8_t *>(bytes_.data() + (a - base_)) : nullptr;
  }
  void *getPtrToData(const Dyninst::Address a) const override { return getPtrToInstruction(a); }
  unsigned int getAddressWidth() const override {
    return arch_ == Dyninst::Arch_x86 ? 4 : 8;
  }
  bool isCode(const Dyninst::Address a) const override { return isValidAddress(a); }
  bool isData(const Dyninst::Address) const override { return false; }
  bool isReadOnly(const Dyninst::Address) const override { return true; }
  Dyninst::Address offset() const override { return base_; }
  Dyninst::Address length() const override { return bytes_.size(); }
  Dyninst::Architecture getArch() const override { return arch_; }
  Dyninst::Address low() const override { return base_; }
  Dyninst::Address high() const override { return base_ + bytes_.size(); }
};

class MemSource : public Dyninst::ParseAPI::CodeSource {
  MemRegion *region_;

public:
  MemSource(Dyninst::Architecture arch, std::vector<uint8_t> bytes, Dyninst::Address base,
            const std::vector<std::pair<std::string, Dyninst::Address>> &funcs) {
    region_ = new MemRegion(base, std::move(bytes), arch);
    addRegion(region_);  // ~CodeSource deletes it
    for (auto &f : funcs) _hints.push_back(Dyninst::ParseAPI::Hint(f.second, 0, region_, f.first));
  }
  MemRegion *region() const { return region_; }
  bool isValidAddress(const Dyninst::Address a) const override { return region_->isValidAddress(a); }
  void *getPtrToInstruction(const Dyninst::Address a) const override { return region_->getPtrToInstruction(a); }
  void *getPtrToData(const Dyninst::Address a) const override { return region_->getPtrToData(a); }
  unsigned int getAddressWidth() const override { return region_->getAddressWidth(); }
  bool isCode(const Dyninst::Address a) const override { return region_->isCode(a); }
  bool isData(const Dyninst::Address a) const override { return region_->isData(a); }
  bool isReadOnly(const Dyninst::Address a) const override { return region_->isReadOnly(a); }
  Dyninst::Address offset() const override { return region_->offset(); }
  Dyninst::Address length() const override { return region_->length(); }
  Dyninst::Architecture getArch() const override { return region_->getArch(); }
};

}  // namespace pydyn
