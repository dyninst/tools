# pydyn native parts, built once per (host, Dyninst install identity) by pydyn's
# build cache (DESIGN.md §9.4). Never writes into the Dyninst install.
cmake_minimum_required(VERSION 3.16)
project(pydyn_native LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

set(PYDYN_IDENTITY_ID "unknown" CACHE STRING "install identity id (set by the pydyn cache)")
set(PYDYN_EXTRA_RPATH "" CACHE STRING "extra runtime library dirs (LIBDIRS from settings.env_script)")

find_package(Dyninst 13.0 REQUIRED COMPONENTS common instructionAPI symtabAPI parseAPI)
# BPatch is optional: only `syms entry` uses it (image::findMain on stripped binaries).
set(PYDYN_HAVE_BPATCH 0)
if(TARGET Dyninst::dyninstAPI)
  set(PYDYN_HAVE_BPATCH 1)
endif()
find_package(OpenMP REQUIRED COMPONENTS CXX)
find_package(Python 3.8 REQUIRED COMPONENTS Interpreter Development.Module)
find_package(pybind11 CONFIG REQUIRED)

get_target_property(_pa_loc Dyninst::parseAPI LOCATION)
get_filename_component(PYDYN_INSTALL_LIB64 "${_pa_loc}" DIRECTORY)
get_filename_component(PYDYN_INSTALL_LIB64 "${PYDYN_INSTALL_LIB64}" REALPATH)

# ---- per-install feature probes (DESIGN.md §9.3) ----
include(CheckCXXSourceCompiles)
set(CMAKE_REQUIRED_LIBRARIES Dyninst::parseAPI)
set(CMAKE_REQUIRED_QUIET ON)
check_cxx_source_compiles([=[
#include <CFG.h>
int main() { Dyninst::ParseAPI::Edge *e = nullptr; return e->isConditional() + e->isIndirect() + e->isTailCall(); }
]=] PYDYN_PROBE_EDGE_FLAGS)
check_cxx_source_compiles([=[
#include <CFG.h>
int main() {
  Dyninst::ParseAPI::Edge *e = nullptr;
  return static_cast<int>(Dyninst::ParseAPI::SYS_CALL) + e->isCall() + e->isSyscall() + e->isReturn() +
         e->isBranch() + e->isFallthrough() + e->isCallFallthrough() + e->isCatch();
}
]=] PYDYN_PROBE_EDGE_KIND_V2)
unset(CMAKE_REQUIRED_LIBRARIES)

set(PYDYN_HAVE_EDGE_FLAGS 0)
set(PYDYN_HAVE_EDGE_KIND_V2 0)
if(PYDYN_PROBE_EDGE_FLAGS)
  set(PYDYN_HAVE_EDGE_FLAGS 1)
endif()
if(PYDYN_PROBE_EDGE_KIND_V2)
  set(PYDYN_HAVE_EDGE_KIND_V2 1)
endif()
set(PYDYN_HAVE_LIVENESS_SET 0)
if(EXISTS "${DYNINST_INCLUDE_DIR}/registers/LivenessSet.h" OR EXISTS "${DYNINST_INCLUDE_DIR}/LivenessSet.h")
  set(PYDYN_HAVE_LIVENESS_SET 1)
endif()
set(PYDYN_HAVE_ZYDIS 0)
if(TARGET Dyninst::Zydis OR TARGET Dyninst::zydis)
  set(PYDYN_HAVE_ZYDIS 1)
endif()
# RISC-V decoding needs Capstone (InstructionDecoderImpl asserts otherwise); the exported
# targets mention it only when the install was configured with DYNINST_ENABLE_CAPSTONE=ON.
set(PYDYN_HAVE_CAPSTONE 0)
file(GLOB _dyn_targets "${Dyninst_DIR}/DyninstTargets*.cmake")
foreach(_f ${_dyn_targets})
  file(READ "${_f}" _txt)
  string(TOLOWER "${_txt}" _txt)
  if(_txt MATCHES "capstone")
    set(PYDYN_HAVE_CAPSTONE 1)
  endif()
endforeach()
set(PYDYN_CXX_ID "${CMAKE_CXX_COMPILER_ID}-${CMAKE_CXX_COMPILER_VERSION}")

configure_file(features.h.in ${CMAKE_CURRENT_BINARY_DIR}/gen/pydyn_features.h @ONLY)
configure_file(features.json.in ${CMAKE_BINARY_DIR}/features.json @ONLY)

# ---- core ----
set(_core_src core/core.cpp core/insn.cpp core/syms.cpp core/crash.cpp core/dataflow.cpp core/tramps.cpp)
if(PYDYN_HAVE_BPATCH)
  list(APPEND _core_src core/syms_bpatch.cpp core/rewrite.cpp)
endif()
add_library(pydyn_core STATIC ${_core_src})
target_include_directories(pydyn_core PUBLIC core PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/gen)
target_link_libraries(pydyn_core PUBLIC Dyninst::parseAPI Dyninst::symtabAPI Dyninst::instructionAPI
                                        Dyninst::common OpenMP::OpenMP_CXX)
if(PYDYN_HAVE_BPATCH)
  target_link_libraries(pydyn_core PUBLIC Dyninst::dyninstAPI)
endif()
target_compile_options(pydyn_core PRIVATE -Wall -Wextra -Wno-unused-parameter)

# Runtime search path: the install's lib64, the dep dirs and the compiler's own
# runtime (libstdc++/libgomp), so the module never picks the system libstdc++.
execute_process(COMMAND ${CMAKE_CXX_COMPILER} -print-file-name=libstdc++.so
                OUTPUT_VARIABLE _stdcxx OUTPUT_STRIP_TRAILING_WHITESPACE)
get_filename_component(_cxxrt "${_stdcxx}" DIRECTORY)
get_filename_component(_cxxrt "${_cxxrt}" REALPATH)
string(REPLACE ":" ";" _extra "${PYDYN_EXTRA_RPATH}")
set(PYDYN_RPATH "${PYDYN_INSTALL_LIB64};${_cxxrt};${_extra}")

pybind11_add_module(_pydyn bind/_pydyn.cpp)
target_link_libraries(_pydyn PRIVATE pydyn_core)
target_include_directories(_pydyn PRIVATE ${CMAKE_CURRENT_BINARY_DIR}/gen)
set_target_properties(_pydyn PROPERTIES BUILD_RPATH "${PYDYN_RPATH}" LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/python)

add_executable(pydyn-probe probe/main.cpp)
target_link_libraries(pydyn-probe PRIVATE pydyn_core)
set_target_properties(pydyn-probe PROPERTIES BUILD_RPATH "${PYDYN_RPATH}" RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

message(STATUS "pydyn: install lib64 = ${PYDYN_INSTALL_LIB64}")
message(STATUS "pydyn: features edge_flags=${PYDYN_HAVE_EDGE_FLAGS} edge_kind_v2=${PYDYN_HAVE_EDGE_KIND_V2} liveness_set=${PYDYN_HAVE_LIVENESS_SET} zydis=${PYDYN_HAVE_ZYDIS} capstone=${PYDYN_HAVE_CAPSTONE} bpatch=${PYDYN_HAVE_BPATCH}")
