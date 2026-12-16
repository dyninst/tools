# pydyn builds its native part itself, once per Dyninst install (`bin/pydyn doctor`), into its
# cache. This file only lets you build that part by hand, for development:
#   cmake -S . -B build -DDyninst_DIR=<install>/lib64/cmake/Dyninst \
#         -Dpybind11_DIR=$(python3 -c 'import pybind11; print(pybind11.get_cmake_dir())')
cmake_minimum_required(VERSION 3.18)
project(pydyn LANGUAGES CXX)
add_subdirectory(src)
