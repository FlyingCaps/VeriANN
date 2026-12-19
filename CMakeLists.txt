cmake_minimum_required(VERSION 3.25)
project(VeriANN LANGUAGES C CXX)

include(FetchContent)
find_package(OpenMP REQUIRED)
set(EMP_TOOL_BUILD_TESTS OFF)
set(EMP_OT_BUILD_TESTS OFF)
FetchContent_Declare(emp-tool
  GIT_REPOSITORY https://github.com/emp-toolkit/emp-tool.git
  GIT_TAG 2ea73a31c54091bd15979ff884e24fa77c3f9673
  OVERRIDE_FIND_PACKAGE)
FetchContent_Declare(emp-ot
  GIT_REPOSITORY https://github.com/emp-toolkit/emp-ot.git
  GIT_TAG 840413176e1ab240c986586c651f4c14e1480404)
FetchContent_Declare(sh2pc
  GIT_REPOSITORY https://github.com/emp-toolkit/emp-sh2pc.git
  GIT_TAG c2ff11e724054971800ebcdb09c18fde0f26aeea
  SOURCE_SUBDIR headers-only)
FetchContent_Declare(dpf
  GIT_REPOSITORY https://github.com/dkales/dpf-cpp.git
  GIT_TAG 14bafa285845d5c4e5ab28b030283258aad67e48
  SOURCE_SUBDIR headers-only)
FetchContent_MakeAvailable(emp-tool emp-ot sh2pc dpf)

set(VERIANN_TABLES 2 CACHE STRING "LSH tables")
set(VERIANN_PROBES 1 CACHE STRING "Probes per table")
set(VERIANN_BUCKET_SIZE 4 CACHE STRING "Identifiers per bucket")
set(VERIANN_DEPTH 10 CACHE STRING "Log2 of rows per table")
set(VERIANN_K 2 CACHE STRING "Output length")

add_library(dpf_wrapper STATIC src/dpf_wrapper.cpp)
set_target_properties(dpf_wrapper PROPERTIES CXX_STANDARD 14 CXX_STANDARD_REQUIRED YES)
target_include_directories(dpf_wrapper PRIVATE "${dpf_SOURCE_DIR}")
target_compile_options(dpf_wrapper PRIVATE -maes -msse4.1 -mavx2 -mpclmul -Wno-ignored-attributes)

foreach(driver IN ITEMS veriann_pir_ag2pc veriann_compiled veriann_sh2pc census hashcost bridge_demo bridge_cost)
  add_executable(${driver} src/${driver}.cpp)
  target_compile_features(${driver} PRIVATE cxx_std_20)
  target_include_directories(${driver} PRIVATE support "${sh2pc_SOURCE_DIR}")
  target_compile_definitions(${driver} PRIVATE AUTH_MERKLE=1 MERKLE_LOWMC=1
    CFG_L=${VERIANN_TABLES} CFG_P=${VERIANN_PROBES} CFG_S=${VERIANN_BUCKET_SIZE}
    CFG_D=${VERIANN_DEPTH} CFG_K=${VERIANN_K})
  target_link_libraries(${driver} PRIVATE emp-ot::emp-ot OpenMP::OpenMP_CXX)
endforeach()
target_link_libraries(veriann_pir_ag2pc PRIVATE dpf_wrapper)
