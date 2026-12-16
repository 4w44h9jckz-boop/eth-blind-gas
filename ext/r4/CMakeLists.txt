cmake_minimum_required(VERSION 3.12)
set(CMAKE_CXX_STANDARD 20)
project(r4)
add_executable(r4 r4.cpp)
# The same libOTe components as Pool's own CMakeLists.txt at 80e2e39.
find_package(libOTe 2.2.0 REQUIRED
    COMPONENTS std_20 Release boost sodium sse avx no_asan no_pic mr_kyber iknp kkrt)
target_link_libraries(r4 oc::libOTe)
