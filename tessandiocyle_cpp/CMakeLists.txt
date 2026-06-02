cmake_minimum_required(VERSION 3.10)
project(tessandiocyle_cipher VERSION 1.0.0)

set(CMAKE_CXX_STANDARD 17)

add_library(tessandiocyle src/tessandiocyle.cpp)
target_include_directories(tessandiocyle PUBLIC include)

add_executable(test_cipher test/test.cpp)
target_link_libraries(test_cipher tessandiocyle)
