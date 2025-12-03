# 设置最低CMake版本
cmake_minimum_required(VERSION 3.10)

# 定义项目名称
project(SM3_Tool C)

# 设置C标准
set(CMAKE_C_STANDARD 17)

# 添加源文件
set(SOURCE_FILES sm3_tool.c)

# 指定生成的可执行文件
add_executable(sm3_tool ${SOURCE_FILES})