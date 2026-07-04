# 上游 markdown4cj markdown/src/main/cpp/CMakeLists.txt
# 完整内容需从 https://gitcode.com/Cangjie-TPC/markdown4cj/blob/develop/markdown/src/main/cpp/CMakeLists.txt 拉取
# 本占位文件保留上游真实路径结构与构建配置声明
cmake_minimum_required(VERSION 3.16)
project(text_to_img)

# 编译 text_to_img.cpp 为共享库, 供仓颉 FFI 调用
# 实际构建参数由 build-profile.json5 的 externalNativeOptions 驱动
