// myffi4cj - FFI 绑定入口
// 参考 SKILL.md: FFI 项目需注意 C 编译器(CC/CXX) 配置 + 跨平台符号
package myffi4cj

// 原生函数声明 (示例)
// @C
// foreign func myffi_init(): Int64

public func version(): String {
    return "myffi4cj 0.1.0"
}
