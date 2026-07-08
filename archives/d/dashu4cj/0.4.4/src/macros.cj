// dashu4cj-macros: 便捷大数构造宏
// 上游对应: dashu-macros (Rust) — proc macros 创建大数字面量
// 移植说明: 仓颉无 proc macro, 提供便捷函数替代

package dashu4cj

// ─── 大数字面量便捷构造 ──────────────────────────────────

// 从十进制字符串创建 UBig (编译期友好)
public func ubig(s: String): UBig {
    return UBig.fromStr(s)
}

// 从十进制字符串创建 IBig
public func ibig(s: String): IBig {
    return IBig.fromStr(s)
}

// 从整数创建 IBig
public func i64(v: Int64): IBig {
    return IBig.fromI64(v)
}

// 从整数创建 FBig
public func f64(v: Float64): FBig {
    return FBig.fromF64(v)
}

// 从分子分母创建 RBig
public func frac(num: IBig, den: IBig): RBig {
    return RBig.fromFrac(num, den)
}
