# dashu4cj 接口说明

统一 package dashu4cj

## 基础类型 (base.cj)

### enum Sign
- `Positive` / `Negative` / `Zero`
- `func negate(): Sign` — 取反
- `func mul(other: Sign): Sign` — 符号乘法

### 转换工具
- `digitsToStr(digits: ArrayList<UInt64>, sign: Sign): String` — 内部表示→十进制字符串
- `strToDigits(s: String): ArrayList<UInt64>` — 十进制字符串→内部表示

## 无符号大整数 (int.cj)

### class UBig
- `static func zero(): UBig`
- `static func fromU64(v: UInt64): UBig`
- `static func fromStr(s: String): UBig`
- `func add(rhs: UBig): UBig`
- `func sub(rhs: UBig): UBig`
- `func mul(rhs: UBig): UBig`
- `func divMod(rhs: UBig): (UBig, UBig)`
- `func pow(exp: UInt64): UBig`
- `func compareTo(rhs: UBig): Int64`
- `func toStr(): String`
- `func toU64(): UInt64`

## 有符号大整数 (int.cj)

### class IBig
- `static func zero(): IBig`
- `static func fromI64(v: Int64): IBig`
- `static func fromStr(s: String): IBig`
- `func negate(): IBig`
- `func abs(): IBig`
- `func add(rhs: IBig): IBig`
- `func sub(rhs: IBig): IBig`
- `func mul(rhs: IBig): IBig`
- `func divMod(rhs: IBig): (IBig, IBig)`
- `func pow(exp: UInt64): IBig`
- `func compareTo(rhs: IBig): Int64`
- `func toStr(): String`
- `func toI64(): Int64`

## 浮点数 (float.cj)

### class FBig
- `static func zero()/one(): FBig`
- `static func fromI64(v: Int64): FBig`
- `static func fromIBig(v: IBig): FBig`
- `static func fromF64(v: Float64): FBig`
- `func add/sub/mul(rhs: FBig): FBig`
- `func compareTo(rhs: FBig): Int64`
- `func toStr(): String`
- `func toF64(): Float64`

## 有理数 (ratio.cj)

### class RBig
- `static func zero(): RBig`
- `static func fromI64(v: Int64): RBig`
- `static func fromFrac(num: IBig, den: IBig): RBig`
- `func add/sub/mul/div(rhs: RBig): RBig`
- `func negate(): RBig`
- `func compareTo(rhs: RBig): Int64`
- `func toStr(): String`

## 便捷宏 (macros.cj)

- `ubig(s: String): UBig` — 字符串→UBig
- `ibig(s: String): IBig` — 字符串→IBig
- `i64(v: Int64): IBig` — 整数→IBig
- `f64(v: Float64): FBig` — 浮点数→FBig
- `frac(num: IBig, den: IBig): RBig` — 分子分母→RBig
