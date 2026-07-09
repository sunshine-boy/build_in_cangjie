# dashu4cj 接口说明
版本 0.4.4

统一 package `dashu4cj`

## src/base.cj

### enum Sign

- `Positive`
- `==(rhs: Sign): Bool`
- `!=(rhs: Sign): Bool { return !(this == rhs) }`
- `negate(): Sign`
- `mul(other: Sign): Sign`

- `digitsToStr(digits: ArrayList<Int64>, sgn: Sign): String`
- `strToDigits(s: String): ArrayList<Int64>`

## src/float.cj

### class FBig

- `zero(): FBig`
- `one(): FBig`
- `fromI64(v: Int64): FBig`
- `fromIBig(v: IBig): FBig`
- `fromF64(v: Float64): FBig`
- `compareTo(rhs: FBig): Int64`
- `add(rhs: FBig): FBig`
- `sub(rhs: FBig): FBig`
- `mul(rhs: FBig): FBig`
- `toStr(): String`
- `toF64(): Float64`

## src/int.cj

### class UBig

- `zero(): UBig { return UBig(ArrayList<Int64>()) }`
- `fromI64(v: Int64): UBig`
- `fromStr(s: String): UBig`
- `compareTo(rhs: UBig): Int64`
- `equals(rhs: UBig): Bool { return compareTo(rhs) == 0 }`
- `add(rhs: UBig): UBig`
- `sub(rhs: UBig): UBig`
- `mul(rhs: UBig): UBig`
- `divMod(rhs: UBig): (UBig, UBig)`
- `pow(exp: Int64): UBig`
- `toStr(): String { return digitsToStr(digits, Sign.Positive) }`
- `toI64(): Int64 { return if (digits.size == 0) { 0 } else { get(0) } }`

### class IBig

- `zero(): IBig { return IBig(Sign.Zero, UBig.zero()) }`
- `fromI64(v: Int64): IBig`
- `fromStr(s: String): IBig`
- `negate(): IBig { return IBig(sign.negate(), magnitude) }`
- `abs(): IBig { return IBig(Sign.Positive, magnitude) }`
- `compareTo(rhs: IBig): Int64`
- `equals(rhs: IBig): Bool { return sign == rhs.sign && magnitude.equals(rhs.magnitude) }`
- `add(rhs: IBig): IBig`
- `sub(rhs: IBig): IBig { return add(rhs.negate()) }`
- `mul(rhs: IBig): IBig`
- `divMod(rhs: IBig): (IBig, IBig)`
- `pow(exp: Int64): IBig`
- `toStr(): String`
- `toI64(): Int64`

## src/macros.cj

### 函数

- `ubig(s: String): UBig`
- `ibig(s: String): IBig`
- `i64(v: Int64): IBig`
- `f64(v: Float64): FBig`
- `frac(num: IBig, den: IBig): RBig`

## src/ratio.cj

### class RBig

- `zero(): RBig`
- `fromI64(v: Int64): RBig`
- `fromFrac(num: IBig, den: IBig): RBig`
- `compareTo(rhs: RBig): Int64`
- `add(rhs: RBig): RBig`
- `sub(rhs: RBig): RBig`
- `mul(rhs: RBig): RBig`
- `div(rhs: RBig): RBig`
- `negate(): RBig`
- `toStr(): String`
