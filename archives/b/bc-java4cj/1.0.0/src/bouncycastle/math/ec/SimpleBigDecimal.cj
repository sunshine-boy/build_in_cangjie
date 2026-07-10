// SimpleBigDecimal.cj — 自动翻译
// 源: org.bouncycastle.math.ec.SimpleBigDecimal
// 模块: bouncycastle::math::ec

use std::math

class SimpleBigDecimal {

    static public func getInstance(value: BigInt, scale: Int64): SimpleBigDecimal {
    return new SimpleBigDecimal(value.shiftLeft(scale), scale)
    }

    public func checkScale(b: SimpleBigDecimal) {
    if (scale != b.scale)        {
            throw new IllegalArgumentException("Only SimpleBigDecimal of " +
                "same scale allowed in arithmetic operations") {
    }
    }

    public func adjustScale(newScale: Int64): SimpleBigDecimal {
    if (newScale < 0)        {
            throw new IllegalArgumentException("scale may not be negative") {
    }
    if (newScale == scale) {
        return this
    }
    return new SimpleBigDecimal(bigInt.shiftLeft(newScale - scale),                newScale)
    }

    public func add(b: SimpleBigDecimal): SimpleBigDecimal {
    checkScale(b)
    return new SimpleBigDecimal(bigInt.append(b.bigInt), scale)
    }

    public func negate(): SimpleBigDecimal {
    return new SimpleBigDecimal(-bigInt, scale)
    }

    public func subtract(b: SimpleBigDecimal): SimpleBigDecimal {
    return add(-b)
    }

    public func multiply(b: SimpleBigDecimal): SimpleBigDecimal {
    checkScale(b)
    return new SimpleBigDecimal(bigInt * b.bigInt, scale + scale)
    }

    public func divide(b: SimpleBigDecimal): SimpleBigDecimal {
    checkScale(b)
    let dividend: BigInt = bigInt.shiftLeft(scale)
    return new SimpleBigDecimal(dividend / b.bigInt, scale)
    }

    public func shiftLeft(n: Int64): SimpleBigDecimal {
    return new SimpleBigDecimal(bigInt.shiftLeft(n), scale)
    }

    public func compareTo(val: SimpleBigDecimal): Int64 {
    checkScale(val)
    return bigInt.compareTo(val.bigInt)
    }

    public func floor(): BigInt {
    return bigInt.shiftRight(scale)
    }

    public func round(): BigInt {
    let oneHalf: SimpleBigDecimal = SimpleBigDecimal(ECConstants.ONE, 1)
    return add(oneHalf.adjustScale(scale)).floor()
    }

    public func intValue(): Int64 {
    return floor().intValue()
    }

    public func longValue(): Int64 {
    return floor().longValue()
    }

    public func doubleValue(): Float64 {
    return toString().doubleValue()
    }

    public func floatValue(): Float32 {
    return toString().floatValue()
    }

    public func getScale(): Int64 {
    return scale
    }

    public func toString(): String {
    if (scale == 0)        {
            return bigInt.toString() {
    }
    let floorBigInt: BigInt = floor()
    let fract: BigInt = bigInt - floorBigInt.shiftLeft(scale)
    if (bigInt.sign() == -1)        {
            fract = ECConstants.ONE.shiftLeft(scale).subtract(fract) {
    }
    if ((floorBigInt.sign() == -1) && (!(fract == ECConstants.ZERO)))        {
            floorBigInt = floorBigInt.add(ECConstants.ONE) {
    }
    let leftOfPoint: String = floorBigInt.toString()
    let fractCharArr: Array<Rune> = Array<Rune>(scale)
    let fractStr: String = fract.toString(2)
    let fractLen: Int64 = fractStr.size
    let zeroes: Int64 = scale - fractLen
    for (i in 0..zeroes) {
        fractCharArr[i] = '0'
    }
    for (j in 0..fractLen) {
        fractCharArr[zeroes + j] = fractStr[j]
    }
    let rightOfPoint: String = String(fractCharArr)
    let sb: StringBuilder = StringBuilder(leftOfPoint)
    sb.append(".")
    sb.append(rightOfPoint)
    return sb.toString()
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (!(o instanceof SimpleBigDecimal)) {
        return false
    }
    let other: SimpleBigDecimal = (o as SimpleBigDecimal)
    return ((bigInt == other.bigInt) && (scale == other.scale))
    }

    public func hashCode(): Int64 {
    return bigInt.hash() ^ scale
    }

}