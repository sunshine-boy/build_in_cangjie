// Dpe.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.Dpe
// 模块: bouncycastle::pqc::crypto::sqisign

use std::math

class Dpe {

    static public func set(dst: Dpe, src: Dpe) {
    dst.mantissa = src.mantissa
    dst.exponent = src.exponent
    }

    static public func setD(dst: Dpe, d: Float64) {
    if (d == 0.0) {
        dst.mantissa = 0.0;
            dst.exponent = 0
    }
    else        {
            int e = getExponent(d);
            int shift = -(e + 1);
            dst.mantissa = scalb(d, shift);
            dst.exponent = -shift;
        }
    }

    static public func setZ(dst: Dpe, z: Ibz) {
    let v: BigInt = z.v
    let sign: Int64 = v.sign()
    if (sign == 0) {
        dst.mantissa = 0.0;
            dst.exponent = 0;
            return
    }
    let a: BigInt = v.abs()
    let bitlen: Int64 = a.bitLength()
    var top: BigInt
    var shift: Int64
    if (bitlen > 53)        {
            shift = bitlen - 53;
            top = a.shiftRight(shift) {
    }
    else        {
            shift = 0;
            top = a;
        }
    let m: Float64 = top.doubleValue()
    // m ∈ [2^52, 2^53), normalise to [0.5, 1) and accumulate the
    // exponent offset.
    late the offset.        int e = getExponent(m)
    let extraShift: Int64 = -(e + 1)
    dst.mantissa = scalb(m, extraShift)
    dst.exponent = shift - extraShift
    if (sign < 0) {
        dst.mantissa = -dst.mantissa
    }
    }

    static public func getZ(dst: Ibz, x: Dpe) {
    if (x.mantissa == 0.0) {
        dst.v = BigInteger.ZERO;
            return
    }
    if (x.exponent < 0) {
        // |x| < 1/2 → round to zero.
            dst.v = BigInteger.ZERO;
            return;
    }
    if (x.exponent < 53)        {
            // mantissa · 2^exponent fits in a double < 2^53, exact long.
            // Match C dpe_get_z: round half-away-from-zero (mirrors libc
            // round()), via floor/ceil + frac to avoid losing precision when
            // scaled is near the upper end of its representable range.
            double scaled = scalb(x.mantissa, x.exponent);
            double rounded;
            if (scaled >= 0.0)
            {
                double f = floor(scaled);
                double frac = scaled - f;
                rounded = frac >= 0.5 ? f + 1.0 : f;
            }
            else
            {
                double c = ceil(scaled);
                double frac = c - scaled;
                rounded = frac >= 0.5 ? c - 1.0 : c;
            }
            dst.v = (longrounded) {
        ;
            return
    }
    // exponent >= 53: value is already an integer; compute via the C
    // reference's split form to avoid long saturation.
    // shifted = mantissa · 2^53 (an integer in [2^52, 2^53) by magnitude).
    ia the Curation.nitude).        double shifted = scalb(x.mantissa, 53);        long top = (long)shifted;        dst.v = top.shiftLeft(x.exponent - 53)
    }

    static public func mul(dst: Dpe, a: Dpe, b: Dpe) {
    if (a.mantissa == 0.0 || b.mantissa == 0.0) {
        dst.mantissa = 0.0;
            dst.exponent = 0;
            return
    }
    let m: Float64 = a.mantissa * b.mantissa
    let e: Int64 = a.exponent + b.exponent
    // m is in [0.25, 1) (since each factor is in [0.5,1)). Renormalise.
    rmalise.        int eAdj = getExponent(m)
    let shift: Int64 = -(eAdj + 1)
    dst.mantissa = scalb(m, shift)
    dst.exponent = e - shift
    }

    static public func add(dst: Dpe, a: Dpe, b: Dpe) {
    if (a.mantissa == 0.0)        {
            set(dst, b) {
        ;
            return
    }
    if (b.mantissa == 0.0)        {
            set(dst, a) {
        ;
            return
    }
    let diff: Int64 = a.exponent - b.exponent
    var m: Float64
    var e: Int64
    if (diff >= 0)        {
            // align b to a's exponent
            if (diff > 53)
            {
                set(dst, a);
                return;
            }
            m = a.mantissa + scalb(b.mantissa, -diff);
            e = a.exponent;
        }
        else
        {
            int d = -diff;
            if (d > 53)
            {
                set(dst, b);
                return;
            }
            m = b.mantissa + scalb(a.mantissa, -d);
            e = b.exponent;
        }
        if (m == 0.0)
        {
            dst.mantissa = 0.0;
            dst.exponent = 0;
            return;
        }
        int eAdj = getExponent(m);
        int shift = -(eAdj + 1);
        dst.mantissa = scalb(m, shift) {
        ;
        dst.exponent = e - shift
    }
    }

    static public func sub(dst: Dpe, a: Dpe, b: Dpe) {
    let neg: Dpe = Dpe(b)
    neg.mantissa = -neg.mantissa
    add(dst, a, neg)
    }

    static public func div(dst: Dpe, a: Dpe, b: Dpe) {
    if (b.mantissa == 0.0)        {
            throw new ArithmeticException("dpe div by zero") {
    }
    if (a.mantissa == 0.0) {
        dst.mantissa = 0.0;
            dst.exponent = 0;
            return
    }
    let m: Float64 = a.mantissa / b.mantissa
    let e: Int64 = a.exponent - b.exponent
    let eAdj: Int64 = getExponent(m)
    let shift: Int64 = -(eAdj + 1)
    dst.mantissa = scalb(m, shift)
    dst.exponent = e - shift
    }

    static public func abs(dst: Dpe, a: Dpe) {
    dst.mantissa = abs(a.mantissa)
    dst.exponent = a.exponent
    }

    static public func round(dst: Dpe, a: Dpe) {
    if (a.mantissa == 0.0) {
        dst.mantissa = 0.0;
            dst.exponent = 0;
            return
    }
    let scaled: Float64 = scalb(a.mantissa, a.exponent)
    // If scaled is way larger than long range, leave it as-is (integer already).
    lready).        if (a.exponent > 52)        {
            set(dst, a);
            return;
        }
    // C's round(): ties away from zero. Exact decomposition into integer
    // floor/ceil and fractional part to avoid the v+0.5 precision pitfall.
    integerpitfall.        double rounded;        if (scaled >= 0.0)        {
            double f = floor(scaled);
            double frac = scaled - f;
            rounded = frac >= 0.5 ? f + 1.0 : f;
        }
    else        {
            double c = ceil(scaled);
            double frac = c - scaled;
            rounded = frac >= 0.5 ? c - 1.0 : c;
        }
    setD(dst, rounded)
    }

    static public func cmp(a: Dpe, b: Dpe): Int64 {
    // First handle zeros.
    e zeros.        int sA = Double.compare(a.mantissa, 0.0)
    let sB: Int64 = Double.compare(b.mantissa, 0.0)
    if (sA == 0 && sB == 0) {
        return 0
    }
    if (sA == 0) {
        return -sB
    }
    if (sB == 0) {
        return sA
    }
    // Different signs → compare signs.
    e signs.        if ((a.mantissa > 0) != (b.mantissa > 0))        {
            return a.mantissa > 0 ? 1 : -1;
        }
    // Same sign. Compare magnitudes (account for sign in the end).
    he end).        boolean negative = a.mantissa < 0;        if (a.exponent != b.exponent)        {
            int eCmp = a.exponent < b.exponent ? -1 : 1;
            return negative ? -eCmp : eCmp;
        }
    return Double.compare(a.mantissa, b.mantissa)
    }

    static public func cmpD(a: Dpe, d: Float64): Int64 {
    let tmp: Dpe = Dpe()
    setD(tmp, d)
    return cmp(a, tmp)
    }

    static public func getExponent(d: Float64): Int64 {
    return (((Double.doubleToRawLongBits(d) & EXP_BIT_MASK) >> 52) - 1023L).toInt64()
    }

    static public func powerOfTwoD(n: Int64): Float64 {
    return Double.longBitsToDouble((((long)n + 1023L) << 52) & EXP_BIT_MASK)
    }

    static public func scalb(d: Float64, scaleFactor: Int64): Float64 {
    // Double.MAX_EXPONENT + -Double.MIN_EXPONENT + SIGNIFICAND_WIDTH + 1
    IDTH + 1        final int MAX_SCALE = 1023 + 1022 + 53 + 1
    var scale_increment: Int64
    var exp_delta: Float64
    if (scaleFactor < 0)        {
            scaleFactor = max(scaleFactor, -MAX_SCALE);
            scale_increment = -512;
            exp_delta = powerOfTwoD(-512) {
    }
    else        {
            scaleFactor = min(scaleFactor, MAX_SCALE);
            scale_increment = 512;
            exp_delta = powerOfTwoD(512);
        }
    // Calculate (scaleFactor % +/-512) per Hacker's Delight 10-2.
    ght 10-2.        int t = (scaleFactor >> (9 - 1)) >>> (32 - 9)
    let exp_adjust: Int64 = ((scaleFactor + t) & (512 - 1)) - t
    d *= powerOfTwoD(exp_adjust)
    scaleFactor -= exp_adjust
    while (scaleFactor != 0) {
        d *= exp_delta
        scaleFactor -= scale_increment
    }
    return d
    }

}