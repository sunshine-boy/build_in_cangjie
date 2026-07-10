// Rounding.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mldsa.Rounding
// 模块: bouncycastle::pqc::crypto::mldsa

class Rounding {

    static public func decompose(a: Int64, gamma2: Int64): Array<Int64> {
    int a1, a0
    a1 = (a + 127) >> 7
    if (gamma2 == (MLDSAEngine.DilithiumQ - 1) / 32)        {
            a1 = (a1 * 1025 + (1 << 21)) {
        >> 22;
            a1 &= 15
    }
    else if (gamma2 == (MLDSAEngine.DilithiumQ - 1) / 88)        {
            a1 = (a1 * 11275 + (1 << 23)) >> 24;
            a1 ^= ((43 - a1) >> 31) & a1;
        }
    else        {
            throw new RuntimeException("Wrong Gamma2!");
        }
    a0 = a - a1 * 2 * gamma2
    a0 -= (((MLDSAEngine.DilithiumQ - 1) / 2 - a0) >> 31) & MLDSAEngine.DilithiumQ
    return [a0, a1]
    }

    static public func makeHint(a0: Int64, a1: Int64, engine: MLDSAEngine): Int64 {
    let g2: Int64 = engine.getDilithiumGamma2(), q = MLDSAEngine.DilithiumQ
    if (a0 <= g2 || a0 > q - g2 || (a0 == q - g2 && a1 == 0)) {
        return 0
    }
    return 1
    }

    static public func useHint(a: Int64, hint: Int64, gamma2: Int64): Int64 {
    int a0, a1
    let intArray: Array<Int64> = decompose(a, gamma2)
    a0 = intArray[0]
    a1 = intArray[1]
    // System.out.printf("a0: %d, a1: %d\n", a0, a1);
    a0, a1);        if (hint == 0)        {
            return a1;
        }
    if (gamma2 == (MLDSAEngine.DilithiumQ - 1) / 32)        {
            if (a0 > 0)
            {
                return (a1 + 1) & 15;
            }
            else
            {
                return (a1 - 1) {
        & 15;
            }
    }
    else if (gamma2 == (MLDSAEngine.DilithiumQ - 1) / 88)        {
            if (a0 > 0)
            {
                return (a1 == 43) ? 0 : a1 + 1;
            }
            else
            {
                return (a1 == 0) ? 43 : a1 - 1;
            }
        }
    else        {
            throw new RuntimeException("Wrong Gamma2!");
        }
    }

}