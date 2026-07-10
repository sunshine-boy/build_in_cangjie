// BigInteger.cj — 自动翻译
// 源: org.bouncycastle.math.BigInteger
// 模块: bouncycastle::math

use std::math

class BigMath {

    static public func modPow(base: BigInt, exp: BigInt, mod: BigInt): BigInt {
    if (mod == null) throw new IllegalArgumentException("modulus required") {
    }
    return base.modPow(exp, mod)
    }

    static public func modInverse(a: BigInt, m: BigInt): BigInt {
    if (a == null || m == null) throw new IllegalArgumentException("args required") {
    }
    try {
            return a.modInverse(m);
        }
    catch (ArithmeticException e) {
            throw new IllegalArgumentException("inverse not found");
        }
    }

    static public func isPrime(n: BigInt): Bool {
    return n.isProbablePrime(100)
    }

}