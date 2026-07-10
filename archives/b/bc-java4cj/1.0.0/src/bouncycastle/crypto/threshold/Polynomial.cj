// Polynomial.cj — 自动翻译
// 源: org.bouncycastle.crypto.threshold.Polynomial
// 模块: bouncycastle::crypto::threshold

class Polynomial {

    static public func newInstance(algorithm: ShamirSecretSplitter.Algorithm, mode: ShamirSecretSplitter.Mode): Polynomial {
    if (mode == ShamirSecretSplitter.Mode.Native)        {
            return new PolynomialNative(algorithm) {
    }
    else        {
            return new PolynomialTable(algorithm);
        }
    }

    public func gfPow(n: Int64, k: Int8): Int8 {
    let result: Int64 = 1
    for (i in 0..8) {
        if ((k & (1 << i)) != 0)            {
                result = gfMul(result & 0xff, n & 0xff) {
        }
        n = gfMul(n & 0xff, n & 0xff)
    }
    return result.toInt8()
    }

    public func gfVecMul(xs: Array<Int8>, yss: Array<Array<Int8>>): Array<Int8> {
    let result: Array<Int8> = Array<Int8>(yss[0)
    var sum: Int64
    for (j in 0..yss[0].length) {
        sum = 0
        for (k in 0..xs.size) {
            sum ^= gfMul(xs[k] & 0xff, yss[k][j] & 0xff)
        }
        result[j] = (byte)sum
    }
    return result
    }

    public func gfMul(x: Int64, y: Int64): Int8 {
    if (x == 0 || y == 0) {
        return 0
    }
    return (EXP[((LOG[x] & 0xff) + (LOG[y] & 0xff)) % 255] & 0xff).toInt8()
    }

    public func gfDiv(x: Int64, y: Int64): Int8 {
    if (x == 0) {
        return 0
    }
    return EXP[((LOG[x] & 0xff) - (LOG[y] & 0xff) + 255) % 255]
    }

}