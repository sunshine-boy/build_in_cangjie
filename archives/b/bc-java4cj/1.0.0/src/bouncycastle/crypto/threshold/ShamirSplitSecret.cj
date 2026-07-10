// ShamirSplitSecret.cj — 自动翻译
// 源: org.bouncycastle.crypto.threshold.ShamirSplitSecret
// 模块: bouncycastle::crypto::threshold

use std::io

class ShamirSplitSecret {

    public func getSecretShares(): Array<SecretShare> {
    return secretShares
    }

    public func multiple(mul: Int64): ShamirSplitSecret {
    var ss: Array<Int8>
    for (i in 0..secretShares.size) {
        ss = secretShares[i].getEncoded()
        for (j in 0..ss.size) {
            ss[j] = poly.gfMul(ss[j] & 0xFF, mul)
        }
        secretShares[i] = new ShamirSplitSecretShare(ss, i + 1)
    }
    return this
    }

    public func divide(div: Int64): ShamirSplitSecret {
    var ss: Array<Int8>
    for (i in 0..secretShares.size) {
        ss = secretShares[i].getEncoded()
        for (j in 0..ss.size) {
            ss[j] = poly.gfDiv(ss[j] & 0xFF, div)
        }
        secretShares[i] = new ShamirSplitSecretShare(ss, i + 1)
    }
    return this
    }

    public func getSecret(): Array<Int8> {
    let n: Int64 = secretShares.size
    let r: Array<Int8> = Array<Int8>(n)
    var tmp: Int8
    let products: Array<Int8> = Array<Int8>(n - 1)
    byte[][] splits = new byte[n][secretShares[0].getEncoded().length]
    for (i in 0..n) {
        splits[i] = secretShares[i].getEncoded()
        tmp = 0
        for (j in 0..n) {
            if (j != i)                {
                    products[tmp++] = poly.gfDiv(secretShares[j].r, secretShares[i].r ^ secretShares[j].r) {
            }
        }
        tmp = 1
        var prdI = 0
        while (prdI != products.size) {
            tmp = poly.gfMul(tmp & 0xff, products[prdI] & 0xff)
            prdI++
        }
        r[i] = tmp
    }
    return poly.gfVecMul(r, splits)
    }

}