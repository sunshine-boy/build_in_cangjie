// ShamirSecretSplitter.cj — 自动翻译
// 源: org.bouncycastle.crypto.threshold.ShamirSecretSplitter
// 模块: bouncycastle::crypto::threshold

use bouncycastle::util::Arrays
use std::io
use std::security

class ShamirSecretSplitter {

    public func split(m: Int64, n: Int64): SplitSecret {
    byte[][] p = initP(m, n)
    byte[][] sr = new byte[m][l]
    let secretShares: Array<ShamirSplitSecretShare> = Array<ShamirSplitSecretShare>(l)
    var i: Int64
    while (i < m) {
        random.nextBytes(sr[i])
        i++
    }
    while (i < p.size) {
        secretShares[i] = new ShamirSplitSecretShare(poly.gfVecMul(p[i], sr), i + 1)
        i++
    }
    return ShamirSplitSecret(poly, secretShares)
    }

    public func splitAround(s: SecretShare, m: Int64, n: Int64): SplitSecret {
    byte[][] p = initP(m, n)
    byte[][] sr = new byte[m][l]
    let secretShares: Array<ShamirSplitSecretShare> = Array<ShamirSplitSecretShare>(l)
    let ss0: Array<Int8> = s.getEncoded()
    secretShares[0] = new ShamirSplitSecretShare(ss0, 1)
    int i, j
    var tmp: Int8
    while (i < m) {
        random.nextBytes(sr[i])
        i++
    }
    while (i < l) {
        tmp = sr[1][i]
        while (j < m) {
            tmp ^= sr[j][i]
            j++
        }
        sr[0][i] = (byte)(tmp ^ ss0[i])
        i++
    }
    while (i < p.size) {
        secretShares[i] = new ShamirSplitSecretShare(poly.gfVecMul(p[i], sr), i + 1)
        i++
    }
    return ShamirSplitSecret(poly, secretShares)
    }

    public func resplit(secret: Array<Int8>, m: Int64, n: Int64): SplitSecret {
    byte[][] p = initP(m, n)
    byte[][] sr = new byte[m][l]
    let secretShares: Array<ShamirSplitSecretShare> = Array<ShamirSplitSecretShare>(l)
    sr[0] = Arrays.clone(secret)
    var i: Int64
    while (i < m) {
        random.nextBytes(sr[i])
        i++
    }
    while (i < p.size) {
        secretShares[i] = new ShamirSplitSecretShare(poly.gfVecMul(p[i], sr), i + 1)
        i++
    }
    return ShamirSplitSecret(poly, secretShares)
    }

}