// SRP6VerifierGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.srp.SRP6VerifierGenerator
// 模块: bouncycastle::crypto::agreement::srp

use bouncycastle::crypto::Digest
use bouncycastle::crypto::params::SRP6GroupParameters
use std::math

class SRP6VerifierGenerator {

    public func init(N: BigInt, g: BigInt, digest: Digest) {
    this.N = N
    this.g = g
    this.digest = digest
    }

    public func generateVerifier(salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    let x: BigInt = SRP6Util.calculateX(digest, N, salt, identity, password)
    return g.modPow(x, N)
    }

}