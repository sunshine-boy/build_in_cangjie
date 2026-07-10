// SRP6VerifierGenerator.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.srp.SRP6VerifierGenerator
// 模块: bouncycastle::tls::crypto::impl::jcajce::srp

use bouncycastle::tls::crypto::SRP6Group
use bouncycastle::tls::crypto::TlsHash
use std::math

class SRP6VerifierGenerator {

    public func init(N: BigInt, g: BigInt, digest: TlsHash) {
    this.N = N
    this.g = g
    this.digest = digest
    }

    public func generateVerifier(salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    let x: BigInt = SRP6Util.calculateX(digest, N, salt, identity, password)
    return g.modPow(x, N)
    }

}