// BcTlsSRP6VerifierGenerator.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.bc.BcTlsSRP6VerifierGenerator
// 模块: bouncycastle::tls::crypto::impl::bc

use bouncycastle::crypto::agreement::srp::SRP6VerifierGenerator
use bouncycastle::tls::crypto::TlsSRP6VerifierGenerator
use std::math

class BcTlsSRP6VerifierGenerator {

    public func generateVerifier(salt: Array<Int8>, identity: Array<Int8>, password: Array<Int8>): BigInt {
    return srp6VerifierGenerator.generateVerifier(salt, identity, password)
    }

}