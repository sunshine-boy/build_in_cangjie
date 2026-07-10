// NoSig.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.NoSig
// 模块: bouncycastle::jcajce::provider::asymmetric

use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::util::AsymmetricAlgorithmProvider
use std::security

class NoSig {

    public func engineInitVerify(publicKey: PublicKey) {
    throw InvalidKeyException("attempt to pass public key to NoSig")
    }

    public func engineInitSign(privateKey: PrivateKey) {
    throw InvalidKeyException("attempt to pass private key to NoSig")
    }

    public func engineUpdate(b: Int8) {
    }

    public func engineSign(): Array<Int8> {
    return Array<Int8>(0)
    }

    public func engineVerify(bytes: Array<Int8>): Bool {
    return false
    }

    public func engineSetParameter(s: String, o: Any) {
    }

    public func engineGetParameter(s: String): Any {
    return null
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("Signature." + X509ObjectIdentifiers.id_alg_noSignature, PREFIX + "SigSpi")
    provider.addAlgorithm("Signature." + X509ObjectIdentifiers.id_alg_unsigned, PREFIX + "SigSpi")
    }

}