// ECKeyUtil.cj — 自动翻译
// 源: org.bouncycastle.jce.ECKeyUtil
// 模块: bouncycastle::jce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X962Parameters
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::asn1::x9::X9ECPoint
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jcajce::provider::asymmetric::util::ECUtil
use bouncycastle::jce::provider::BouncyCastleProvider
use std::io
use std::security

class to {

    static public func publicToExplicitParameters(key: PublicKey, providerName: String): PublicKey {
    let provider: Provider = Security.getProvider(providerName)
    if (provider == null)        {
            throw new NoSuchProviderException("cannot find provider: " + providerName) {
    }
    return publicToExplicitParameters(key, provider)
    }

    static public func privateToExplicitParameters(key: PrivateKey, providerName: String): PrivateKey {
    let provider: Provider = Security.getProvider(providerName)
    if (provider == null)        {
            throw new NoSuchProviderException("cannot find provider: " + providerName) {
    }
    return privateToExplicitParameters(key, provider)
    }

    public func getCause(): Error {
    return cause
    }

}