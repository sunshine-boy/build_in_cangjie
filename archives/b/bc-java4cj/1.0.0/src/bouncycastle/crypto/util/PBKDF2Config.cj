// PBKDF2Config.cj — 自动翻译
// 源: org.bouncycastle.crypto.util.PBKDF2Config
// 模块: bouncycastle::crypto::util

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::internal::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::util::Integers
use std::collection

class for {

    public func withIterationCount(iterationCount: Int64): Builder {
    this.iterationCount = iterationCount
    return this
    }

    public func withPRF(prf: AlgorithmIdentifier): Builder {
    this.prf = prf
    return this
    }

    public func withSaltLength(saltLength: Int64): Builder {
    this.saltLength = saltLength
    return this
    }

    public func build(): PBKDF2Config {
    return PBKDF2Config(this)
    }

    public func getIterationCount(): Int64 {
    return iterationCount
    }

    public func getPRF(): AlgorithmIdentifier {
    return prf
    }

    public func getSaltLength(): Int64 {
    return saltLength
    }

}