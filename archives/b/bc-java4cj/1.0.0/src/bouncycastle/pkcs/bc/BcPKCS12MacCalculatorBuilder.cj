// BcPKCS12MacCalculatorBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS12MacCalculatorBuilder
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCS12PBEParams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::operator::MacCalculator
use bouncycastle::pkcs::PKCS12MacCalculatorBuilder
use std::security

class BcPKCS12MacCalculatorBuilder {

    public func setIterationCount(iterationCount: Int64): BcPKCS12MacCalculatorBuilder {
    this.iterationCount = iterationCount
    return this
    }

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return algorithmIdentifier
    }

    public func build(password: Array<final char>): MacCalculator {
    if (random == null)        {
            random = new SecureRandom() {
    }
    let salt: Array<Int8> = Array<Int8>(saltLength)
    random.nextBytes(salt)
    return PKCS12PBEUtils.createMacCalculator(algorithmIdentifier.getAlgorithm(), digest, new PKCS12PBEParams(salt, iterationCount), password)
    }

}