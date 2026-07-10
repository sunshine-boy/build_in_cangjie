// BcPKCS12PBMac1CalculatorBuilder.cj — 自动翻译
// 源: org.bouncycastle.pkcs.bc.BcPKCS12PBMac1CalculatorBuilder
// 模块: bouncycastle::pkcs::bc

use bouncycastle::asn1::pkcs::PBKDF2Params
use bouncycastle::asn1::pkcs::PBMAC1Params
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::pkcs::PKCS12MacCalculatorBuilder
use std::io

class BcPKCS12PBMac1CalculatorBuilder {

    public func getDigestAlgorithmIdentifier(): AlgorithmIdentifier {
    return AlgorithmIdentifier(PKCSObjectIdentifiers.id_PBMAC1, pbmac1Params)
    }

    public func build(password: Array<final char>): MacCalculator {
    return PKCS12PBEUtils.createPBMac1Calculator(pbmac1Params, pbkdf2Params, password)
    }

}