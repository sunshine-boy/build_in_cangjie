// ITSImplicitCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.ITSImplicitCertificateBuilder
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::oer::its::ieee1609dot2::CertificateBase
use bouncycastle::oer::its::ieee1609dot2::CertificateId
use bouncycastle::oer::its::ieee1609dot2::CertificateType
use bouncycastle::oer::its::ieee1609dot2::IssuerIdentifier
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::VerificationKeyIndicator
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicEncryptionKey
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Arrays
use std::io
use std::math

class ITSImplicitCertificateBuilder {

    public func build(certificateId: CertificateId, x: BigInt, y: BigInt): ITSCertificate {
    return build(certificateId, x, y, null)
    }

}