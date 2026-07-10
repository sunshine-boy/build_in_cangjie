// ITSExplicitCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.ITSExplicitCertificateBuilder
// 模块: bouncycastle::its

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::its::operator::ECDSAEncoder
use bouncycastle::its::operator::ITSContentSigner
use bouncycastle::oer::OEREncoder
use bouncycastle::oer::its::ieee1609dot2::CertificateBase
use bouncycastle::oer::its::ieee1609dot2::CertificateId
use bouncycastle::oer::its::ieee1609dot2::CertificateType
use bouncycastle::oer::its::ieee1609dot2::IssuerIdentifier
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::oer::its::ieee1609dot2::VerificationKeyIndicator
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashAlgorithm
use bouncycastle::oer::its::ieee1609dot2::basetypes::HashedId8
use bouncycastle::oer::its::ieee1609dot2::basetypes::PublicVerificationKey
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::oer::its::template::ieee1609dot2::IEEE1609dot2
use bouncycastle::util::Arrays
use std::io

class ITSExplicitCertificateBuilder {

    public func build(certificateId: CertificateId, verificationKey: ITSPublicVerificationKey): ITSCertificate {
    return build(certificateId, verificationKey, null)
    }

}