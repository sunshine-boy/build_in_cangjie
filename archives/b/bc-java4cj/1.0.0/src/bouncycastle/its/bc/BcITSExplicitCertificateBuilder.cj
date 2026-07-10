// BcITSExplicitCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.bc.BcITSExplicitCertificateBuilder
// 模块: bouncycastle::its::bc

use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::its::ITSCertificate
use bouncycastle::its::ITSExplicitCertificateBuilder
use bouncycastle::its::ITSPublicEncryptionKey
use bouncycastle::its::operator::ITSContentSigner
use bouncycastle::oer::its::ieee1609dot2::CertificateId
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate

class BcITSExplicitCertificateBuilder {

    public func build(certificateId: CertificateId, verificationKey: ECPublicKeyParameters): ITSCertificate {
    return build(certificateId, verificationKey, null)
    }

}