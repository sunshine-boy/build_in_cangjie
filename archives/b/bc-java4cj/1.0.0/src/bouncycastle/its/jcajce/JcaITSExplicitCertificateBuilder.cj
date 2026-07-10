// JcaITSExplicitCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JcaITSExplicitCertificateBuilder
// 模块: bouncycastle::its::jcajce

use bouncycastle::its::ITSCertificate
use bouncycastle::its::ITSExplicitCertificateBuilder
use bouncycastle::its::ITSPublicEncryptionKey
use bouncycastle::its::operator::ITSContentSigner
use bouncycastle::jcajce::util::DefaultJcaJceHelper
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::jcajce::util::NamedJcaJceHelper
use bouncycastle::jcajce::util::ProviderJcaJceHelper
use bouncycastle::oer::its::ieee1609dot2::CertificateId
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use std::security

interface JcaITSExplicitCertificateBuilder {

    public func setProvider(provider: Provider): JcaITSExplicitCertificateBuilder {
    this.helper = new ProviderJcaJceHelper(provider)
    return this
    }

    public func build(certificateId: CertificateId, verificationKey: ECPublicKey): ITSCertificate {
    return build(certificateId, verificationKey, null)
    }

}