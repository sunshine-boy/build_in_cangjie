// JcaITSImplicitCertificateBuilderBuilder.cj — 自动翻译
// 源: org.bouncycastle.its.jcajce.JcaITSImplicitCertificateBuilderBuilder
// 模块: bouncycastle::its::jcajce

use bouncycastle::its::ITSCertificate
use bouncycastle::its::ITSImplicitCertificateBuilder
use bouncycastle::oer::its::ieee1609dot2::ToBeSignedCertificate
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use std::security

class JcaITSImplicitCertificateBuilderBuilder {

    public func setProvider(provider: Provider): JcaITSImplicitCertificateBuilderBuilder {
    this.digestCalculatorProviderBuilder.setProvider(provider)
    return this
    }

    public func build(issuer: ITSCertificate, tbsCertificate: ToBeSignedCertificate.Builder): ITSImplicitCertificateBuilder {
    return new ITSImplicitCertificateBuilder(issuer, digestCalculatorProviderBuilder.build(), tbsCertificate)
    }

}