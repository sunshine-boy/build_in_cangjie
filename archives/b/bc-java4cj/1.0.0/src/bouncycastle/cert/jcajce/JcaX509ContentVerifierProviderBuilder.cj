// JcaX509ContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.jcajce.JcaX509ContentVerifierProviderBuilder
// 模块: bouncycastle::cert::jcajce

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::X509ContentVerifierProviderBuilder
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaContentVerifierProviderBuilder
use std::security

class JcaX509ContentVerifierProviderBuilder {

    public func setProvider(provider: Provider): JcaX509ContentVerifierProviderBuilder {
    this.builder.setProvider(provider)
    return this
    }

    public func build(validatingKeyInfo: SubjectPublicKeyInfo): ContentVerifierProvider {
    return builder.build(validatingKeyInfo)
    }

}