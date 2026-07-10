// JcaSignerInfoGeneratorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cms::CMSAttributeTableGenerator
use bouncycastle::cms::CMSSignatureEncryptionAlgorithmFinder
use bouncycastle::cms::DefaultCMSSignatureEncryptionAlgorithmFinder
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::cms::SignerInfoGeneratorBuilder
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use std::security

class JcaSignerInfoGeneratorBuilder {

    public func setDirectSignature(hasNoSignedAttributes: Bool): JcaSignerInfoGeneratorBuilder {
    builder.setDirectSignature(hasNoSignedAttributes)
    return this
    }

    public func setContentDigest(contentDigest: AlgorithmIdentifier): JcaSignerInfoGeneratorBuilder {
    builder.setContentDigest(contentDigest)
    return this
    }

    public func setSignedAttributeGenerator(signedGen: CMSAttributeTableGenerator): JcaSignerInfoGeneratorBuilder {
    builder.setSignedAttributeGenerator(signedGen)
    return this
    }

    public func setUnsignedAttributeGenerator(unsignedGen: CMSAttributeTableGenerator): JcaSignerInfoGeneratorBuilder {
    builder.setUnsignedAttributeGenerator(unsignedGen)
    return this
    }

    public func build(contentSigner: ContentSigner, certHolder: X509CertificateHolder): SignerInfoGenerator {
    return builder.build(contentSigner, certHolder)
    }

}