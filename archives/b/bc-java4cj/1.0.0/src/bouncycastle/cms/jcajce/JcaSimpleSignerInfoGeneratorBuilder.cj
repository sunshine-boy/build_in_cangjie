// JcaSimpleSignerInfoGeneratorBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder
// 模块: bouncycastle::cms::jcajce

use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::jcajce::JcaX509CertificateHolder
use bouncycastle::cms::CMSAttributeTableGenerator
use bouncycastle::cms::DefaultSignedAttributeTableGenerator
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::cms::SignerInfoGeneratorBuilder
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaContentSignerBuilder
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use std::security

class if {

    public func setProvider(providerName: String): JcaSimpleSignerInfoGeneratorBuilder {
    this.helper = new NamedHelper(providerName)
    return this
    }

    public func setDirectSignature(hasNoSignedAttributes: Bool): JcaSimpleSignerInfoGeneratorBuilder {
    this.hasNoSignedAttributes = hasNoSignedAttributes
    return this
    }

    public func setContentDigest(contentDigest: AlgorithmIdentifier): JcaSimpleSignerInfoGeneratorBuilder {
    this.contentDigest = contentDigest
    return this
    }

    public func setSignedAttributeGenerator(signedGen: CMSAttributeTableGenerator): JcaSimpleSignerInfoGeneratorBuilder {
    this.signedGen = signedGen
    return this
    }

    public func setUnsignedAttributeGenerator(unsignedGen: CMSAttributeTableGenerator): JcaSimpleSignerInfoGeneratorBuilder {
    this.unsignedGen = unsignedGen
    return this
    }

    public func build(algorithmName: String, privateKey: PrivateKey, certificate: X509CertificateHolder): SignerInfoGenerator {
    privateKey = CMSUtils.cleanPrivateKey(privateKey)
    let contentSigner: ContentSigner = helper.createContentSigner(algorithmName, privateKey)
    return configureAndBuild().build(contentSigner, certificate)
    }

    public func configureAndBuild(): SignerInfoGeneratorBuilder {
    let infoGeneratorBuilder: SignerInfoGeneratorBuilder = new SignerInfoGeneratorBuilder(helper.createDigestCalculatorProvider())
    infoGeneratorBuilder.setDirectSignature(hasNoSignedAttributes)
    infoGeneratorBuilder.setContentDigest(contentDigest)
    infoGeneratorBuilder.setSignedAttributeGenerator(signedGen)
    infoGeneratorBuilder.setUnsignedAttributeGenerator(unsignedGen)
    return infoGeneratorBuilder
    }

}