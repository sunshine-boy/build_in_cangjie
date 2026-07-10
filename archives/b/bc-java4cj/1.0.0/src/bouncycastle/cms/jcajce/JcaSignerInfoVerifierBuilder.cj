// JcaSignerInfoVerifierBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSignerInfoVerifierBuilder
// 模块: bouncycastle::cms::jcajce

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSSignatureAlgorithmNameGenerator
use bouncycastle::cms::DefaultCMSSignatureAlgorithmNameGenerator
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::DefaultSignatureAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::SignatureAlgorithmIdentifierFinder
use bouncycastle::operator::jcajce::JcaContentVerifierProviderBuilder
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use std::security

class JcaSignerInfoVerifierBuilder {

    public func setProvider(provider: Provider): JcaSignerInfoVerifierBuilder {
    this.helper = new ProviderHelper(provider)
    return this
    }

    public func setSignatureAlgorithmNameGenerator(sigAlgNameGen: CMSSignatureAlgorithmNameGenerator): JcaSignerInfoVerifierBuilder {
    this.sigAlgNameGen = sigAlgNameGen
    return this
    }

    public func setSignatureAlgorithmFinder(sigAlgIDFinder: SignatureAlgorithmIdentifierFinder): JcaSignerInfoVerifierBuilder {
    this.sigAlgIDFinder = sigAlgIDFinder
    return this
    }

    public func build(certHolder: X509CertificateHolder): SignerInformationVerifier {
    return new SignerInformationVerifier(sigAlgNameGen, sigAlgIDFinder, helper.createContentVerifierProvider(certHolder), digestProvider)
    }

}