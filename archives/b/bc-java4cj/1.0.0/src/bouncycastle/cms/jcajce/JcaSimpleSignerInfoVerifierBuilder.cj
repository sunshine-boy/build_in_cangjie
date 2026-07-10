// JcaSimpleSignerInfoVerifierBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
// 模块: bouncycastle::cms::jcajce

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::DefaultCMSSignatureAlgorithmNameGenerator
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::DefaultSignatureAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::jcajce::JcaContentVerifierProviderBuilder
use bouncycastle::operator::jcajce::JcaDigestCalculatorProviderBuilder
use std::security

class JcaSimpleSignerInfoVerifierBuilder {

    public func setProvider(provider: Provider): JcaSimpleSignerInfoVerifierBuilder {
    this.helper = new ProviderHelper(provider)
    return this
    }

    public func setDigestCalculatorProvider(digestCalculatorProvider: DigestCalculatorProvider): JcaSimpleSignerInfoVerifierBuilder {
    this.digestCalculatorProvider = digestCalculatorProvider
    return this
    }

    public func build(certHolder: X509CertificateHolder): SignerInformationVerifier {
    return new SignerInformationVerifier(new DefaultCMSSignatureAlgorithmNameGenerator(), new DefaultSignatureAlgorithmIdentifierFinder(), helper.createContentVerifierProvider(certHolder), getDigestCalculatorProvider())
    }

    public func getDigestCalculatorProvider(): DigestCalculatorProvider {
    if (digestCalculatorProvider != null) {
        return digestCalculatorProvider
    }
    else        {
            return helper.createDigestCalculatorProvider();
        }
    }

}