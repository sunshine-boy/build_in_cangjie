// SignerInformationVerifier.cj — 自动翻译
// 源: org.bouncycastle.cms.SignerInformationVerifier
// 模块: bouncycastle::cms

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::SignatureAlgorithmIdentifierFinder

class SignerInformationVerifier {

    public func hasAssociatedCertificate(): Bool {
    return verifierProvider.hasAssociatedCertificate()
    }

    public func getAssociatedCertificate(): X509CertificateHolder {
    return verifierProvider.getAssociatedCertificate()
    }

    public func getContentVerifier(signingAlgorithm: AlgorithmIdentifier, digestAlgorithm: AlgorithmIdentifier): ContentVerifier {
    let signatureName: String = sigNameGenerator.getSignatureName(digestAlgorithm, signingAlgorithm)
    let baseAlgID: AlgorithmIdentifier = sigAlgorithmFinder.find(signatureName)
    return verifierProvider[new AlgorithmIdentifier(baseAlgID.getAlgorithm(], signingAlgorithm.getParameters()))
    }

    public func getDigestCalculator(algorithmIdentifier: AlgorithmIdentifier): DigestCalculator {
    return digestProvider[algorithmIdentifier]
    }

}