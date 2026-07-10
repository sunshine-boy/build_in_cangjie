// BcEdDSASignerInfoVerifierBuilder.cj — 自动翻译
// 源: org.bouncycastle.cms.bc.BcEdDSASignerInfoVerifierBuilder
// 模块: bouncycastle::cms::bc

use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSSignatureAlgorithmNameGenerator
use bouncycastle::cms::SignerInformationVerifier
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::SignatureAlgorithmIdentifierFinder
use bouncycastle::operator::bc::BcEdDSAContentVerifierProviderBuilder

class BcEdDSASignerInfoVerifierBuilder {

    public func build(certHolder: X509CertificateHolder): SignerInformationVerifier {
    return new SignerInformationVerifier(sigAlgNameGen, sigAlgIdFinder, contentVerifierProviderBuilder.build(certHolder), digestCalculatorProvider)
    }

}