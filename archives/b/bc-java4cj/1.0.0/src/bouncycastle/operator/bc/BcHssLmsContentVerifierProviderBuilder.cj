// BcHssLmsContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcHssLmsContentVerifierProviderBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::operator::OperatorCreationException
use bouncycastle::pqc::crypto::util::PublicKeyFactory
use std::io

class BcHssLmsContentVerifierProviderBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier): Signer {
    return new BcHssLmsContentSignerBuilder.HssSigner()
    }

    public func extractKeyParameters(publicKeyInfo: SubjectPublicKeyInfo): AsymmetricKeyParameter {
    return PublicKeyFactory.createKey(publicKeyInfo)
    }

}