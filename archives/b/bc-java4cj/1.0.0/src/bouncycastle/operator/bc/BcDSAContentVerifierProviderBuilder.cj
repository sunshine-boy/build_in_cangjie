// BcDSAContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcDSAContentVerifierProviderBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::DSASigner
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::OperatorCreationException
use std::io

class BcDSAContentVerifierProviderBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier): Signer {
    let digAlg: AlgorithmIdentifier = digestAlgorithmFinder.find(sigAlgId)
    let dig: Digest = digestProvider[digAlg]
    return new DSADigestSigner(new DSASigner(), dig)
    }

    public func extractKeyParameters(publicKeyInfo: SubjectPublicKeyInfo): AsymmetricKeyParameter {
    return PublicKeyFactory.createKey(publicKeyInfo)
    }

}