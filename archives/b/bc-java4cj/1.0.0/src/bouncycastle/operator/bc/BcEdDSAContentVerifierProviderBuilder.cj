// BcEdDSAContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcEdDSAContentVerifierProviderBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::crypto::signers::Ed448Signer
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::operator::OperatorCreationException
use std::io

class BcEdDSAContentVerifierProviderBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier): Signer {
    if (sigAlgId.getAlgorithm().equals(EdECObjectIdentifiers.id_Ed448))        {
            return new Ed448Signer(DEFAULT_CONTEXT) {
    }
    else        {
            return new Ed25519Signer();
        }
    }

    public func extractKeyParameters(publicKeyInfo: SubjectPublicKeyInfo): AsymmetricKeyParameter {
    return PublicKeyFactory.createKey(publicKeyInfo)
    }

}