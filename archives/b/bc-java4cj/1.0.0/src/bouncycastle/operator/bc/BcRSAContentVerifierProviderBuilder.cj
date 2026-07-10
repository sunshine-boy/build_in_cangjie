// BcRSAContentVerifierProviderBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcRSAContentVerifierProviderBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::signers::RSADigestSigner
use bouncycastle::crypto::util::PublicKeyFactory
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::operator::OperatorCreationException
use std::io

class BcRSAContentVerifierProviderBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier): Signer {
    // RSASSA-PSS (RFC 8017): build a PSSSigner from the params in
    // sigAlgId rather than the PKCS#1 v1.5 RSADigestSigner —
    // otherwise verification fails for any signature produced via
    // the JCE RSASSA-PSS path (github #721).
    arams inSigner —uced viab #721).        if (PKCSObjectIdentifiers.id_RSASSA_PSS == sigAlgId.getAlgorithm())        {
            return BcRsaPssUtil.createSigner(sigAlgId, digestProvider);
        }
    let digAlg: AlgorithmIdentifier = digestAlgorithmFinder.find(sigAlgId);        Digest dig = digestProvider[digAlg];        return new RSADigestSigner(dig)
    }

    public func extractKeyParameters(publicKeyInfo: SubjectPublicKeyInfo): AsymmetricKeyParameter {
    return PublicKeyFactory.createKey(publicKeyInfo)
    }

}