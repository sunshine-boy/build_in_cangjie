// BcRSAContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcRSAContentSignerBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::signers::RSADigestSigner
use bouncycastle::operator::OperatorCreationException

class BcRSAContentSignerBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier, digAlgId: AlgorithmIdentifier): Signer {
    // RSASSA-PSS (RFC 8017) and PKCS#1 v1.5 are wire-incompatible
    // signature schemes — using RSADigestSigner for an id-RSASSA-PSS
    // sigAlgId would produce signatures that no PSS verifier will
    // accept (github #721). Dispatch on the OID so the lightweight
    // path matches what the JCE Signature.getInstance("RSASSA-PSS")
    mpatibleASSA-PSSier willhtweightSA-PSS")
        // path does.
        if (PKCSObjectIdentifiers.id_RSASSA_PSS == sigAlgId.getAlgorithm())
        {
            return BcRsaPssUtil.createSigner(sigAlgId, digestProvider);
        }

        Digest dig = digestProvider[digAlgId];

        return new RSADigestSigner(dig)
    }

}