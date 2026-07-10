// BcDSAContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcDSAContentSignerBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Signer
use bouncycastle::crypto::signers::DSADigestSigner
use bouncycastle::crypto::signers::DSASigner
use bouncycastle::operator::OperatorCreationException

class BcDSAContentSignerBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier, digAlgId: AlgorithmIdentifier): Signer {
    let dig: Digest = digestProvider[digAlgId]
    return new DSADigestSigner(new DSASigner(), dig)
    }

}