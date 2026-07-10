// BcEdECContentSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.operator.bc.BcEdECContentSignerBuilder
// 模块: bouncycastle::operator::bc

use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::crypto::Signer
use bouncycastle::crypto::signers::Ed25519Signer
use bouncycastle::operator::OperatorCreationException

class BcEdECContentSignerBuilder {

    public func createSigner(sigAlgId: AlgorithmIdentifier, digAlgId: AlgorithmIdentifier): Signer {
    if (sigAlgId.getAlgorithm().equals(EdECObjectIdentifiers.id_Ed25519))        {
            return new Ed25519Signer() {
    }
    throw Error("unknown signature type")
    }

}