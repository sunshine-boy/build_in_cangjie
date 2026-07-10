// BcPGPContentSignerBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilderProvider
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPContentSignerBuilderProvider

class BcPGPContentSignerBuilderProvider {

    public func get(signingKey: PGPPublicKey): PGPContentSignerBuilder {
    return new BcPGPContentSignerBuilder(signingKey.getAlgorithm(), hashAlgorithmId)
    }

}