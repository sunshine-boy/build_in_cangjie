// BcPBESecretKeyDecryptorBuilderProvider.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.BcPBESecretKeyDecryptorBuilderProvider
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilder
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilderProvider

class BcPBESecretKeyDecryptorBuilderProvider {

    public func provide(): PBESecretKeyDecryptorBuilder {
    return new BcPBESecretKeyDecryptorBuilder(new BcPGPDigestCalculatorProvider())
    }

}