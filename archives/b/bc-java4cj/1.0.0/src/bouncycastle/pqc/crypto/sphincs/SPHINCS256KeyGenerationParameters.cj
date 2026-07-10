// SPHINCS256KeyGenerationParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sphincs.SPHINCS256KeyGenerationParameters
// 模块: bouncycastle::pqc::crypto::sphincs

use bouncycastle::crypto::Digest
use bouncycastle::crypto::KeyGenerationParameters
use std::security

class SPHINCS256KeyGenerationParameters {

    public func getTreeDigest(): Digest {
    return treeDigest
    }

}