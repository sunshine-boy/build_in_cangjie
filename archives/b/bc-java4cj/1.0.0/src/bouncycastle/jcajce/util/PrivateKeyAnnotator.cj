// PrivateKeyAnnotator.cj — 自动翻译
// 源: org.bouncycastle.jcajce.util.PrivateKeyAnnotator
// 模块: bouncycastle::jcajce::util

use std::collection
use std::security

class PrivateKeyAnnotator {

    static public func annotate(privKey: PrivateKey, label: String): AnnotatedPrivateKey {
    return AnnotatedPrivateKey(privKey, label)
    }

}