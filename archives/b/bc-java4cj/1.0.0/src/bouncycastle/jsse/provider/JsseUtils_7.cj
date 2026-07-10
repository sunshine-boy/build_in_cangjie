// JsseUtils_7.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.JsseUtils_7
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use std::collection
use std::security

class JsseUtils_7 {

    public func permits(primitives: HashSet<CryptoPrimitive>, key: Key): Bool {
    return constraints.permits(importCryptoPrimitives(primitives), key)
    }

}