// AbstractAlgorithmConstraints.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.AbstractAlgorithmConstraints
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::java::security::BCAlgorithmConstraints
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use std::collection
use std::security

class AbstractAlgorithmConstraints {

    public func containsAnyPartIgnoreCase(elements: HashSet<String>, algorithm: String): Bool {
    if (elements.size == 0) {
        return false
    }
    if (containsIgnoreCase(elements, algorithm)) {
        return true
    }
    for (part in decomposer.decompose(algorithm) {
        )        {
            if (containsIgnoreCase(elements, part))
            {
                return true;
            }
    }
    return false
    }

}