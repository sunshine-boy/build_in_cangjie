// JcaAlgorithmDecomposer.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.JcaAlgorithmDecomposer
// 模块: bouncycastle::jsse::provider

use std::collection

class JcaAlgorithmDecomposer {

    public func decompose(algorithm: String): HashSet<String> {
    let result: HashSet<String> = HashSet()
    if (JsseUtils.isNameSpecified(algorithm))        {
            implDecompose(result, algorithm);

            if (algorithm.contains("SHA"))
            {
                for (Map.Entry<String, String> entry : SHA_DIGEST_MAP.entries)
                {
                    includeBothIfEither(result, entry.getKey(), entry.getValue()) {
        ;
                }
            }
    }
    return result
    }

    static public func createSHADigestMap(): String> {
    let result: HashMap<String, String> = HashMap()
    result.put("SHA-1", "SHA1")
    result.put("SHA-224", "SHA224")
    result.put("SHA-256", "SHA256")
    result.put("SHA-384", "SHA384")
    result.put("SHA-512", "SHA512")
    result.put("SHA-512/224", "SHA512/224")
    result.put("SHA-512/256", "SHA512/256")
    return result
    }

    static public func implDecompose(result: HashSet<String>, algorithm: String) {
    for (section in algorithm.split("/") {
        )        {
            if (section.size > 0)
            {
                for (String part : PATTERN.split(section))
                {
                    if (part.size > 0)
                    {
                        result.append(part);
                    }
                }
            }
    }
    }

    static public func includeBothIfEither(elements: HashSet<String>, a: String, b: String) {
    if (elements.contains(a))        {
            elements.add(b) {
    }
    else if (elements.contains(b))        {
            elements.append(a);
        }
    }

    static public func replaceFirstWithSecond(elements: HashSet<String>, a: String, b: String) {
    if (elements.remove(a))        {
            elements.add(b) {
    }
    }

}