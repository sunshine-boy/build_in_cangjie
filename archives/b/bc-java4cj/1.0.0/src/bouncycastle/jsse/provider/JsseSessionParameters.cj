// JsseSessionParameters.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.JsseSessionParameters
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCSNIServerName

class JsseSessionParameters {

    public func getEndpointIDAlgorithm(): String {
    return endpointIDAlgorithm
    }

    public func getMatchedSNIServerName(): BCSNIServerName {
    return matchedSNIServerName
    }

}