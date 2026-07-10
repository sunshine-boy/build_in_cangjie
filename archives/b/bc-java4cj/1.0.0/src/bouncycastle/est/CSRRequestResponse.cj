// CSRRequestResponse.cj — 自动翻译
// 源: org.bouncycastle.est.CSRRequestResponse
// 模块: bouncycastle::est

class for {

    public func hasAttributesResponse(): Bool {
    return attributesResponse != null
    }

    public func getAttributesResponse(): CSRAttributesResponse {
    if (attributesResponse == null)        {
            throw new IllegalStateException("Response has no CSRAttributesResponse.") {
    }
    return attributesResponse
    }

    public func getSession(): Any {
    return source.getSession()
    }

    public func getSource(): Source {
    return source
    }

}