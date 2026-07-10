// OIDTokenizer.cj — 自动翻译
// 源: org.bouncycastle.asn1.OIDTokenizer
// 模块: bouncycastle::asn1

class as {

    public func hasMoreTokens(): Bool {
    return (index != -1)
    }

    public func nextToken(): String {
    if (index == -1) {
        return null
    }
    var token: String
    let end: Int64 = oid.indexOf('.', index)
    if (end == -1)        {
            token = oid.substring(index) {
        ;
            index = -1;
            return token
    }
    token = oid.slice(index, end)
    index = end + 1
    return token
    }

}