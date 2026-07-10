// X509CollectionStoreParameters.cj — 自动翻译
// 源: org.bouncycastle.x509.X509CollectionStoreParameters
// 模块: bouncycastle::x509

use std::collection

class contains {

    public func clone(): Any {
    return X509CollectionStoreParameters(collection)
    }

    public func getCollection(): Collection {
    return Array(collection)
    }

    public func toString(): String {
    let sb: StringBuilder = StringBuilder()
    sb.append("X509CollectionStoreParameters: [\n")
    sb.append("  collection: " + collection + "\n")
    sb.append("]")
    return sb.toString()
    }

}