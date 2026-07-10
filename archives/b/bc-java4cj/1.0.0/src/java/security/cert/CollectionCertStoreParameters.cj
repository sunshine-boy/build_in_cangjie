// CollectionCertStoreParameters.cj — 自动翻译
// 源: java.security.cert.CollectionCertStoreParameters
// 模块: java::security::cert

use std::collection

class is {

    public func getCollection(): Collection {
    return collection
    }

    public func clone(): Any {
    try {
            return super.clone();
        }
    catch (CloneNotSupportedException e) {
            /* Cannot happen */
            throw new InternalError(e.toString());
        }
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("CollectionCertStoreParameters: [\n  collections:\n")
    s.append( getCollection())
    s.append("\n]" )
    return s.toString()
    }

}