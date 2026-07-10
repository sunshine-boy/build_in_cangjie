// BEROctetString.cj — 自动翻译
// 源: org.bouncycastle.asn1.BEROctetString
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use std::io

class BEROctetString {

    static public func fromContents(contents: Array<Int8>): BEROctetString {
    if (contents == null)        {
            throw new NullPointerException("'contents' cannot be null") {
    }
    return internalFromContents(contents)
    }

    static public func fromContentsOptional(contents: Array<Int8>): BEROctetString {
    return (if(contents == null) { null } else { internalFromContents(contents) })
    }

    static public func withContents(contents: Array<Int8>): BEROctetString {
    if (contents == null)        {
            throw new NullPointerException("'contents' cannot be null") {
    }
    return internalWithContents(contents)
    }

    static public func withContentsOptional(contents: Array<Int8>): BEROctetString {
    return (if(contents == null) { null } else { internalWithContents(contents) })
    }

}