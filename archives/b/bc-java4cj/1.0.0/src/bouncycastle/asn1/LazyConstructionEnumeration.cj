// LazyConstructionEnumeration.cj — 自动翻译
// 源: org.bouncycastle.asn1.LazyConstructionEnumeration
// 模块: bouncycastle::asn1

use std::collection
use std::io

class LazyConstructionEnumeration {

    public func hasMoreElements(): Bool {
    return nextObj != null
    }

    public func nextElement(): Any {
    if (nextObj != null)        {
            Object o = nextObj;
            nextObj = readObject() {
        ;
            return o
    }
    throw NoSuchElementException()
    }

    public func readObject(): Any {
    try        {
            return aIn.readObject();
        }
    catch (IOException e)        {
            throw new ASN1ParsingException("malformed ASN.1: " + e, e);
        }
    }

}