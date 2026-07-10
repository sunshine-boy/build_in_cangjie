// DLTaggedObjectParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.DLTaggedObjectParser
// 模块: bouncycastle::asn1

use std::io

class DLTaggedObjectParser {

    public func getLoadedObject(): ASN1Primitive {
    return _parser.loadTaggedDL(_tagClass, _tagNo, _constructed)
    }

    public func parseBaseUniversal(declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    if (declaredExplicit)        {
            return checkConstructed().parseObject(baseTagNo) {
    }
    return (if(_constructed) { _parser.parseImplicitConstructedDL(baseTagNo) } else { _parser.parseImplicitPrimitive(baseTagNo) })
    }

    public func parseExplicitBaseObject(): ASN1Encodable {
    return checkConstructed().readObject()
    }

    public func parseExplicitBaseTagged(): ASN1TaggedObjectParser {
    return checkConstructed().parseTaggedObject()
    }

    public func parseImplicitBaseTagged(baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    return DLTaggedObjectParser(baseTagClass, baseTagNo, _constructed, _parser)
    }

    public func checkConstructed(): ASN1StreamParser {
    if (!_constructed)        {
            throw new IOException("Explicit tags must be constructed (see X.690 8.14.2)") {
    }
    return _parser
    }

}