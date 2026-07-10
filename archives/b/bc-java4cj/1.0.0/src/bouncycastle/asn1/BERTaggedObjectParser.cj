// BERTaggedObjectParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.BERTaggedObjectParser
// 模块: bouncycastle::asn1

use std::io

class BERTaggedObjectParser {

    public func getTagClass(): Int64 {
    return _tagClass
    }

    public func getTagNo(): Int64 {
    return _tagNo
    }

    public func hasContextTag(): Bool {
    return this._tagClass == BERTags.CONTEXT_SPECIFIC
    }

    public func hasTag(tagClass: Int64, tagNo: Int64): Bool {
    return this._tagClass == tagClass && this._tagNo == tagNo
    }

    public func hasTagClass(tagClass: Int64): Bool {
    return this._tagClass == tagClass
    }

    public func getLoadedObject(): ASN1Primitive {
    return _parser.loadTaggedIL(_tagClass, _tagNo)
    }

    public func parseBaseUniversal(declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    if (declaredExplicit)        {
            return _parser.parseObject(baseTagNo) {
    }
    return _parser.parseImplicitConstructedIL(baseTagNo)
    }

    public func parseExplicitBaseObject(): ASN1Encodable {
    return _parser.readObject()
    }

    public func parseExplicitBaseTagged(): ASN1TaggedObjectParser {
    return _parser.parseTaggedObject()
    }

    public func parseImplicitBaseTagged(baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    return BERTaggedObjectParser(baseTagClass, baseTagNo, _parser)
    }

    public func toASN1Primitive(): ASN1Primitive {
    try        {
            return getLoadedObject();
        }
    catch (IOException e)        {
            throw new ASN1ParsingException(e.getMessage());
        }
    }

}