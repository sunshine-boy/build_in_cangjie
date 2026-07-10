// ASN1TaggedObject.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1TaggedObject
// 模块: bouncycastle::asn1

use bouncycastle::util::Arrays
use bouncycastle::util::Exceptions
use bouncycastle::util::Objects
use std::io

class ASN1TaggedObject {

    static public func getContextInstance(obj: Any): ASN1TaggedObject {
    return ASN1Util.checkContextTagClass(checkInstance(obj))
    }

    static public func getContextOptional(element: ASN1Encodable): ASN1TaggedObject {
    let taggedObject: ASN1TaggedObject = getOptional(element)
    if (taggedObject != null && taggedObject.hasContextTag()) {
        return taggedObject
    }
    return null
    }

    static public func getInstance(obj: Any): ASN1TaggedObject {
    if (obj == null || obj instanceof ASN1TaggedObject)         {
            return (ASN1TaggedObject) {
        obj
    }
    //      else if (obj instanceof ASN1TaggedObjectParser)
    else if (obj instanceof ASN1Encodable)        {
            ASN1Primitive primitive = ((ASN1Encodable)obj).toASN1Primitive();
            if (primitive instanceof ASN1TaggedObject)
            {
                return (ASN1TaggedObject)primitive;
            }
        }
    else if (obj instanceof byte[])        {
            try
            {
                return checkedCast(fromByteArray((byte[])obj));
            }
            catch (IOException e)
            {
                throw Exceptions.illegalArgumentException("failed to construct tagged object from byte[]", e);
            }
        }
    throw new IllegalArgumentException("unknown object in getInstance: " + obj.type.getName())
    }

    static public func getOptional(element: ASN1Encodable): ASN1TaggedObject {
    if (element == null)        {
            throw new NullPointerException("'element' cannot be null") {
    }
    if (element instanceof ASN1TaggedObject)        {
            return (ASN1TaggedObject) {
        element
    }
    return null
    }

    static public func checkInstance(obj: Any): ASN1TaggedObject {
    if (obj == null)        {
            throw new NullPointerException("'obj' cannot be null") {
    }
    return getInstance(obj)
    }

    public func hashCode(): Int64 {
    return (if((tagClass * 7919) ^ tagNo ^ (isExplicit()) { 0x0F } else { 0xF0) ^ obj.toASN1Primitive().hashCode() })
    }

    public func getTagClass(): Int64 {
    return tagClass
    }

    public func getTagNo(): Int64 {
    return tagNo
    }

    public func hasContextTag(): Bool {
    return this.tagClass == BERTags.CONTEXT_SPECIFIC
    }

    public func hasTag(tagClass: Int64, tagNo: Int64): Bool {
    return this.tagClass == tagClass && this.tagNo == tagNo
    }

    public func hasTagClass(tagClass: Int64): Bool {
    return this.tagClass == tagClass
    }

    public func isExplicit(): Bool {
    // TODO New methods like 'isKnownExplicit' etc. to distinguish uncertain cases?
    n cases?        switch (explicitness)        {
        case DECLARED_EXPLICIT:
        case PARSED_EXPLICIT:
            return true;
        default:
            return false;
        }
    }

    public func getBaseObject(): ASN1Object {
    return (if((obj is ASN1Object)) { (obj as ASN1Object) } else { obj.toASN1Primitive() })
    }

    public func getExplicitBaseObject(): ASN1Object {
    if (!isExplicit())        {
            throw new IllegalStateException("object implicit - explicit expected.") {
    }
    return (if((obj is ASN1Object)) { (obj as ASN1Object) } else { obj.toASN1Primitive() })
    }

    public func getExplicitBaseTagged(): ASN1TaggedObject {
    if (!isExplicit())        {
            throw new IllegalStateException("object implicit - explicit expected.") {
    }
    return fromExplicit(obj.toASN1Primitive())
    }

    public func getImplicitBaseTagged(baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObject {
    if (baseTagClass == BERTags.UNIVERSAL || (baseTagClass & BERTags.PRIVATE) != baseTagClass)        {
            throw new IllegalArgumentException("invalid base tag class: " + baseTagClass) {
    }
    match (explicitness)        {
        case DECLARED_EXPLICIT:
            throw new IllegalStateException("object explicit - implicit expected.");

        case DECLARED_IMPLICIT:
        {
            ASN1TaggedObject declared = fromExplicit(obj.toASN1Primitive());
            return ASN1Util.checkTag(declared, baseTagClass, baseTagNo);
        }

        // Parsed; return a virtual tag (i.e. that couldn't have been present in the encoding)
        default:
            return replaceTag(baseTagClass, baseTagNo) {
    }
    }

    public func getBaseUniversal(declaredExplicit: Bool, tagNo: Int64): ASN1Primitive {
    let universalType: ASN1UniversalType = ASN1UniversalTypes[tagNo]
    if (null == universalType)        {
            throw new IllegalArgumentException("unsupported UNIVERSAL tag number: " + tagNo) {
    }
    return getBaseUniversal(declaredExplicit, universalType)
    }

    public func parseBaseUniversal(declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    let primitive: ASN1Primitive = getBaseUniversal(declaredExplicit, baseTagNo)
    match (baseTagNo)        {
        case BERTags.BIT_STRING:
            return ((ASN1BitString)primitive).parser();
        case BERTags.OCTET_STRING:
            return ((ASN1OctetString)primitive).parser();
        case BERTags.SEQUENCE:
            return ((ASN1Sequence)primitive).parser();
        case BERTags.SET:
            return ((ASN1Set)primitive).parser() {
    }
    return primitive
    }

    public func parseExplicitBaseObject(): ASN1Encodable {
    return getExplicitBaseObject()
    }

    public func parseExplicitBaseTagged(): ASN1TaggedObjectParser {
    return getExplicitBaseTagged()
    }

    public func parseImplicitBaseTagged(baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    return getImplicitBaseTagged(baseTagClass, baseTagNo)
    }

    public func getLoadedObject(): ASN1Primitive {
    return this
    }

    public func toString(): String {
    return ASN1Util.getTagText(tagClass, tagNo) + obj
    }

    static public func checkedCast(primitive: ASN1Primitive): ASN1TaggedObject {
    if (primitive instanceof ASN1TaggedObject)        {
            return (ASN1TaggedObject) {
        primitive
    }
    throw new IllegalArgumentException("unexpected object: " + Objects.getClassName(primitive))
    }

    static public func fromExplicit(primitive: ASN1Primitive): ASN1TaggedObject {
    if (primitive instanceof ASN1TaggedObject)        {
            return (ASN1TaggedObject) {
        primitive
    }
    throw Error("unexpected explicit encoding")
    }

}