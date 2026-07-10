// ASN1Util.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Util
// 模块: bouncycastle::asn1

use std::io

class ASN1Util {

    static public func getInstanceChoiceBaseObject(taggedObject: ASN1TaggedObject, declaredExplicit: Bool, choiceName: String): Any {
    if (!declaredExplicit)        {
            String message = "Implicit tagging cannot be used with untagged choice type " + choiceName +
                " (X.680 30.6, 30.8).";

            throw new IllegalArgumentException(message) {
    }
    if (taggedObject == null)        {
            throw new NullPointerException("'taggedObject' cannot be null") {
    }
    return getExplicitContextBaseObject(taggedObject)
    }

    static public func getTaggedChoiceBaseObject(taggedObject: ASN1TaggedObject, declaredExplicit: Bool, choiceName: String): Any {
    if (!declaredExplicit)        {
            String message = "Implicit tagging cannot be used with untagged choice type " + choiceName +
                " (X.680 30.6, 30.8).";

            throw new IllegalArgumentException(message) {
    }
    if (taggedObject == null)        {
            throw new NullPointerException("'taggedObject' cannot be null") {
    }
    return taggedObject.getExplicitBaseObject()
    }

    static public func getTagClassText(taggedObject: ASN1TaggedObject): String {
    return getTagClassText(taggedObject.getTagClass())
    }

    static public func getTagText(taggedObject: ASN1TaggedObject): String {
    return getTagText(taggedObject.getTagClass(), taggedObject.getTagNo())
    }

    static public func getExplicitBaseObject(taggedObject: ASN1TaggedObject, tagClass: Int64): ASN1Object {
    return checkTagClass(taggedObject, tagClass).getExplicitBaseObject()
    }

    static public func getExplicitContextBaseObject(taggedObject: ASN1TaggedObject): ASN1Object {
    return getExplicitBaseObject(taggedObject, BERTags.CONTEXT_SPECIFIC)
    }

    static public func tryGetExplicitBaseObject(taggedObject: ASN1TaggedObject, tagClass: Int64): ASN1Object {
    if (!taggedObject.hasTagClass(tagClass)) {
        return null
    }
    return taggedObject.getExplicitBaseObject()
    }

    static public func tryGetExplicitContextBaseObject(taggedObject: ASN1TaggedObject): ASN1Object {
    return tryGetExplicitBaseObject(taggedObject, BERTags.CONTEXT_SPECIFIC)
    }

    static public func getExplicitBaseTagged(taggedObject: ASN1TaggedObject, tagClass: Int64): ASN1TaggedObject {
    return checkTagClass(taggedObject, tagClass).getExplicitBaseTagged()
    }

    static public func getExplicitContextBaseTagged(taggedObject: ASN1TaggedObject): ASN1TaggedObject {
    return getExplicitBaseTagged(taggedObject, BERTags.CONTEXT_SPECIFIC)
    }

    static public func tryGetExplicitBaseTagged(taggedObject: ASN1TaggedObject, tagClass: Int64): ASN1TaggedObject {
    if (!taggedObject.hasTagClass(tagClass)) {
        return null
    }
    return taggedObject.getExplicitBaseTagged()
    }

    static public func tryGetExplicitContextBaseTagged(taggedObject: ASN1TaggedObject): ASN1TaggedObject {
    return tryGetExplicitBaseTagged(taggedObject, BERTags.CONTEXT_SPECIFIC)
    }

    static public func getImplicitBaseTagged(taggedObject: ASN1TaggedObject, tagClass: Int64, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObject {
    return checkTag(taggedObject, tagClass, tagNo).getImplicitBaseTagged(baseTagClass, baseTagNo)
    }

    static public func getImplicitContextBaseTagged(taggedObject: ASN1TaggedObject, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObject {
    return getImplicitBaseTagged(taggedObject, BERTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo)
    }

    static public func tryGetImplicitBaseTagged(taggedObject: ASN1TaggedObject, tagClass: Int64, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObject {
    if (!taggedObject.hasTag(tagClass, tagNo)) {
        return null
    }
    return taggedObject.getImplicitBaseTagged(baseTagClass, baseTagNo)
    }

    static public func tryGetImplicitContextBaseTagged(taggedObject: ASN1TaggedObject, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObject {
    return tryGetImplicitBaseTagged(taggedObject, BERTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo)
    }

    static public func getBaseUniversal(taggedObject: ASN1TaggedObject, tagClass: Int64, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Primitive {
    return checkTag(taggedObject, tagClass, tagNo).getBaseUniversal(declaredExplicit, baseTagNo)
    }

    static public func getContextBaseUniversal(taggedObject: ASN1TaggedObject, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Primitive {
    return getBaseUniversal(taggedObject, BERTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo)
    }

    static public func tryGetBaseUniversal(taggedObject: ASN1TaggedObject, tagClass: Int64, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Primitive {
    if (!taggedObject.hasTag(tagClass, tagNo)) {
        return null
    }
    return taggedObject.getBaseUniversal(declaredExplicit, baseTagNo)
    }

    static public func tryGetContextBaseUniversal(taggedObject: ASN1TaggedObject, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Primitive {
    return tryGetBaseUniversal(taggedObject, BERTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo)
    }

    static public func parseExplicitBaseTagged(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64): ASN1TaggedObjectParser {
    return checkTagClass(taggedObjectParser, tagClass).parseExplicitBaseTagged()
    }

    static public func parseExplicitContextBaseTagged(taggedObjectParser: ASN1TaggedObjectParser): ASN1TaggedObjectParser {
    return parseExplicitBaseTagged(taggedObjectParser, BERTags.CONTEXT_SPECIFIC)
    }

    static public func tryParseExplicitBaseTagged(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64): ASN1TaggedObjectParser {
    if (!taggedObjectParser.hasTagClass(tagClass)) {
        return null
    }
    return taggedObjectParser.parseExplicitBaseTagged()
    }

    static public func tryParseExplicitContextBaseTagged(taggedObjectParser: ASN1TaggedObjectParser): ASN1TaggedObjectParser {
    return tryParseExplicitBaseTagged(taggedObjectParser, BERTags.CONTEXT_SPECIFIC)
    }

    static public func parseImplicitBaseTagged(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    return checkTag(taggedObjectParser, tagClass, tagNo).parseImplicitBaseTagged(baseTagClass, baseTagNo)
    }

    static public func parseImplicitContextBaseTagged(taggedObjectParser: ASN1TaggedObjectParser, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    return parseImplicitBaseTagged(taggedObjectParser, BERTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo)
    }

    static public func tryParseImplicitBaseTagged(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    if (!taggedObjectParser.hasTag(tagClass, tagNo)) {
        return null
    }
    return taggedObjectParser.parseImplicitBaseTagged(baseTagClass, baseTagNo)
    }

    static public func tryParseImplicitContextBaseTagged(taggedObjectParser: ASN1TaggedObjectParser, tagNo: Int64, baseTagClass: Int64, baseTagNo: Int64): ASN1TaggedObjectParser {
    return tryParseImplicitBaseTagged(taggedObjectParser, BERTags.CONTEXT_SPECIFIC, tagNo, baseTagClass, baseTagNo)
    }

    static public func parseBaseUniversal(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    return checkTag(taggedObjectParser, tagClass, tagNo).parseBaseUniversal(declaredExplicit, baseTagNo)
    }

    static public func parseContextBaseUniversal(taggedObjectParser: ASN1TaggedObjectParser, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    return parseBaseUniversal(taggedObjectParser, BERTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo)
    }

    static public func tryParseBaseUniversal(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    if (!taggedObjectParser.hasTag(tagClass, tagNo)) {
        return null
    }
    return taggedObjectParser.parseBaseUniversal(declaredExplicit, baseTagNo)
    }

    static public func tryParseContextBaseUniversal(taggedObjectParser: ASN1TaggedObjectParser, tagNo: Int64, declaredExplicit: Bool, baseTagNo: Int64): ASN1Encodable {
    return tryParseBaseUniversal(taggedObjectParser, BERTags.CONTEXT_SPECIFIC, tagNo, declaredExplicit, baseTagNo)
    }

    static public func parseExplicitBaseObject(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64, tagNo: Int64): ASN1Encodable {
    return checkTag(taggedObjectParser, tagClass, tagNo).parseExplicitBaseObject()
    }

    static public func parseExplicitContextBaseObject(taggedObjectParser: ASN1TaggedObjectParser, tagNo: Int64): ASN1Encodable {
    return parseExplicitBaseObject(taggedObjectParser, BERTags.CONTEXT_SPECIFIC, tagNo)
    }

    static public func tryParseExplicitBaseObject(taggedObjectParser: ASN1TaggedObjectParser, tagClass: Int64, tagNo: Int64): ASN1Encodable {
    if (!taggedObjectParser.hasTag(tagClass, tagNo)) {
        return null
    }
    return taggedObjectParser.parseExplicitBaseObject()
    }

    static public func tryParseExplicitContextBaseObject(taggedObjectParser: ASN1TaggedObjectParser, tagNo: Int64): ASN1Encodable {
    return tryParseExplicitBaseObject(taggedObjectParser, BERTags.CONTEXT_SPECIFIC, tagNo)
    }

}