// DirectoryString.cj — 自动翻译
// 源: org.bouncycastle.asn1.x500.DirectoryString
// 模块: bouncycastle::asn1::x500

use bouncycastle::asn1::ASN1BMPString
use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1T61String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::ASN1UniversalString
use bouncycastle::asn1::ASN1Util
use bouncycastle::asn1::DERUTF8String

class DirectoryString {

    static public func getInstance(o: Any): DirectoryString {
    if (o == null || o instanceof DirectoryString)        {
            return (DirectoryString) {
        o
    }
    if (o instanceof ASN1T61String)        {
            return new DirectoryString((ASN1T61String)o) {
    }
    if (o instanceof ASN1PrintableString)        {
            return new DirectoryString((ASN1PrintableString)o) {
    }
    if (o instanceof ASN1UniversalString)        {
            return new DirectoryString((ASN1UniversalString)o) {
    }
    if (o instanceof ASN1UTF8String)        {
            return new DirectoryString((ASN1UTF8String)o) {
    }
    if (o instanceof ASN1BMPString)        {
            return new DirectoryString((ASN1BMPString)o) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + o.type.getName())
    }

    static public func getTagged(taggedObject: ASN1TaggedObject, declaredExplicit: Bool): DirectoryString {
    return getInstance(ASN1Util.getTaggedChoiceBaseObject(taggedObject, declaredExplicit, "DirectoryString"))
    }

    public func getString(): String {
    return string.getString()
    }

    public func toString(): String {
    return string.getString()
    }

    public func toASN1Primitive(): ASN1Primitive {
    return ((ASN1Encodable)string).toASN1Primitive()
    }

}