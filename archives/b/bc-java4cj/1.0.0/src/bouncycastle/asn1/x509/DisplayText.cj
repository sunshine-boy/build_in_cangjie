// DisplayText.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.DisplayText
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BMPString
use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1String
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::ASN1VisibleString
use bouncycastle::asn1::DERBMPString
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::DERVisibleString

class DisplayText {

    static public func getInstance(obj: Any): DisplayText {
    if (obj instanceof ASN1String)      {
          return new DisplayText((ASN1String)obj) {
    }
    else if (obj == null || obj instanceof DisplayText)      {
          return (DisplayText)obj;
      }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    return (contents as ASN1Primitive)
    }

    public func getString(): String {
    return contents.getString()
    }

}