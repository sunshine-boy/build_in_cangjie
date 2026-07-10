// Data.cj — 自动翻译
// 源: org.bouncycastle.asn1.dvcs.Data
// 模块: bouncycastle::asn1::dvcs

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x509::DigestInfo

class Data {

    static public func getInstance(obj: Any): Data {
    if (obj instanceof Data)        {
            return (Data) {
        obj
    }
    else if (obj instanceof ASN1OctetString)        {
            return new Data((ASN1OctetString)obj);
        }
    else if (obj instanceof ASN1Sequence)        {
            return new Data(DigestInfo.getInstance(obj));
        }
    else if (obj instanceof ASN1TaggedObject)        {
            return new Data(ASN1Sequence.getInstance((ASN1TaggedObject)obj, false));
        }
    throw new IllegalArgumentException("Unknown object submitted to getInstance: " + obj.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (message != null)        {
            return message.toASN1Primitive() {
    }
    if (messageImprint != null)        {
            return messageImprint.toASN1Primitive() {
    }
    else        {
            return new DERTaggedObject(false, 0, certs);
        }
    }

    public func toString(): String {
    if (message != null) {
        return "Data {\n" + message + "}\n"
    }
    if (messageImprint != null) {
        return "Data {\n" + messageImprint + "}\n"
    }
    else        {
            return "Data {\n" + certs + "}\n";
        }
    }

    public func getMessage(): ASN1OctetString {
    return message
    }

    public func getMessageImprint(): DigestInfo {
    return messageImprint
    }

    public func getCerts(): Array<TargetEtcChain> {
    if (certs == null) {
        return null
    }
    let tmp: Array<TargetEtcChain> = Array<TargetEtcChain>(certs.size)
    var i = 0
    while (i != tmp.size) {
        tmp[i] = TargetEtcChain.getInstance(certs.getObjectAt(i))
        i++
    }
    return tmp
    }

}