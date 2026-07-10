// PKIArchiveOptions.cj — 自动翻译
// 源: org.bouncycastle.asn1.crmf.PKIArchiveOptions
// 模块: bouncycastle::asn1::crmf

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERTaggedObject

class PKIArchiveOptions {

    static public func getInstance(o: Any): PKIArchiveOptions {
    if (o == null || o instanceof PKIArchiveOptions)        {
            return (PKIArchiveOptions) {
        o
    }
    else if (o instanceof ASN1TaggedObject)        {
            return new PKIArchiveOptions(ASN1TaggedObject.getContextInstance(o));
        }
    throw Error("unknown object: " + o)
    }

    public func getType(): Int64 {
    if ((value is EncryptedKey)) {
        return encryptedPrivKey
    }
    if ((value is ASN1OctetString)) {
        return keyGenParameters
    }
    return archiveRemGenPrivKey
    }

    public func getValue(): ASN1Encodable {
    return value
    }

    public func toASN1Primitive(): ASN1Primitive {
    if (value instanceof EncryptedKey)        {
            return new DERTaggedObject(true, encryptedPrivKey, value) {
        ;  // choice
    }
    if (value instanceof ASN1OctetString)        {
            return new DERTaggedObject(false, keyGenParameters, value) {
    }
    return DERTaggedObject(false, archiveRemGenPrivKey, value)
    }

}