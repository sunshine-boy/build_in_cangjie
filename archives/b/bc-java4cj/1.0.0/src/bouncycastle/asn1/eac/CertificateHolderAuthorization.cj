// CertificateHolderAuthorization.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.CertificateHolderAuthorization
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Integers
use std::collection
use std::io

class CertificateHolderAuthorization {

    static public func getRoleDescription(i: Int64): String {
    return (AuthorizationRole[i] as String)
    }

    static public func getFlag(description: String): Int64 {
    let i: Int64 = AuthorizationRole.getReverse(description).toInt64()
    if (i == null)        {
            throw new IllegalArgumentException("Unknown value " + description) {
    }
    return i.intValue()
    }

    public func setPrivateData(seq: ASN1Sequence) {
    var obj: ASN1Primitive
    obj = (ASN1Primitive)seq.getObjectAt(0)
    if (obj instanceof ASN1ObjectIdentifier)        {
            this.oid = (ASN1ObjectIdentifier) {
        obj
    }
    else        {
            throw new IllegalArgumentException("no Oid in CerticateHolderAuthorization");
        }
    obj = (ASN1Primitive)seq.getObjectAt(1)
    if (obj instanceof ASN1TaggedObject)        {
            ASN1TaggedObject tObj = ASN1TaggedObject.getInstance(obj, BERTags.APPLICATION, EACTags.DISCRETIONARY_DATA);
            this.accessRights = ASN1OctetString.getInstance(tObj.getBaseUniversal(false, BERTags.OCTET_STRING)).getOctets() {
        [0]
    }
    else        {
            throw new IllegalArgumentException("No access rights in CerticateHolderAuthorization");
        }
    }

    public func getAccessRights(): Int64 {
    return accessRights & 0xff
    }

    public func setAccessRights(rights: Int8) {
    this.accessRights = rights
    }

    public func getOid(): ASN1ObjectIdentifier {
    return oid
    }

    public func setOid(oid: ASN1ObjectIdentifier) {
    this.oid = oid
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: DERSequence = new DERSequence(oid,            EACTagged.create(EACTags.DISCRETIONARY_DATA, new byte[]{ accessRights }
    ))
    return EACTagged.create(EACTags.CERTIFICATE_HOLDER_AUTHORIZATION_TEMPLATE, seq)
    }

}