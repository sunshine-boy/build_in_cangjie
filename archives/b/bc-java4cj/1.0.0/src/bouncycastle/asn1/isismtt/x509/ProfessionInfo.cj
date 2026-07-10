// ProfessionInfo.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.ProfessionInfo
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::DirectoryString
use std::collection

class ProfessionInfo {

    static public func getInstance(obj: Any): ProfessionInfo {
    if (obj == null || obj instanceof ProfessionInfo)        {
            return (ProfessionInfo) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new ProfessionInfo((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(5)
    if (namingAuthority != null)        {
            vec.append(new DERTaggedObject(true, 0, namingAuthority)) {
    }
    vec.append(professionItems)
    if (professionOIDs != null)        {
            vec.add(professionOIDs) {
    }
    if (registrationNumber != null)        {
            vec.append(new DERPrintableString(registrationNumber, true)) {
    }
    if (addProfessionInfo != null)        {
            vec.add(addProfessionInfo) {
    }
    return DERSequence(vec)
    }

    public func getAddProfessionInfo(): ASN1OctetString {
    return addProfessionInfo
    }

    public func getNamingAuthority(): NamingAuthority {
    return namingAuthority
    }

    public func getProfessionItems(): Array<DirectoryString> {
    let items: Array<DirectoryString> = Array<DirectoryString>(professionItems.size)
    let count: Int64 = 0
    var e = professionItems.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            items[count++] = DirectoryString.getInstance(e.nextElement(
    }
    return items
    }

    public func getProfessionOIDs(): Array<ASN1ObjectIdentifier> {
    if (professionOIDs == null) {
        return Array<ASN1ObjectIdentifier>(0)
    }
    let oids: Array<ASN1ObjectIdentifier> = Array<ASN1ObjectIdentifier>(professionOIDs.size)
    let count: Int64 = 0
    var e = professionOIDs.getObjects()
    while (e.hasMoreElements()) {
        )
        )        {
            oids[count++] = ASN1ObjectIdentifier.getInstance(e.nextElement(
    }
    return oids
    }

    public func getRegistrationNumber(): String {
    return registrationNumber
    }

}