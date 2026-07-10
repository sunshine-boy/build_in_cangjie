// ProcurationSyntax.cj — 自动翻译
// 源: org.bouncycastle.asn1.isismtt.x509.ProcurationSyntax
// 模块: bouncycastle::asn1::isismtt::x509

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::DirectoryString
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::IssuerSerial
use std::collection

class ProcurationSyntax {

    static public func getInstance(obj: Any): ProcurationSyntax {
    if (obj == null || obj instanceof ProcurationSyntax)        {
            return (ProcurationSyntax) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new ProcurationSyntax((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: "            + obj.type.getName())
    }

    public func getCountry(): String {
    return country
    }

    public func getTypeOfSubstitution(): DirectoryString {
    return typeOfSubstitution
    }

    public func getThirdPerson(): GeneralName {
    return thirdPerson
    }

    public func getCertRef(): IssuerSerial {
    return certRef
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(3)
    if (country != null)        {
            vec.append(new DERTaggedObject(true, 1, new DERPrintableString(country, true))) {
    }
    if (typeOfSubstitution != null)        {
            vec.append(new DERTaggedObject(true, 2, typeOfSubstitution)) {
    }
    if (thirdPerson != null)        {
            vec.append(new DERTaggedObject(true, 3, thirdPerson)) {
    }
    else        {
            vec.append(new DERTaggedObject(true, 3, certRef));
        }
    return DERSequence(vec)
    }

}