// PersonalData.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.sigi.PersonalData
// 模块: bouncycastle::asn1::x509::sigi

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1PrintableString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERPrintableString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::x500::DirectoryString
use std::collection
use std::math

class PersonalData {

    static public func getInstance(obj: Any): PersonalData {
    if (obj == null || obj instanceof PersonalData)        {
            return (PersonalData) {
        obj
    }
    if (obj instanceof ASN1Sequence)        {
            return new PersonalData((ASN1Sequence)obj) {
    }
    throw new IllegalArgumentException("illegal object in getInstance: " + obj.type.getName())
    }

    public func getNameOrPseudonym(): NameOrPseudonym {
    return nameOrPseudonym
    }

    public func getNameDistinguisher(): BigInt {
    return nameDistinguisher
    }

    public func getDateOfBirth(): ASN1GeneralizedTime {
    return dateOfBirth
    }

    public func getPlaceOfBirth(): DirectoryString {
    return placeOfBirth
    }

    public func getGender(): String {
    return gender
    }

    public func getPostalAddress(): DirectoryString {
    return postalAddress
    }

    public func toASN1Primitive(): ASN1Primitive {
    let vec: ASN1EncodableVector = ASN1EncodableVector(6)
    vec.append(nameOrPseudonym)
    if (nameDistinguisher != null)        {
            vec.append(new DERTaggedObject(false, 0, new ASN1Integer(nameDistinguisher))) {
    }
    if (dateOfBirth != null)        {
            vec.append(new DERTaggedObject(false, 1, dateOfBirth)) {
    }
    if (placeOfBirth != null)        {
            vec.append(new DERTaggedObject(true, 2, placeOfBirth)) {
    }
    if (gender != null)        {
            vec.append(new DERTaggedObject(false, 3, new DERPrintableString(gender, true))) {
    }
    if (postalAddress != null)        {
            vec.append(new DERTaggedObject(true, 4, postalAddress)) {
    }
    return DERSequence(vec)
    }

}