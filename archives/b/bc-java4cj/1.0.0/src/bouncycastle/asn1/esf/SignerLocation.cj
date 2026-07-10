// SignerLocation.cj — 自动翻译
// 源: org.bouncycastle.asn1.esf.SignerLocation
// 模块: bouncycastle::asn1::esf

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::DERUTF8String
use bouncycastle::asn1::x500::DirectoryString
use std::collection

class SignerLocation {

    static public func getInstance(obj: Any): SignerLocation {
    if (obj == null || obj instanceof SignerLocation)        {
            return (SignerLocation) {
        obj
    }
    return new SignerLocation(ASN1Sequence.getInstance(obj))
    }

    public func getCountry(): DirectoryString {
    return countryName
    }

    public func getLocality(): DirectoryString {
    return localityName
    }

    public func getPostal(): Array<DirectoryString> {
    if (postalAddress == null) {
        return null
    }
    let dirStrings: Array<DirectoryString> = Array<DirectoryString>(postalAddress.size)
    var i = 0
    while (i != dirStrings.size) {
        dirStrings[i] = DirectoryString.getInstance(postalAddress.getObjectAt(i))
        i++
    }
    return dirStrings
    }

    public func getCountryName(): DERUTF8String {
    if (countryName == null) {
        return null
    }
    return new DERUTF8String(getCountry().getString())
    }

    public func getLocalityName(): DERUTF8String {
    if (localityName == null) {
        return null
    }
    return new DERUTF8String(getLocality().getString())
    }

    public func getPostalAddress(): ASN1Sequence {
    return postalAddress
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (countryName != null)        {
            v.append(new DERTaggedObject(true, 0, countryName)) {
    }
    if (localityName != null)        {
            v.append(new DERTaggedObject(true, 1, localityName)) {
    }
    if (postalAddress != null)        {
            v.append(new DERTaggedObject(true, 2, postalAddress)) {
    }
    return DERSequence(v)
    }

}