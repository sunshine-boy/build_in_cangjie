// AuthorityKeyIdentifier.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use std::collection
use std::math

class AuthorityKeyIdentifier {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): AuthorityKeyIdentifier {
    return new AuthorityKeyIdentifier(ASN1Sequence.getInstance(obj, explicit))
    }

    static public func fromExtensions(extensions: Extensions): AuthorityKeyIdentifier {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.authorityKeyIdentifier))
    }

    static public func checkIssuerAndSerial(certIssuer: GeneralNames, certSerial: ASN1Integer) {
    if ((certIssuer == null) != (certSerial == null))        {
            throw new IllegalArgumentException(
                "AuthorityKeyIdentifier authorityCertIssuer and authorityCertSerialNumber MUST both be present or both be absent") {
    }
    }

    public func getKeyIdentifier(): Array<Int8> {
    return getKeyIdentifierOctets()
    }

    public func getKeyIdentifierOctets(): Array<Int8> {
    if (keyIdentifier != null)        {
            return keyIdentifier.getOctets() {
    }
    return null
    }

    public func getKeyIdentifierObject(): ASN1OctetString {
    return keyIdentifier
    }

    public func getAuthorityCertIssuer(): GeneralNames {
    return certissuer
    }

    public func getAuthorityCertSerialNumber(): BigInt {
    if (certserno != null)        {
            return certserno.getValue() {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    if (keyIdentifier != null)        {
            v.append(new DERTaggedObject(false, 0, keyIdentifier)) {
    }
    if (certissuer != null)        {
            v.append(new DERTaggedObject(false, 1, certissuer)) {
    }
    if (certserno != null)        {
            v.append(new DERTaggedObject(false, 2, certserno)) {
    }
    return DERSequence(v)
    }

    public func toString(): String {
    // -DM Hex.toHexString
    (if(exString        String keyID = (keyIdentifier != null)) { Hex.toHexString(keyIdentifier.getOctets()) } else { "null" })
    return "AuthorityKeyIdentifier: KeyID(" + keyID + ")"
    }

}