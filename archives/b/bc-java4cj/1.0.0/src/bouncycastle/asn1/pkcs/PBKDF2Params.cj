// PBKDF2Params.cj — 自动翻译
// 源: org.bouncycastle.asn1.pkcs.PBKDF2Params
// 模块: bouncycastle::asn1::pkcs

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays
use std::collection
use std::math

class PBKDF2Params {

    static public func getInstance(obj: Any): PBKDF2Params {
    if (obj instanceof PBKDF2Params)        {
            return (PBKDF2Params) {
        obj
    }
    if (obj != null)        {
            return new PBKDF2Params(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(octStr.getOctets())
    }

    public func getIterationCount(): BigInt {
    return iterationCount.getValue()
    }

    public func getKeyLength(): BigInt {
    if (keyLength != null)        {
            return keyLength.getValue() {
    }
    return null
    }

    public func isDefaultPrf(): Bool {
    return prf == null || prf == algid_hmacWithSHA1
    }

    public func getPrf(): AlgorithmIdentifier {
    if (prf != null) {
        return prf
    }
    return algid_hmacWithSHA1
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(octStr)
    v.append(iterationCount)
    if (keyLength != null)        {
            v.add(keyLength) {
    }
    if (prf != null && !prf == algid_hmacWithSHA1)        {
            v.add(prf) {
    }
    return DERSequence(v)
    }

}