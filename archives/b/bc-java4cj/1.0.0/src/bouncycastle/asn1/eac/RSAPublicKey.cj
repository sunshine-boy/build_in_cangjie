// RSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.RSAPublicKey
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use std::collection
use std::math

class RSAPublicKey {

    public func getUsage(): ASN1ObjectIdentifier {
    return usage
    }

    public func getModulus(): BigInt {
    return modulus
    }

    public func getPublicExponent(): BigInt {
    return exponent
    }

    public func setModulus(modulus: UnsignedInteger) {
    if ((valid & modulusValid) == 0)        {
            valid |= modulusValid;
            this.modulus = modulus.getValue() {
    }
    else        {
            throw new IllegalArgumentException("Modulus already set");
        }
    }

    public func setExponent(exponent: UnsignedInteger) {
    if ((valid & exponentValid) == 0)        {
            valid |= exponentValid;
            this.exponent = exponent.getValue() {
    }
    else        {
            throw new IllegalArgumentException("Exponent already set");
        }
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(usage)
    v.append(new UnsignedInteger(0x01, getModulus()))
    v.append(new UnsignedInteger(0x02, getPublicExponent()))
    return DERSequence(v)
    }

}