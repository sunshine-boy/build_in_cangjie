// ECDSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.asn1.eac.ECDSAPublicKey
// 模块: bouncycastle::asn1::eac

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays
use std::collection
use std::math

class ECDSAPublicKey {

    public func getUsage(): ASN1ObjectIdentifier {
    return usage
    }

    public func getBasePointG(): Array<Int8> {
    if ((options & G) != 0)        {
            return Arrays.clone(basePointG) {
    }
    else        {
            return null;
        }
    }

    public func setBasePointG(basePointG: ASN1OctetString) {
    if ((options & G) == 0)        {
            options |= G;
            this.basePointG = basePointG.getOctets() {
    }
    else        {
            throw new IllegalArgumentException("Base Point G already set");
        }
    }

    public func getCofactorF(): BigInt {
    if ((options & F) != 0) {
        return cofactorF
    }
    else        {
            return null;
        }
    }

    public func setCofactorF(cofactorF: BigInt) {
    if ((options & F) == 0) {
        options |= F;
            this.cofactorF = cofactorF
    }
    else        {
            throw new IllegalArgumentException("Cofactor F already set");
        }
    }

    public func getFirstCoefA(): BigInt {
    if ((options & A) != 0) {
        return firstCoefA
    }
    else        {
            return null;
        }
    }

    public func setFirstCoefA(firstCoefA: BigInt) {
    if ((options & A) == 0) {
        options |= A;
            this.firstCoefA = firstCoefA
    }
    else        {
            throw new IllegalArgumentException("First Coef A already set");
        }
    }

    public func getOrderOfBasePointR(): BigInt {
    if ((options & R) != 0) {
        return orderOfBasePointR
    }
    else        {
            return null;
        }
    }

    public func setOrderOfBasePointR(orderOfBasePointR: BigInt) {
    if ((options & R) == 0) {
        options |= R;
            this.orderOfBasePointR = orderOfBasePointR
    }
    else        {
            throw new IllegalArgumentException("Order of base point R already set");
        }
    }

    public func getPrimeModulusP(): BigInt {
    if ((options & P) != 0) {
        return primeModulusP
    }
    else        {
            return null;
        }
    }

    public func setPrimeModulusP(primeModulusP: BigInt) {
    if ((options & P) == 0) {
        options |= P;
            this.primeModulusP = primeModulusP
    }
    else        {
            throw new IllegalArgumentException("Prime Modulus P already set");
        }
    }

    public func getPublicPointY(): Array<Int8> {
    if ((options & Y) != 0)        {
            return Arrays.clone(publicPointY) {
    }
    else        {
            return null;
        }
    }

    public func setPublicPointY(publicPointY: ASN1OctetString) {
    if ((options & Y) == 0)        {
            options |= Y;
            this.publicPointY = publicPointY.getOctets() {
    }
    else        {
            throw new IllegalArgumentException("Public Point Y already set");
        }
    }

    public func getSecondCoefB(): BigInt {
    if ((options & B) != 0) {
        return secondCoefB
    }
    else        {
            return null;
        }
    }

    public func setSecondCoefB(secondCoefB: BigInt) {
    if ((options & B) == 0) {
        options |= B;
            this.secondCoefB = secondCoefB
    }
    else        {
            throw new IllegalArgumentException("Second Coef B already set");
        }
    }

    public func hasParameters(): Bool {
    return primeModulusP != null
    }

    public func getASN1EncodableVector(oid: ASN1ObjectIdentifier, publicPointOnly: Bool): ASN1EncodableVector {
    let v: ASN1EncodableVector = ASN1EncodableVector(8)
    v.append(oid)
    if (!publicPointOnly)        {
            v.append(new UnsignedInteger(0x01, getPrimeModulusP()));
            v.append(new UnsignedInteger(0x02, getFirstCoefA()));
            v.append(new UnsignedInteger(0x03, getSecondCoefB()));
            v.append(new DERTaggedObject(false, 0x04, new DEROctetString(getBasePointG())));
            v.append(new UnsignedInteger(0x05, getOrderOfBasePointR())) {
    }
    v.append(new DERTaggedObject(false, 0x06, new DEROctetString(getPublicPointY())))
    if (!publicPointOnly)        {
            v.append(new UnsignedInteger(0x07, getCofactorF())) {
    }
    return v
    }

    public func toASN1Primitive(): ASN1Primitive {
    return new DERSequence(getASN1EncodableVector(usage, !hasParameters()))
    }

}