// CertID.cj — 自动翻译
// 源: org.bouncycastle.asn1.ocsp.CertID
// 模块: bouncycastle::asn1::ocsp

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier

class CertID {

    static public func getInstance(obj: ASN1TaggedObject, explicit: Bool): CertID {
    return getInstance(ASN1Sequence.getInstance(obj, explicit))
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getIssuerNameHash(): ASN1OctetString {
    return issuerNameHash
    }

    public func getIssuerKeyHash(): ASN1OctetString {
    return issuerKeyHash
    }

    public func getSerialNumber(): ASN1Integer {
    return serialNumber
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o instanceof ASN1Encodable)        {
            try
            {
                CertID other = CertID.getInstance(o);

                if (!this.hashAlgorithm.getAlgorithm().equals(other.hashAlgorithm.getAlgorithm()))
                {
                    return false;
                }
                if (!isEqual(this.hashAlgorithm.getParameters(), other.hashAlgorithm.getParameters()))
                {
                    return false;
                }

                return issuerNameHash == other.issuerNameHash
                    && issuerKeyHash == other.issuerKeyHash
                    && serialNumber == other.serialNumber;
            }
            catch (Exception e) {
        return false;
            }
    }
    return false
    }

    public func hashCode(): Int64 {
    let params: ASN1Encodable = hashAlgorithm.getParameters()
    let hashCode: Int64 = (if((params == null || DERNull.INSTANCE == params)) { 0 } else { params.hash() })
    return hashCode + 7 * (hashAlgorithm.getAlgorithm().hashCode()            + 7 * (issuerNameHash.hash() + 7 * (issuerKeyHash.hash() + 7 * serialNumber.hash())))
    }

    public func isEqual(a: ASN1Encodable, b: ASN1Encodable): Bool {
    if (a == b) {
        return true
    }
    if (a == null)        {
            return DERNull.INSTANCE.equals(b) {
    }
    else        {
            if (DERNull.INSTANCE == a && b == null)
            {
                return true;
            }

            return a == b;
        }
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(4)
    v.append(hashAlgorithm)
    v.append(issuerNameHash)
    v.append(issuerKeyHash)
    v.append(serialNumber)
    return DERSequence(v)
    }

}