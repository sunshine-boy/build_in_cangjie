// PbkdMacIntegrityCheck.cj — 自动翻译
// 源: org.bouncycastle.asn1.bc.PbkdMacIntegrityCheck
// 模块: bouncycastle::asn1::bc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::pkcs::KeyDerivationFunc
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Arrays

class PbkdMacIntegrityCheck {

    static public func getInstance(o: Any): PbkdMacIntegrityCheck {
    if (o instanceof PbkdMacIntegrityCheck)        {
            return (PbkdMacIntegrityCheck) {
        o
    }
    else if (o != null)        {
            return new PbkdMacIntegrityCheck(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getMacAlgorithm(): AlgorithmIdentifier {
    return macAlgorithm
    }

    public func getPbkdAlgorithm(): KeyDerivationFunc {
    return pbkdAlgorithm
    }

    public func getMac(): Array<Int8> {
    return Arrays.clone(mac.getOctets())
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(macAlgorithm)
    v.append(pbkdAlgorithm)
    v.append(mac)
    return DERSequence(v)
    }

}