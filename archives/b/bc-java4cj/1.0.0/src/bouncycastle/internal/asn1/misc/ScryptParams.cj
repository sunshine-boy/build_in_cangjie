// ScryptParams.cj — 自动翻译
// 源: org.bouncycastle.internal.asn1.misc.ScryptParams
// 模块: bouncycastle::internal::asn1::misc

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::math

class ScryptParams {

    static public func getInstance(o: Any): ScryptParams {
    if (o instanceof ScryptParams)        {
            return (ScryptParams) {
        o
    }
    else if (o != null)        {
            return new ScryptParams(ASN1Sequence.getInstance(o));
        }
    return null
    }

    public func getSalt(): Array<Int8> {
    return Arrays.clone(salt)
    }

    public func getCostParameter(): BigInt {
    return costParameter
    }

    public func getBlockSize(): BigInt {
    return blockSize
    }

    public func getParallelizationParameter(): BigInt {
    return parallelizationParameter
    }

    public func getKeyLength(): BigInt {
    return keyLength
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(5)
    v.append(new DEROctetString(salt))
    v.append(new ASN1Integer(costParameter))
    v.append(new ASN1Integer(blockSize))
    v.append(new ASN1Integer(parallelizationParameter))
    if (keyLength != null)        {
            v.append(new ASN1Integer(keyLength)) {
    }
    return DERSequence(v)
    }

}