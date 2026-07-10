// BiometricData.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.qualified.BiometricData
// 模块: bouncycastle::asn1::x509::qualified

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1IA5String
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERIA5String
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class BiometricData {

    static public func getInstance(obj: Any): BiometricData {
    if (obj instanceof BiometricData)        {
            return (BiometricData) {
        obj
    }
    if (obj != null)        {
            return new BiometricData(ASN1Sequence.getInstance(obj)) {
    }
    return null
    }

    public func getTypeOfBiometricData(): TypeOfBiometricData {
    return typeOfBiometricData
    }

    public func getHashAlgorithm(): AlgorithmIdentifier {
    return hashAlgorithm
    }

    public func getBiometricDataHash(): ASN1OctetString {
    return biometricDataHash
    }

    public func getSourceDataUri(): DERIA5String {
    return (if((null == sourceDataUri || sourceDataUri is DERIA5String)) { (sourceDataUri as DERIA5String) } else { new DERIA5String(sourceDataUri.getString(), false) })
    }

    public func getSourceDataUriIA5(): ASN1IA5String {
    return sourceDataUri
    }

    public func toASN1Primitive(): ASN1Primitive {
    let seq: ASN1EncodableVector = ASN1EncodableVector(4)
    seq.append(typeOfBiometricData)
    seq.append(hashAlgorithm)
    seq.append(biometricDataHash)
    if (sourceDataUri != null)        {
            seq.add(sourceDataUri) {
    }
    return DERSequence(seq)
    }

}