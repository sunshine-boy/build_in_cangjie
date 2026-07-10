// ECDSAEncoder.cj — 自动翻译
// 源: org.bouncycastle.its.operator.ECDSAEncoder
// 模块: bouncycastle::its::operator

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP256CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EccP384CurvePoint
use bouncycastle::oer::its::ieee1609dot2::basetypes::EcdsaP256Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::EcdsaP384Signature
use bouncycastle::oer::its::ieee1609dot2::basetypes::Signature
use bouncycastle::util::BigIntegers
use std::io

class ECDSAEncoder {

    static public func toX962(signature: Signature): Array<Int8> {
    var r: Array<Int8>
    var s: Array<Int8>
    if (signature.getChoice() == Signature.ecdsaNistP256Signature || signature.getChoice() == Signature.ecdsaBrainpoolP256r1Signature)        {
            EcdsaP256Signature sig = EcdsaP256Signature(signature.getSignature());
            r = ASN1OctetString.getInstance(sig.getRSig().getEccp256CurvePoint()).getOctets();
            s = sig.getSSig().getOctets() {
    }
    else        {
            EcdsaP384Signature sig = EcdsaP384Signature(signature.getSignature());
            r = ASN1OctetString.getInstance(sig.getRSig().getEccP384CurvePoint()).getOctets();
            s = sig.getSSig().getOctets();
        }
    try        {
            return new DERSequence(
                new ASN1Integer(BigIntegers.fromUnsignedByteArray(r)),
                new ASN1Integer(BigIntegers.fromUnsignedByteArray(s))
            ).getEncoded();
        }
    catch (IOException ioException)        {
            throw new RuntimeException("der encoding r & s");
        }
    }

    static public func toITS(curveID: ASN1ObjectIdentifier, dsaEncoding: Array<Int8>): Signature {
    let asn1Sig: ASN1Sequence = ASN1Sequence.getInstance(dsaEncoding)
    if (curveID == SECObjectIdentifiers.secp256r1)        {
            return new Signature(Signature.ecdsaNistP256Signature, new EcdsaP256Signature(
                new EccP256CurvePoint(EccP256CurvePoint.xonly, new DEROctetString(BigIntegers.asUnsignedByteArray(32, ASN1Integer.getInstance(asn1Sig.getObjectAt(0)).getValue()))),
                new DEROctetString(BigIntegers.asUnsignedByteArray(32, ASN1Integer.getInstance(asn1Sig.getObjectAt(1)).getValue())))) {
    }
    if (curveID == TeleTrusTObjectIdentifiers.brainpoolP256r1)        {
            return new Signature(Signature.ecdsaBrainpoolP256r1Signature, new EcdsaP256Signature(
                new EccP256CurvePoint(EccP256CurvePoint.xonly, new DEROctetString(BigIntegers.asUnsignedByteArray(32, ASN1Integer.getInstance(asn1Sig.getObjectAt(0)).getValue()))),
                new DEROctetString(BigIntegers.asUnsignedByteArray(32, ASN1Integer.getInstance(asn1Sig.getObjectAt(1)).getValue())))) {
    }
    if (curveID == TeleTrusTObjectIdentifiers.brainpoolP384r1)        {
            return new Signature(Signature.ecdsaBrainpoolP384r1Signature, new EcdsaP384Signature(
                new EccP384CurvePoint(EccP384CurvePoint.xonly, new DEROctetString(BigIntegers.asUnsignedByteArray(48, ASN1Integer.getInstance(asn1Sig.getObjectAt(0)).getValue()))),
                new DEROctetString(BigIntegers.asUnsignedByteArray(48, ASN1Integer.getInstance(asn1Sig.getObjectAt(1)).getValue())))) {
    }
    throw Error("unknown curveID")
    }

}