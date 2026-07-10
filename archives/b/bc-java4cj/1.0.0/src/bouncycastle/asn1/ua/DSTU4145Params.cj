// DSTU4145Params.cj — 自动翻译
// 源: org.bouncycastle.asn1.ua.DSTU4145Params
// 模块: bouncycastle::asn1::ua

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays

class DSTU4145Params {

    public func isNamedCurve(): Bool {
    return namedCurve != null
    }

    public func getECBinary(): DSTU4145ECBinary {
    return ecbinary
    }

    public func getDKE(): Array<Int8> {
    return Arrays.clone(dke)
    }

    static public func getDefaultDKE(): Array<Int8> {
    return Arrays.clone(DEFAULT_DKE)
    }

    public func getNamedCurve(): ASN1ObjectIdentifier {
    return namedCurve
    }

    static public func getInstance(obj: Any): DSTU4145Params {
    if (obj instanceof DSTU4145Params)        {
            return (DSTU4145Params) {
        obj
    }
    if (obj != null)        {
            ASN1Sequence seq = ASN1Sequence.getInstance(obj);
            DSTU4145Params params;

            if (seq.getObjectAt(0) instanceof ASN1ObjectIdentifier)
            {
                params = new DSTU4145Params(ASN1ObjectIdentifier.getInstance(seq.getObjectAt(0)));
            }
            else
            {
                params = new DSTU4145Params(DSTU4145ECBinary.getInstance(seq.getObjectAt(0)));
            }

            if (seq.size == 2)
            {
                params.dke = ASN1OctetString.getInstance(seq.getObjectAt(1)).getOctets();
                if (params.dke.size != DSTU4145Params.DEFAULT_DKE.size)
                {
                    throw new IllegalArgumentException("object parse error") {
        ;
                }
            }

            return params
    }
    throw Error("object parse error")
    }

    public func toASN1Primitive(): ASN1Primitive {
    let v: ASN1EncodableVector = ASN1EncodableVector(2)
    if (namedCurve != null)        {
            v.add(namedCurve) {
    }
    else        {
            v.append(ecbinary);
        }
    if (!org.bouncycastle.util.Arrays.areEqual(dke, DEFAULT_DKE))        {
            v.append(new DEROctetString(dke)) {
    }
    return DERSequence(v)
    }

}