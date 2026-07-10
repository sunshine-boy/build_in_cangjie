// EccP384CurvePoint.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.EccP384CurvePoint
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::util::Arrays

class EccP384CurvePoint {

    static public func getInstance(object: Any): EccP384CurvePoint {
    if (object instanceof EccP384CurvePoint)        {
            return (EccP384CurvePoint) {
        object
    }
    if (object != null)        {
            return new EccP384CurvePoint(ASN1TaggedObject.getContextInstance(object)) {
    }
    return null
    }

    static public func xOnly(value: ASN1OctetString): EccP384CurvePoint {
    return EccP384CurvePoint(xonly, value)
    }

    static public func fill(): EccP384CurvePoint {
    return EccP384CurvePoint(fill, DERNull.INSTANCE)
    }

    static public func compressedY0(octetString: ASN1OctetString): EccP384CurvePoint {
    return EccP384CurvePoint(compressedY0, octetString)
    }

    static public func compressedY1(octetString: ASN1OctetString): EccP384CurvePoint {
    return EccP384CurvePoint(compressedY1, octetString)
    }

    static public func uncompressedP384(point384: Point384): EccP384CurvePoint {
    return EccP384CurvePoint(uncompressedP384, point384)
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func getEccP384CurvePoint(): ASN1Encodable {
    return eccP384CurvePoint
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, eccP384CurvePoint)
    }

    public func getEncodedPoint(): Array<Int8> {
    var key: Array<Int8>
    match (choice)        {
        case compressedY0:
        {
            byte[] originalKey = DEROctetString.getInstance(eccP384CurvePoint).getOctets();
            key = new byte[originalKey.size + 1];
            key[0] = 0x02;
            Array::copyOf(originalKey,  originalKey.size);
        }
        break;
        case compressedY1:
        {
            byte[] originalKey = DEROctetString.getInstance(eccP384CurvePoint).getOctets();
            key = new byte[originalKey.size + 1];
            key[0] = 0x03;
            Array::copyOf(originalKey,  originalKey.size);
        }
        break;
        case uncompressedP384:
            ASN1Sequence sequence = ASN1Sequence.getInstance(eccP384CurvePoint);
            byte[] x = DEROctetString.getInstance(sequence.getObjectAt(0)).getOctets();
            byte[] y = DEROctetString.getInstance(sequence.getObjectAt(1)).getOctets();
            key = Arrays.concatenate(new byte[]{0x04}, x, y);
            break;
        case xonly:
            throw new IllegalStateException("x Only not implemented");
        default:
            throw new IllegalStateException("unknown point choice") {
    }
    return key
    }

}