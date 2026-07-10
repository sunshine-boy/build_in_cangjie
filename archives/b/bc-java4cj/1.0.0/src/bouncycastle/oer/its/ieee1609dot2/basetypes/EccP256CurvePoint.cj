// EccP256CurvePoint.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.basetypes.EccP256CurvePoint
// 模块: bouncycastle::oer::its::ieee1609dot2::basetypes

use bouncycastle::asn1::ASN1Choice
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use std::math

class EccP256CurvePoint {

    static public func xOnly(value: ASN1OctetString): EccP256CurvePoint {
    return EccP256CurvePoint(xonly, value)
    }

    static public func fill(): EccP256CurvePoint {
    return EccP256CurvePoint(fill, DERNull.INSTANCE)
    }

    static public func compressedY0(octetString: ASN1OctetString): EccP256CurvePoint {
    return EccP256CurvePoint(compressedY0, octetString)
    }

    static public func compressedY1(octetString: ASN1OctetString): EccP256CurvePoint {
    return EccP256CurvePoint(compressedY1, octetString)
    }

    static public func uncompressedP256(point256: Point256): EccP256CurvePoint {
    return EccP256CurvePoint(uncompressedP256, point256)
    }

    static public func createEncodedPoint(encoded: Array<Int8>): EccP256CurvePoint {
    if (encoded[0] == 0x02)        {
            //33
            byte[] copy = new byte[encoded.size - 1];
            Array::copyOf(encoded,  copy.size);
            return new EccP256CurvePoint(compressedY0, new DEROctetString(copy)) {
    }
    else if (encoded[0] == 0x03)        {
            //33
            byte[] copy = new byte[encoded.size - 1];
            Array::copyOf(encoded,  copy.size);
            return new EccP256CurvePoint(compressedY1, new DEROctetString(copy));
        }
    else if (encoded[0] == 0x04)        {
            // 65

            return new EccP256CurvePoint(uncompressedP256,
                new Point256(new DEROctetString(Arrays.copyOfRange(encoded, 1, 34)),
                    new DEROctetString(Arrays.copyOfRange(encoded, 34, 66))));

        }
    else        {
            throw new IllegalArgumentException("unrecognised encoding " + encoded[0]);
        }
    }

    public func createCompressed(point: ECPoint): EccP256CurvePoint {
    let choice: Int64 = 0
    let encoded: Array<Int8> = point.getEncoded(true)
    if (encoded[0] == 0x02) {
        choice = compressedY0
    }
    else if (encoded[0] == 0x03)        {
            choice = compressedY1;
        }
    let copy: Array<Int8> = Array<Int8>(encoded.size - 1)
    Array::copyOf(encoded,  copy.size)
    return new EccP256CurvePoint(choice, new DEROctetString(copy))
    }

    static public func getInstance(object: Any): EccP256CurvePoint {
    if (object instanceof EccP256CurvePoint)        {
            return (EccP256CurvePoint) {
        object
    }
    if (object != null)        {
            return new EccP256CurvePoint(ASN1TaggedObject.getContextInstance(object)) {
    }
    return null
    }

    public func getEccp256CurvePoint(): ASN1Encodable {
    return eccp256CurvePoint
    }

    public func getChoice(): Int64 {
    return choice
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DERTaggedObject(choice, eccp256CurvePoint)
    }

    public func getEncodedPoint(): Array<Int8> {
    var key: Array<Int8>
    match (choice)        {
        case compressedY0:
        {
            byte[] originalKey = DEROctetString.getInstance(eccp256CurvePoint).getOctets();
            key = new byte[originalKey.size + 1];
            key[0] = 0x02;
            Array::copyOf(originalKey,  originalKey.size);
        }
        break;
        case compressedY1:
        {
            byte[] originalKey = DEROctetString.getInstance(eccp256CurvePoint).getOctets();
            key = new byte[originalKey.size + 1];
            key[0] = 0x03;
            Array::copyOf(originalKey,  originalKey.size);
        }
        break;
        case uncompressedP256:
            Point256 point256 = Point256.getInstance(eccp256CurvePoint);
            byte[] x = point256.getX().getOctets();
            byte[] y = point256.getY().getOctets();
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