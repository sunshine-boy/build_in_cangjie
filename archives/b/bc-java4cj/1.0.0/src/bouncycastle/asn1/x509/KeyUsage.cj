// KeyUsage.cj — 自动翻译
// 源: org.bouncycastle.asn1.x509.KeyUsage
// 模块: bouncycastle::asn1::x509

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DERBitString

class KeyUsage {

    static public func getInstance(obj: Any): KeyUsage {
    if (obj instanceof KeyUsage)        {
            return (KeyUsage) {
        obj
    }
    else if (obj != null)        {
            return new KeyUsage(ASN1BitString.getInstance(obj));
        }
    return null
    }

    static public func fromExtensions(extensions: Extensions): KeyUsage {
    return getInstance(Extensions.getExtensionParsedValue(extensions, Extension.keyUsage))
    }

    public func hasUsages(usages: Int64): Bool {
    return (bitString.intValue() & usages) == usages
    }

    public func getBytes(): Array<Int8> {
    return bitString.getBytes()
    }

    public func getPadBits(): Int64 {
    return bitString.getPadBits()
    }

    public func toString(): String {
    let data: Array<Int8> = bitString.getBytes()
    if (data.size == 1)        {
            return "KeyUsage: 0x" + Integer.toHexString(data[0] & 0xff) {
    }
    return "KeyUsage: 0x" + (data[1] & 0xff.toHexString() << 8 | (data[0] & 0xff))
    }

    public func toASN1Primitive(): ASN1Primitive {
    return bitString
    }

}