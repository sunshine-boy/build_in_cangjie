// Opaque.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ieee1609dot2.Opaque
// 模块: bouncycastle::oer::its::ieee1609dot2

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::DEROctetString
use bouncycastle::oer::Element
use bouncycastle::oer::OERInputStream
use bouncycastle::util::Arrays
use std
use std::io
use std::security

class Opaque {

    static public func getInstance(src: Any): Opaque {
    if (src instanceof Opaque)        {
            return (Opaque) {
        src
    }
    if (src != null)        {
            return new Opaque(ASN1OctetString.getInstance(src)) {
    }
    return null
    }

    public func toASN1Primitive(): ASN1Primitive {
    return DEROctetString(content)
    }

    public func getContent(): Array<Int8> {
    return content
    }

    public func getInputStream(): InputStream {
    return ByteArrayInputStream(content)
    }

    public func run(): T {
    try                {
                    ASN1Encodable value = OERInputStream.parse(src.content, definition);
                    Method m = type.getMethod("getInstance", Object.class);
                    return type.cast(m.invoke(null, value));
                }
    catch (Exception ex)                {
                    throw new IllegalStateException("could not invoke getInstance on type " + ex.getMessage(), ex);
                }
    }

}