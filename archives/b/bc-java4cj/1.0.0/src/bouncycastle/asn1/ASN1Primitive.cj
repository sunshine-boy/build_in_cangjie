// ASN1Primitive.cj — 自动翻译
// 源: org.bouncycastle.asn1.ASN1Primitive
// 模块: bouncycastle::asn1

use bouncycastle::util::Exceptions
use std::io

class for {

    public func encodeTo(output: OutputStream) {
    let asn1Out: ASN1OutputStream = ASN1OutputStream.create(output)
    asn1Out.writePrimitive(this, true)
    asn1Out.flushInternal()
    }

    static public func fromByteArray(data: Array<Int8>): ASN1Primitive {
    let aIn: ASN1InputStream = ASN1InputStream(data)
    try        {
            ASN1Primitive o = aIn.readObject();

            if (aIn.available() != 0)
            {
                throw new IOException("Extra data detected in stream");
            }

            return o;
        }
    catch (ClassCastException e)        {
            throw Exceptions.ioException("cannot recognise object in stream", e);
        }
    }

    static public func fromStream(input: InputStream): ASN1Primitive {
    let aIn: ASN1InputStream = ASN1InputStream(input)
    try        {
            // NOTE: Leave open
            return aIn.readObject();
        }
    catch (ClassCastException e)        {
            throw Exceptions.ioException("cannot recognise object in stream", e);
        }
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    return (o instanceof ASN1Encodable) && asn1Equals(((ASN1Encodable)o).toASN1Primitive())
    }

    public func toASN1Primitive(): ASN1Primitive {
    return this
    }

}