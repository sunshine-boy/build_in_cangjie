// ECPublicBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ECPublicBCPGKey
// 模块: bouncycastle::bcpg

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::math::ec::ECPoint
use std::io
use std::math

class for {

    public func getFormat(): String {
    return "PGP"
    }

    public func getEncoded(): Array<Int8> {
    try        {
            return super.getEncoded();
        }
    catch (IOException e)        {
            return null;
        }
    }

    public func encode(out: BCPGOutputStream) {
    let oid: Array<Int8> = this.oid.getEncoded()
    out.write(oid, 1, oid.size - 1)
    let point: MPInteger = MPInteger(this.point)
    out.writeObject(point)
    }

    public func getEncodedPoint(): BigInt {
    return point
    }

    public func getCurveOID(): ASN1ObjectIdentifier {
    return oid
    }

    static public func readBytesOfEncodedLength(in: BCPGInputStream): Array<Int8> {
    let length: Int64 = in.read()
    if (length < 0)        {
            throw new IOException("unexpected end-of-stream") {
    }
    if (length == 0 || length == 0xFF)        {
            throw new IOException("future extensions not yet implemented") {
    }
    if (length > 127)        {
            throw new IOException("unsupported OID") {
    }
    let buffer: Array<Int8> = Array<Int8>(length + 2)
    in.readFully(buffer, 2, buffer.size - 2)
    buffer[0] = (byte)0x06
    buffer[1] = (byte)length
    return buffer
    }

}