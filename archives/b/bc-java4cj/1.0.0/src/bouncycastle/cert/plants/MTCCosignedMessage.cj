// MTCCosignedMessage.cj — 自动翻译
// 源: org.bouncycastle.cert.plants.MTCCosignedMessage
// 模块: bouncycastle::cert::plants

use bouncycastle::asn1::ASN1RelativeOID
use bouncycastle::util::Strings
use std::io

class MTCCosignedMessage {

    static public func encode(logId: Array<Int8>, start: Int64, end: Int64, subtreeHash: Array<Int8>, cosignerId: Array<Int8>): Array<Int8> {
    return encode(logId, 0L, start, end, subtreeHash, cosignerId)
    }

    static public func asciiName(binaryTrustAnchorID: Array<Int8>): Array<Int8> {
    let dotted: String = ASN1RelativeOID.fromContents(binaryTrustAnchorID).getId()
    let dottedBytes: Array<Int8> = Strings.toByteArray(dotted)
    let out: Array<Int8> = Array<Int8>(OID_PREFIX.size + dottedBytes.size)
    Array::copyOf(OID_PREFIX,  OID_PREFIX.size)
    Array::copyOf(dottedBytes,  dottedBytes.size)
    return out
    }

    static public func writeOpaque1(baos: ByteArrayOutputStream, data: Array<Int8>) {
    if (data.size < 1 || data.size > 255)        {
            throw new IllegalArgumentException("opaque<1..255> length must be 1..255 bytes, got " + data.size) {
    }
    baos.write(data.size)
    baos.write(data, 0, data.size)
    }

    static public func writeUint64(baos: ByteArrayOutputStream, value: Int64) {
    baos.write((byte)(value >>> 56))
    baos.write((byte)(value >>> 48))
    baos.write((byte)(value >>> 40))
    baos.write((byte)(value >>> 32))
    baos.write((byte)(value >>> 24))
    baos.write((byte)(value >>> 16))
    baos.write((byte)(value >>> 8))
    baos.write((byte)value)
    }

}