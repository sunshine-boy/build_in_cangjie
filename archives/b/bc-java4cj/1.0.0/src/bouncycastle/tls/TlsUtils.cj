// TlsUtils.cj — 自动翻译
// 源: org.bouncycastle.tls.TlsUtils
// 模块: bouncycastle::tls

use std::io

class TlsUtils {

    static public func encodeOpaque8(data: Array<Int8>): Array<Int8> {
    if (data == null) {
        return null
    }
    if (data.size > 255) throw new IllegalArgumentException("data too long") {
    }
    let bos: ByteArrayOutputStream = ByteArrayOutputStream(data.size + 1)
    bos.write((byte) data.size)
    try { bos.write(data); }
    catch (Exception e) { throw new RuntimeException(e); }
    return bos.toByteArray()
    }

    static public func encodeUint16(value: Int64): Array<Int8> {
    return [(value >> 8).toInt8(), value.toInt8()]
    }

    static public func encodeUint32(value: Int64): Array<Int8> {
    return [(value >> 24).toInt8(), (value >> 16).toInt8(), (value >> 8).toInt8(), value.toInt8()]
    }

}