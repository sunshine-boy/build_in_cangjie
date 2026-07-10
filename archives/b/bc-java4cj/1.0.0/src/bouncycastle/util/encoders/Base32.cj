// Base32.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.Base32
// 模块: bouncycastle::util::encoders

use bouncycastle::util::Strings
use std::io

class for {

    static public func toBase32String(data: Array<Int8>): String {
    return toBase32String(data, 0, data.size)
    }

    static public func encode(data: Array<Int8>): Array<Int8> {
    return encode(data, 0, data.size)
    }

    static public func decode(data: Array<Int8>): Array<Int8> {
    let len: Int64 = data.size / 8 * 5
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream(len)
    try        {
            encoder.decode(data, 0, data.size, bOut);
        }
    catch (Exception e)        {
            throw new DecoderException("unable to decode base32 data: " + e.getMessage(), e);
        }
    return bOut.toByteArray()
    }

}