// Hex.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.Hex
// 模块: bouncycastle::util::encoders

use bouncycastle::util::Strings
use std::io

class for {

    static public func toHexString(data: Array<Int8>): String {
    return toHexString(data, 0, data.size)
    }

    static public func encode(data: Array<Int8>): Array<Int8> {
    return encode(data, 0, data.size)
    }

    static public func decode(data: Array<Int8>): Array<Int8> {
    return decode(data, 0, data.size)
    }

    static public func decodeStrict(str: String): Array<Int8> {
    try        {
            return encoder.decodeStrict(str, 0, str.size);
        }
    catch (Exception e)        {
            throw new DecoderException("exception decoding Hex string: " + e.getMessage(), e);
        }
    }

}