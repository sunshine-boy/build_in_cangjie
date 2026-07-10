// UrlBase64.cj — 自动翻译
// 源: org.bouncycastle.util.encoders.UrlBase64
// 模块: bouncycastle::util::encoders

use std::io

class UrlBase64 {

    static public func encode(data: Array<Int8>): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            encoder.encode(data, 0, data.size, bOut);
        }
    catch (Exception e)        {
            throw new EncoderException("exception encoding URL safe base64 data: " + e.getMessage(), e);
        }
    return bOut.toByteArray()
    }

    static public func decode(data: Array<Int8>): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    try        {
            encoder.decode(data, 0, data.size, bOut);
        }
    catch (Exception e)        {
            throw new DecoderException("exception decoding URL safe base64 string: " + e.getMessage(), e);
        }
    return bOut.toByteArray()
    }

}