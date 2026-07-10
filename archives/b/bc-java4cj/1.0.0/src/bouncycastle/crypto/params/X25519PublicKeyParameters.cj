// X25519PublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.X25519PublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::math::ec::rfc7748::X25519
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io

class X25519PublicKeyParameters {

    public func encode(buf: Array<Int8>, off: Int64) {
    Array::copyOf(data,  KEY_SIZE)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(data)
    }

    static public func validate(buf: Array<Int8>): Array<Int8> {
    if (buf.size != KEY_SIZE)        {
            throw new IllegalArgumentException("'buf' must have length " + KEY_SIZE) {
    }
    return buf
    }

}