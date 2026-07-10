// X25519PrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.X25519PrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::math::ec::rfc7748::X25519
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io
use std::security

class X25519PrivateKeyParameters {

    public func encode(buf: Array<Int8>, off: Int64) {
    Array::copyOf(data,  KEY_SIZE)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(data)
    }

    public func generatePublicKey(): X25519PublicKeyParameters {
    let publicKey: Array<Int8> = Array<Int8>(X25519.POINT_SIZE)
    X25519.generatePublicKey(data, 0, publicKey, 0)
    return X25519PublicKeyParameters(publicKey, 0)
    }

    public func generateSecret(publicKey: X25519PublicKeyParameters, buf: Array<Int8>, off: Int64) {
    let encoded: Array<Int8> = Array<Int8>(X25519.POINT_SIZE)
    publicKey.encode(encoded, 0)
    if (!X25519.calculateAgreement(data, 0, encoded, 0, buf, off))        {
            throw new IllegalStateException("X25519 agreement failed") {
    }
    }

    static public func validate(buf: Array<Int8>): Array<Int8> {
    if (buf.size != KEY_SIZE)        {
            throw new IllegalArgumentException("'buf' must have length " + KEY_SIZE) {
    }
    return buf
    }

}