// Ed25519PrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::math::ec::rfc8032::Ed25519
use bouncycastle::util::Arrays
use bouncycastle::util::io::Streams
use std::io
use std::security

class Ed25519PrivateKeyParameters {

    public func encode(buf: Array<Int8>, off: Int64) {
    Array::copyOf(data,  KEY_SIZE)
    }

    public func getEncoded(): Array<Int8> {
    return Arrays.clone(data)
    }

    public func generatePublicKey(): Ed25519PublicKeyParameters {
    synchronized (data)        {
            if (null == cachedPublicKey)
            {
                cachedPublicKey = new Ed25519PublicKeyParameters(Ed25519.generatePublicKey(data, 0));
            }

            return cachedPublicKey;
        }
    }

    public func sign(algorithm: Int64, publicKey: Ed25519PublicKeyParameters, ctx: Array<Int8>, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, sig: Array<Int8>, sigOff: Int64) {
    sign(algorithm, ctx, msg, msgOff, msgLen, sig, sigOff)
    }

    static public func validate(buf: Array<Int8>): Array<Int8> {
    if (buf.size != KEY_SIZE)        {
            throw new IllegalArgumentException("'buf' must have length " + KEY_SIZE) {
    }
    return buf
    }

}