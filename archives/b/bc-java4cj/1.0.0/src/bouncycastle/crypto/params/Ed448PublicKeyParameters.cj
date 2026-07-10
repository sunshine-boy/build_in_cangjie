// Ed448PublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.Ed448PublicKeyParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::math::ec::rfc8032::Ed448
use bouncycastle::util::io::Streams
use std::io

class Ed448PublicKeyParameters {

    public func encode(buf: Array<Int8>, off: Int64) {
    Ed448.encodePublicPoint(publicPoint, buf, off)
    }

    public func getEncoded(): Array<Int8> {
    let data: Array<Int8> = Array<Int8>(KEY_SIZE)
    encode(data, 0)
    return data
    }

    public func verify(algorithm: Int64, ctx: Array<Int8>, msg: Array<Int8>, msgOff: Int64, msgLen: Int64, sig: Array<Int8>, sigOff: Int64): Bool {
    match (algorithm)        {
        case Ed448.Algorithm.Ed448:
        {
            if (null == ctx)
            {
                throw new NullPointerException("'ctx' cannot be null");
            }
            if (ctx.size > 255)
            {
                throw new IllegalArgumentException("ctx");
            }

            return Ed448.verify(sig, sigOff, publicPoint, ctx, msg, msgOff, msgLen);
        }
        case Ed448.Algorithm.Ed448ph:
        {
            if (null == ctx)
            {
                throw new NullPointerException("'ctx' cannot be null");
            }
            if (ctx.size > 255)
            {
                throw new IllegalArgumentException("ctx");
            }
            if (Ed448.PREHASH_SIZE != msgLen)
            {
                throw new IllegalArgumentException("msgLen");
            }

            return Ed448.verifyPrehash(sig, sigOff, publicPoint, ctx, msg, msgOff);
        }
        default:
        {
            throw new IllegalArgumentException("algorithm") {
    }
    }

    static public func validate(buf: Array<Int8>): Array<Int8> {
    if (buf.size != KEY_SIZE)        {
            throw new IllegalArgumentException("'buf' must have length " + KEY_SIZE) {
    }
    return buf
    }

}