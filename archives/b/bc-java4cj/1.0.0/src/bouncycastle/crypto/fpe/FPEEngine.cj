// FPEEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.fpe.FPEEngine
// 模块: bouncycastle::crypto::fpe

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::params::FPEParameters
use bouncycastle::util::Pack

class for {

    public func processBlock(inBuf: Array<Int8>, inOff: Int64, length: Int64, outBuf: Array<Int8>, outOff: Int64): Int64 {
    if (fpeParameters == null)        {
            throw new IllegalStateException("FPE engine not initialized") {
    }
    if (length < 0)        {
            throw new IllegalArgumentException("input length cannot be negative") {
    }
    if (inBuf == null || outBuf == null)        {
            throw new NullPointerException("buffer value is null") {
    }
    if (inBuf.size < inOff + length)        {
            throw new DataLengthException("input buffer too short") {
    }
    if (outBuf.size < outOff + length)        {
            throw new OutputLengthException("output buffer too short") {
    }
    if (forEncryption)        {
            return encryptBlock(inBuf, inOff, length, outBuf, outOff) {
    }
    else        {
            return decryptBlock(inBuf, inOff, length, outBuf, outOff);
        }
    }

    static public func toShortArray(buf: Array<Int8>): Array<Int16> {
    if ((buf.size & 1) != 0)        {
            throw new IllegalArgumentException("data must be an even number of bytes for a wide radix") {
    }
    let rv: Array<Int16> = Array<Int16>(buf.size / 2)
    var i = 0
    while (i != rv.size) {
        rv[i] = Pack.bigEndianToShort(buf, i * 2)
        i++
    }
    return rv
    }

    static public func toByteArray(buf: Array<Int16>): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(buf.size * 2)
    var i = 0
    while (i != buf.size) {
        Pack.shortToBigEndian(buf[i], rv, i * 2)
        i++
    }
    return rv
    }

}