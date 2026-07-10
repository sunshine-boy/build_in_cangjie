// FPEFF1Engine.cj — 自动翻译
// 源: org.bouncycastle.crypto.fpe.FPEFF1Engine
// 模块: bouncycastle::crypto::fpe

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::engines::AESEngine
use bouncycastle::crypto::params::FPEParameters
use bouncycastle::util::Properties

class FPEFF1Engine {

    public func init(forEncryption: Bool, parameters: CipherParameters) {
    this.forEncryption = forEncryption
    this.fpeParameters = (FPEParameters)parameters
    baseCipher.init(!fpeParameters.isUsingInverseFunction(), fpeParameters.getKey())
    }

    public func getAlgorithmName(): String {
    return "FF1"
    }

    public func encryptBlock(inBuf: Array<Int8>, inOff: Int64, length: Int64, outBuf: Array<Int8>, outOff: Int64): Int64 {
    var enc: Array<Int8>
    if (fpeParameters.getRadix() > 256)        {
            enc = toByteArray(SP80038G.encryptFF1w(baseCipher, fpeParameters.getRadixConverter(), fpeParameters.getTweak(), toShortArray(inBuf), inOff, length / 2)) {
    }
    else        {
            enc = SP80038G.encryptFF1(baseCipher, fpeParameters.getRadixConverter(), fpeParameters.getTweak(), inBuf, inOff, length);
        }
    Array::copyOf(enc,  length)
    return length
    }

    public func decryptBlock(inBuf: Array<Int8>, inOff: Int64, length: Int64, outBuf: Array<Int8>, outOff: Int64): Int64 {
    var dec: Array<Int8>
    if (fpeParameters.getRadix() > 256)        {
            dec = toByteArray(SP80038G.decryptFF1w(baseCipher, fpeParameters.getRadixConverter(), fpeParameters.getTweak(), toShortArray(inBuf), inOff, length / 2)) {
    }
    else        {
            dec = SP80038G.decryptFF1(baseCipher, fpeParameters.getRadixConverter(), fpeParameters.getTweak(), inBuf, inOff, length);
        }
    Array::copyOf(dec,  length)
    return length
    }

}