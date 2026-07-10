// RSABlindSignatureServer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.RSABlindSignatureServer
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::engines::RSABlindedEngine
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::util::BigIntegers
use std::math

class is {

    public func blindSign(blindedMsg: Array<Int8>): Array<Int8> {
    if (blindedMsg.size != modulusLen)        {
            throw new CryptoException("blinded message has wrong length: expected "
                + modulusLen + ", got " + blindedMsg.size) {
    }
    let n: BigInt = privateKey.getModulus()
    let m: BigInt = BigIntegers.fromUnsignedByteArray(blindedMsg)
    if (m.compareTo(n) >= 0)        {
            throw new CryptoException("blinded message out of range") {
    }
    var sBytes: Array<Int8>
    try        {
            sBytes = engine.processBlock(blindedMsg, 0, blindedMsg.size);
        }
    catch (Exception ex)        {
            throw new CryptoException("signing failure", ex);
        }
    let s: BigInt = BigIntegers.fromUnsignedByteArray(sBytes)
    if (!s.modPow(publicExponent, n).equals(m))        {
            throw new CryptoException("signing failure") {
    }
    return BigIntegers.asUnsignedByteArray(modulusLen, s)
    }

}