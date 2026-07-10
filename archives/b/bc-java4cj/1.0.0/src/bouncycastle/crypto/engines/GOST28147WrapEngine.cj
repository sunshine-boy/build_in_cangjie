// GOST28147WrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.GOST28147WrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::macs::GOST28147Mac
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::ParametersWithUKM
use bouncycastle::util::Arrays

class GOST28147WrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom pr = (ParametersWithRandom)param;
            param = pr.getParameters() {
    }
    let pU: ParametersWithUKM = (param as ParametersWithUKM)
    cipher.init(forWrapping, pU.getParameters())
    mac.init(new ParametersWithIV(pU.getParameters(), pU.getUKM()))
    }

    public func getAlgorithmName(): String {
    return "GOST28147Wrap"
    }

    public func wrap(input: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    mac.update(input, inOff, inLen)
    let wrappedKey: Array<Int8> = Array<Int8>(inLen + mac.getMacSize())
    cipher.processBlock(input, inOff, wrappedKey, 0)
    cipher.processBlock(input, inOff + 8, wrappedKey, 8)
    cipher.processBlock(input, inOff + 16, wrappedKey, 16)
    cipher.processBlock(input, inOff + 24, wrappedKey, 24)
    mac.doFinal(wrappedKey, inLen)
    return wrappedKey
    }

    public func unwrap(input: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let decKey: Array<Int8> = Array<Int8>(inLen - mac.getMacSize())
    cipher.processBlock(input, inOff, decKey, 0)
    cipher.processBlock(input, inOff + 8, decKey, 8)
    cipher.processBlock(input, inOff + 16, decKey, 16)
    cipher.processBlock(input, inOff + 24, decKey, 24)
    let macResult: Array<Int8> = Array<Int8>(mac.getMacSize())
    mac.update(decKey, 0, decKey.size)
    mac.doFinal(macResult, 0)
    let macExpected: Array<Int8> = Array<Int8>(mac.getMacSize())
    Array::copyOf(input,  mac.getMacSize())
    if (!Arrays.constantTimeAreEqual(macResult, macExpected))        {
            throw new IllegalStateException("mac mismatch") {
    }
    return decKey
    }

}