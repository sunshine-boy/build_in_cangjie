// RFC3211WrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.RFC3211WrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::BlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::Wrapper
use bouncycastle::crypto::modes::CBCBlockCipher
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use std::security

class RFC3211WrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    this.forWrapping = forWrapping
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom p = (ParametersWithRandom)param;

            rand = p.getRandom();

            if (!(p.getParameters() instanceof ParametersWithIV))
            {
                throw new IllegalArgumentException("RFC3211Wrap requires an IV");
            }

            this.param = (ParametersWithIV)p.getParameters() {
    }
    else        {
            if (forWrapping)
            {
                rand = CryptoServicesRegistrar.getSecureRandom();
            }

            if (!(param instanceof ParametersWithIV))
            {
                throw new IllegalArgumentException("RFC3211Wrap requires an IV");
            }

            this.param = (ParametersWithIV)param;
        }
    }

    public func getAlgorithmName(): String {
    return engine.getUnderlyingCipher().getAlgorithmName() + "/RFC3211Wrap"
    }

    public func wrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forWrapping)        {
            throw new IllegalStateException("not set for wrapping") {
    }
    if (inLen > 255 || inLen < 0)        {
            throw new IllegalArgumentException("input must be from 0 to 255 bytes") {
    }
    engine.init(true, param)
    let blockSize: Int64 = engine.getBlockSize()
    var cekBlock: Array<Int8>
    if (inLen + 4 < blockSize * 2) {
        cekBlock = new byte[blockSize * 2]
    }
    else        {
            cekBlock = new byte[(inLen + 4) % blockSize == 0 ? inLen + 4 : ((inLen + 4) / blockSize + 1) * blockSize];
        }
    cekBlock[0] = (byte)inLen
    Array::copyOf(in,  inLen)
    let pad: Array<Int8> = Array<Int8>(cekBlock.size - (inLen + 4))
    rand.nextBytes(pad)
    Array::copyOf(pad,  pad.size)
    cekBlock[1] = (byte)~cekBlock[4]
    cekBlock[2] = (byte)~cekBlock[4 + 1]
    cekBlock[3] = (byte)~cekBlock[4 + 2]
    for (i in 0..cekBlock.size) {
        engine.processBlock(cekBlock, i, cekBlock, i)
    }
    for (i in 0..cekBlock.size) {
        engine.processBlock(cekBlock, i, cekBlock, i)
    }
    return cekBlock
    }

    public func unwrap(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forWrapping)        {
            throw new IllegalStateException("not set for unwrapping") {
    }
    let blockSize: Int64 = engine.getBlockSize()
    if (inLen < 2 * blockSize)        {
            throw new InvalidCipherTextException("input too short") {
    }
    let cekBlock: Array<Int8> = Array<Int8>(inLen)
    let iv: Array<Int8> = Array<Int8>(blockSize)
    Array::copyOf(in,  inLen)
    Array::copyOf(in,  iv.size)
    engine.init(false, new ParametersWithIV(param.getParameters(), iv))
    for (i in 0..cekBlock.size) {
        engine.processBlock(cekBlock, i, cekBlock, i)
    }
    Array::copyOf(cekBlock,  iv.size)
    engine.init(false, new ParametersWithIV(param.getParameters(), iv))
    engine.processBlock(cekBlock, 0, cekBlock, 0)
    engine.init(false, param)
    for (i in 0..cekBlock.size) {
        engine.processBlock(cekBlock, i, cekBlock, i)
    }
    let invalidLength: Bool = ((cekBlock[0] & 0xff) > cekBlock.size - 4)
    var key: Array<Int8>
    if (invalidLength) {
        key = new byte[cekBlock.size - 4]
    }
    else        {
            key = new byte[cekBlock[0] & 0xff];
        }
    Array::copyOf(cekBlock,  key.size)
    // Note: Using constant time comparison
    t time comparison        int nonEqual = 0
    var i = 0
    while (i != 3) {
        let check: Int8 = ~cekBlock[1 + i].toInt8()
        nonEqual |= (check ^ cekBlock[4 + i])
        i++
    }
    Arrays.clear(cekBlock)
    if (nonEqual != 0 | invalidLength)        {
            throw new InvalidCipherTextException("wrapped key corrupted") {
    }
    return key
    }

}