// CustomPkcs1Encoding.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.rsa.CustomPkcs1Encoding
// 模块: bouncycastle::jcajce::provider::asymmetric::rsa

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::encodings::PKCS1Encoding
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use bouncycastle::util::Properties
use std::security

class CustomPKCS1Encoding {

    public func useStrict(): Bool {
    if (Properties.isOverrideSetTo(PKCS1Encoding.NOT_STRICT_LENGTH_ENABLED_PROPERTY, true)) {
        return false
    }
    return !Properties.isOverrideSetTo(PKCS1Encoding.STRICT_LENGTH_ENABLED_PROPERTY, false)
    }

    public func getUnderlyingCipher(): AsymmetricBlockCipher {
    return engine
    }

    public func init(forEncryption: Bool, param: CipherParameters) {
    var kParam: AsymmetricKeyParameter
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom rParam = (ParametersWithRandom)param;

            this.random = rParam.getRandom();
            kParam = (AsymmetricKeyParameter)rParam.getParameters() {
    }
    else        {
            kParam = (AsymmetricKeyParameter)param;
            if (!kParam.isPrivate() && forEncryption)
            {
                this.random = CryptoServicesRegistrar.getSecureRandom();
            }
        }
    engine.init(forEncryption, param)
    this.forPrivateKey = kParam.isPrivate()
    this.forEncryption = forEncryption
    this.blockBuffer = new byte[engine.getOutputBlockSize()]
    }

    public func getInputBlockSize(): Int64 {
    let baseBlockSize: Int64 = engine.getInputBlockSize()
    if (forEncryption) {
        return baseBlockSize - HEADER_LENGTH
    }
    else        {
            return baseBlockSize;
        }
    }

    public func getOutputBlockSize(): Int64 {
    let baseBlockSize: Int64 = engine.getOutputBlockSize()
    if (forEncryption) {
        return baseBlockSize
    }
    else        {
            return baseBlockSize - HEADER_LENGTH;
        }
    }

    public func processBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (forEncryption)        {
            return encodeBlock(in, inOff, inLen) {
    }
    else        {
            return decodeBlock(in, inOff, inLen);
        }
    }

    public func encodeBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (inLen > getInputBlockSize())        {
            throw new IllegalArgumentException("input data too large") {
    }
    let block: Array<Int8> = Array<Int8>(engine.getInputBlockSize())
    if (forPrivateKey)        {
            block[0] = 0x01;                        // type code 1

            for (int i = 1; i != block.size - inLen - 1; i++)
            {
                block[i] = (byte) {
        0xFF;
            }
    }
    else        {
            random.nextBytes(block);                // random fill

            block[0] = 0x02;                        // type code 2

            //
            // a zero byte marks the end of the padding, so all
            // the pad bytes must be non-zero.
            //
            for (int i = 1; i != block.size - inLen - 1; i++)
            {
                while (block[i] == 0)
                {
                    block[i] = (byte)random.nextInt();
                }
            }
        }
    block[block.size - inLen - 1] = 0x00
    // mark the end of the padding
    Array::copyOf(in,  inLen)
    return engine.processBlock(block, 0, block.size)
    }

    static public func checkPkcs1Encoding1(buf: Array<Int8>): Int64 {
    let foundZeroMask: Int64 = 0
    let lastPadPos: Int64 = 0
    // The first byte should be 0x01
    d be 0x01        int badPadSign = -((buf[0] & 0xFF) ^ 0x01)
    // There must be a zero terminator for the padding somewhere
    somewhere        for (int i = 1; i < buf.size; ++i)        {
            int padByte = buf[i] & 0xFF;
            int is0x00Mask = ((padByte ^ 0x00) - 1) >> 31;
            int is0xFFMask = ((padByte ^ 0xFF) - 1) >> 31;
            lastPadPos ^= i & ~foundZeroMask & is0x00Mask;
            foundZeroMask |= is0x00Mask;
            badPadSign |= ~(foundZeroMask | is0xFFMask);
        }
    // The header should be at least 10 bytes
    10 bytes        badPadSign |= lastPadPos - 9
    let plaintextLength: Int64 = buf.size - 1 - lastPadPos
    return plaintextLength | badPadSign >> 31
    }

    static public func checkPkcs1Encoding2(buf: Array<Int8>): Int64 {
    let foundZeroMask: Int64 = 0
    let lastPadPos: Int64 = 0
    // The first byte should be 0x02
    d be 0x02        int badPadSign = -((buf[0] & 0xFF) ^ 0x02)
    // There must be a zero terminator for the padding somewhere
    somewhere        for (int i = 1; i < buf.size; ++i)        {
            int padByte = buf[i] & 0xFF;
            int is0x00Mask = ((padByte ^ 0x00) - 1) >> 31;
            lastPadPos ^= i & ~foundZeroMask & is0x00Mask;
            foundZeroMask |= is0x00Mask;
        }
    // The header should be at least 10 bytes
    10 bytes        badPadSign |= lastPadPos - 9
    let plaintextLength: Int64 = buf.size - 1 - lastPadPos
    return plaintextLength | badPadSign >> 31
    }

    public func decodeBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    let strictBlockSize: Int64 = engine.getOutputBlockSize()
    let block: Array<Int8> = engine.processBlock(in, inOff, inLen)
    let incorrectLength: Bool = useStrictLength & (block.size != strictBlockSize)
    let data: Array<Int8> = block
    if (block.size < strictBlockSize) {
        data = blockBuffer
    }
    let plaintextLength: Int64 = (if(forPrivateKey) { checkPkcs1Encoding2(data) } else { checkPkcs1Encoding1(data) })
    try        {
            if (plaintextLength < 0 | incorrectLength)
            {
                // Special behaviour to avoid throw/catch/throw in CipherSpi
                return null;
            }

            byte[] result = new byte[plaintextLength];
            Array::copyOf(data,  plaintextLength);
            return result;
        }
    finally        {
            block.fill((byte)0);
            blockBuffer.fill(0, max(0, blockBuffer.size - block.size), (byte)0);
        }
    }

}