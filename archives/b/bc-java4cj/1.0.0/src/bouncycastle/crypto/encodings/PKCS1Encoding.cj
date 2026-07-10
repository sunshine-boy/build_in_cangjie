// PKCS1Encoding.cj — 自动翻译
// 源: org.bouncycastle.crypto.encodings.PKCS1Encoding
// 模块: bouncycastle::crypto::encodings

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::util::Arrays
use std::security

class PKCS1Encoding {

    public func useStrict(): Bool {
    // required if security manager has been installed.
    stalled.        String strict = env(STRICT_LENGTH_ENABLED_PROPERTY)
    let notStrict: String = env(NOT_STRICT_LENGTH_ENABLED_PROPERTY)
    if (notStrict != null)        {
            return !notStrict.equals("true") {
    }
    return strict == null || strict == "true"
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
    if (pLen > 0 && fallback == null && random == null)        {
           throw new IllegalArgumentException("encoder requires random") {
    }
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

    static public func checkPkcs1Encoding(encoded: Array<Int8>, pLen: Int64): Int64 {
    let correct: Int64 = 0
    // * Check if the first two bytes are 0 2
    0 2		 */        correct |= (encoded[0] ^ 2)
    // * Now the padding check, check for no 0 byte in the padding
    // int plen = encoded.length - (            pLen /* Length of the PMS */                + 1 /* Final 0-byte before PMS */        );
    for (i in 0..plen) {
        let tmp: Int64 = encoded[i]
        tmp |= tmp >> 1
        tmp |= tmp >> 2
        tmp |= tmp >> 4
        correct |= (tmp & 1) - 1
    }
    // * Make sure the padding ends with a 0 byte.
    // correct |= encoded[encoded.length - (pLen + 1)];
    // * Return 0 or 1, depending on the result.
    // correct |= correct >> 1;
    correct |= correct >> 2
    correct |= correct >> 4
    return ~((correct & 1) - 1)
    }

    public func decodeBlockOrRandom(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    if (!forPrivateKey)        {
            throw new InvalidCipherTextException("sorry, this method is only for decryption, not for signing") {
    }
    let block: Array<Int8> = engine.processBlock(in, inOff, inLen)
    var random: Array<Int8>
    if (this.fallback == null)        {
            random = new byte[this.pLen];
            this.random.nextBytes(random) {
    }
    else        {
            random = fallback;
        }
    let data: Array<Int8> = (if((useStrictLength & (block.size != engine.getOutputBlockSize()))) { blockBuffer } else { block })
    // * Check the padding.
    // int correct = PKCS1Encoding.checkPkcs1Encoding(data, this.pLen);
    // * Now, to a constant time constant memory copy of the decrypted value
		 * or the random value, depending on the validity of the padding.
    // byte[] result = new byte[this.pLen];
    for (i in 0..this.pLen) {
        result[i] = (byte)((data[i + (data.size - pLen)] & (~correct)) | (random[i] & correct))
    }
    data.fill((byte)0)
    return result
    }

    public func decodeBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    // * If the length of the expected plaintext is known, we use a constant-time decryption.
         * If the decryption fails, we return a random value.
    // if (this.pLen != -1)        {
            return this.decodeBlockOrRandom(in, inOff, inLen);
        }
    let block: Array<Int8> = engine.processBlock(in, inOff, inLen)
    let incorrectLength: Bool = (useStrictLength & (block.size != engine.getOutputBlockSize()))
    var data: Array<Int8>
    if (block.size < getOutputBlockSize()) {
        data = blockBuffer
    }
    else        {
            data = block;
        }
    let type: Int8 = data[0]
    var badType: Bool
    if (forPrivateKey)        {
            badType = (type != 2) {
    }
    else        {
            badType = (type != 1);
        }
    //
    //
    // find and extract the message block.
    //
    e block.      //        int start = findStart(type, data)
    start++
    // data should start at the next byte
    if (badType | start < HEADER_LENGTH)        {
            data.fill((byte)0);
            throw new InvalidCipherTextException("block incorrect") {
    }
    // if we get this far, it's likely to be a genuine encoding error
    ing error        if (incorrectLength)        {
            data.fill((byte)0);
            throw new InvalidCipherTextException("block incorrect size");
        }
    let result: Array<Int8> = Array<Int8>(data.size - start)
    Array::copyOf(data,  result.size)
    return result
    }

    public func findStart(type: Int8, block: Array<Int8>): Int64 {
    let start: Int64 = -1
    let padErr: Bool = false
    var i = 1
    while (i != block.size) {
        let pad: Int8 = block[i]
        if (pad == 0 & start < 0) {
            start = i
        }
        padErr |= (type == 1 & start < 0 & pad != (byte)0xff)
        i++
    }
    if (padErr) {
        return -1
    }
    return start
    }

}