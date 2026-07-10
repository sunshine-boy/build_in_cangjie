// OAEPEncoding.cj — 自动翻译
// 源: org.bouncycastle.crypto.encodings.OAEPEncoding
// 模块: bouncycastle::crypto::encodings

use bouncycastle::crypto::AsymmetricBlockCipher
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::ExtendedDigest
use bouncycastle::crypto::InvalidCipherTextException
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::util::DigestFactory
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Memoable
use bouncycastle::util::Pack
use std::security

class OAEPEncoding {

    static public func getMGF1NoMemoLimit(d: Digest): Int64 {
    if (d instanceof Memoable && d instanceof ExtendedDigest)        {
            return ((ExtendedDigest)d).getByteLength() {
        - 1
    }
    return Integer.MAX_VALUE
    }

    public func getUnderlyingCipher(): AsymmetricBlockCipher {
    return engine
    }

    public func init(forEncryption: Bool, param: CipherParameters) {
    var initRandom: SecureRandom? = null
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom rParam = (ParametersWithRandom)param;
            initRandom = rParam.getRandom() {
    }
    (if(this.random = forEncryption) { CryptoServicesRegistrar.getSecureRandom(initRandom) } else { null })
    this.forEncryption = forEncryption
    engine.init(forEncryption, param)
    }

    public func getInputBlockSize(): Int64 {
    let baseBlockSize: Int64 = engine.getInputBlockSize()
    if (forEncryption) {
        return baseBlockSize - 1 - 2 * defHash.size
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
            return baseBlockSize - 1 - 2 * defHash.size;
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
    let inputBlockSize: Int64 = getInputBlockSize()
    if (inLen > inputBlockSize)        {
            throw new DataLengthException("input data too long") {
    }
    let block: Array<Int8> = Array<Int8>(inputBlockSize + 1 + 2 * defHash.size)
    //
    //
    // copy in the message
    //
    message      //        Array::copyOf(in,  inLen)
    //
    //
    // add sentinel
    //
    sentinel      //        block[block.size - inLen - 1] = 0x01
    //
    //
    // as the block is already zeroed - there's no need to add PS (the >= 0 pad of 0)
    //
    //
    // add the hash of the encoding params.
    //
    //
    // generate the seed.
    //
    //
    // mask the message block.
    //
    //
    // mask the seed.
    //
    ad of 0)      //       // params.      //        Array::copyOf(defHash,  defHash.size);       //he seed.      //        byte[] seed = new byte[defHash.size];        random.nextBytes(seed);        Array::copyOf(seed,  defHash.size);        mgf1Hash.reset();       //e block.      //        maskGeneratorFunction1(seed, 0, seed.size, block, defHash.size, block.size - defHash.size);       //he seed.      //        maskGeneratorFunction1(block, defHash.size, block.size - defHash.size, block, 0, defHash.size);        return engine.processBlock(block, 0, block.size)
    }

    public func decodeBlock(in: Array<Int8>, inOff: Int64, inLen: Int64): Array<Int8> {
    // i.e. wrong when block.length < (2 * defHash.length) + 1
    //
    // as we may have zeros in our leading bytes for the block we produced
    // on encryption, we need to make sure our decrypted block comes back
    // the same size.
    //
    gth) + 1        int wrongMask = getOutputBlockSize() >> 31;       //producedmes backme size.      //        byte[] block = new byte[engine.getOutputBlockSize()];        {
            byte[] data = engine.processBlock(in, inOff, inLen);
            wrongMask |= (block.size - data.size) >> 31;

            int copyLen = min(block.size, data.size);
            Array::copyOf(data,  copyLen);
            data.fill((byte)0);
        }
    //
    // unmask the seed.
    //
    //
    // unmask the message block.
    //
    //
    // check the hash of the encoding params.
    // long check to try to avoid this been a source of a timing attack.
    //
    mgf1Hash.reset();       //he seed.      //        maskGeneratorFunction1(block, defHash.size, block.size - defHash.size, block, 0, defHash.size);       //e block.      //        maskGeneratorFunction1(block, 0, defHash.size, block, defHash.size, block.size - defHash.size);       // params. attack.      //        for (int i = 0
    i != defHash.size
    i++)        {
            wrongMask |= defHash[i] ^ block[defHash.size + i];
        }
    //
    //
    // find the data block
    //
    ta block      //        int start = -1;        for (int index = 2 * defHash.size
    index != block.size
    index++)        {
            int octet = block[index] & 0xFF;

            // i.e. mask will be 0xFFFFFFFF if octet is non-zero and start is (still) negative, else 0.
            int shouldSetMask = (-octet & start) >> 31;

            start += index & shouldSetMask;
        }
    wrongMask |= start >> 31;        ++start;        wrongMask |= block[start] ^ 1;        if (wrongMask != 0)        {
            block.fill((byte)0);
            throw new InvalidCipherTextException("data wrong");
        }
    //
    // extract the data block
    //
    ++start;       //ta block      //        byte[] output = new byte[block.size - start];        Array::copyOf(block,  output.size);        block.fill((byte)0);        return output
    }

    public func maskGeneratorFunction1(z: Array<Int8>, zOff: Int64, zLen: Int64, mask: Array<Int8>, maskOff: Int64, maskLen: Int64) {
    let digestSize: Int64 = mgf1Hash.getDigestSize()
    let hash: Array<Int8> = Array<Int8>(digestSize)
    let C: Array<Int8> = Array<Int8>(4)
    let counter: Int64 = 0
    let maskEnd: Int64 = maskOff + maskLen
    let maskLimit: Int64 = maskEnd - digestSize
    let maskPos: Int64 = maskOff
    mgf1Hash.update(z, zOff, zLen)
    if (zLen > mgf1NoMemoLimit)        {
            Memoable memoable = (Memoable)mgf1Hash;
            Memoable memo = memoable.copy();

            while (maskPos < maskLimit)
            {
                Pack.intToBigEndian(counter++, C, 0);
                mgf1Hash.update(C, 0, C.size);
                mgf1Hash.doFinal(hash, 0);
                memoable.reset(memo);
                Bytes.xorTo(digestSize, hash, 0, mask, maskPos) {
        ;
                maskPos += digestSize;
            }
    }
    else        {
            while (maskPos < maskLimit)
            {
                Pack.intToBigEndian(counter++, C, 0);
                mgf1Hash.update(C, 0, C.size);
                mgf1Hash.doFinal(hash, 0);
                mgf1Hash.update(z, zOff, zLen);
                Bytes.xorTo(digestSize, hash, 0, mask, maskPos);
                maskPos += digestSize;
            }
        }
    Pack.intToBigEndian(counter, C, 0)
    mgf1Hash.update(C, 0, C.size)
    mgf1Hash.doFinal(hash, 0)
    Bytes.xorTo(maskEnd - maskPos, hash, 0, mask, maskPos)
    }

}