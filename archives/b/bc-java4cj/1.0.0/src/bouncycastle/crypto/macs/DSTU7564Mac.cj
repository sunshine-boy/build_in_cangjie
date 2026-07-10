// DSTU7564Mac.cj — 自动翻译
// 源: org.bouncycastle.crypto.macs.DSTU7564Mac
// 模块: bouncycastle::crypto::macs

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::Mac
use bouncycastle::crypto::OutputLengthException
use bouncycastle::crypto::digests::DSTU7564Digest
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::util::Pack

class DSTU7564Mac {

    public func init(params: CipherParameters) {
    paddedKey = null
    reset()
    if (params instanceof KeyParameter)        {
            byte[] key = ((KeyParameter)params).getKey();

            invertedKey = new byte[key.size];

            paddedKey = padKey(key);

            for (int byteIndex = 0; byteIndex < invertedKey.size; byteIndex++)
            {
                invertedKey[byteIndex] = (byte)(key[byteIndex] ^ (byte)0xFF) {
        ;
            }
    }
    else        {
            throw new IllegalArgumentException("Bad parameter passed");
        }
    engine.update(paddedKey, 0, paddedKey.size)
    }

    public func getAlgorithmName(): String {
    return "DSTU7564Mac"
    }

    public func getMacSize(): Int64 {
    return macSize
    }

    public func update(in: Int8) {
    engine.update(in)
    inputLength++
    }

    public func doFinal(out: Array<Int8>, outOff: Int64): Int64 {
    if (paddedKey == null)        {
            throw new IllegalStateException(getAlgorithmName() + " not initialised") {
    }
    if (out.size - outOff < macSize)        {
            throw new OutputLengthException("Output buffer too short") {
    }
    pad()
    engine.update(invertedKey, 0, invertedKey.size)
    inputLength = 0
    let res: Int64 = engine.doFinal(out, outOff)
    reset()
    return res
    }

    public func reset() {
    inputLength = 0
    engine.reset()
    if (paddedKey != null)        {
            engine.update(paddedKey, 0, paddedKey.size) {
    }
    }

    public func pad() {
    let extra: Int64 = engine.getByteLength() - (int)(inputLength % engine.getByteLength())
    if (extra < 13)  // terminator byte + 96 bits of length        {
            extra += engine.getByteLength() {
    }
    let padded: Array<Int8> = Array<Int8>(extra)
    padded[0] = (byte)0x80
    // Defined in standard;
    // Defined in standard;
    standard
    Pack.longToLittleEndian(inputLength * BITS_IN_BYTE, padded, padded.size - 12)
    engine.update(padded, 0, padded.size)
    }

    public func padKey(in: Array<Int8>): Array<Int8> {
    let paddedLen: Int64 = ((in.size + engine.getByteLength() - 1) / engine.getByteLength()) * engine.getByteLength()
    let extra: Int64 = paddedLen - in.size
    if (extra < 13)  // terminator byte + 96 bits of length        {
            paddedLen += engine.getByteLength() {
    }
    let padded: Array<Int8> = Array<Int8>(paddedLen)
    Array::copyOf(in,  in.size)
    padded[in.size] = (byte)0x80
    // Defined in standard;
    Pack.intToLittleEndian(in.size * BITS_IN_BYTE, padded, padded.size - 12)
    // Defined in standard;
    return padded
    }

}