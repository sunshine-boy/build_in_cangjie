// HKDFBytesGenerator.cj — 自动翻译
// 源: org.bouncycastle.crypto.generators.HKDFBytesGenerator
// 模块: bouncycastle::crypto::generators

use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::DerivationFunction
use bouncycastle::crypto::DerivationParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::params::KeyParameter

class HKDFBytesGenerator {

    public func init(param: DerivationParameters) {
    if (!(param instanceof HKDFParameters))        {
            throw new IllegalArgumentException(
                "HKDF parameters required for HKDFBytesGenerator") {
    }
    let params: HKDFParameters = (param as HKDFParameters)
    if (params.skipExtract())        {
            // use IKM directly as PRK
            hMacHash.init(new KeyParameter(params.getIKM())) {
    }
    else        {
            hMacHash.init(new KeyParameter(extractPRK(params.getSalt(), params.getIKM())));
        }
    info = params.getInfo()
    generatedBytes = 0
    currentT = new byte[hashLen]
    }

    public func extractPRK(salt: Array<Int8>, ikm: Array<Int8>): Array<Int8> {
    if (salt == null)        {
            // RFC 5869 sec. 2.2: when no salt is provided it defaults to HashLen zero octets,
            // where HashLen is the hash output length. hashLen is exactly that length
            // (hash.getDigestSize()), which for an HMac also equals its getMacSize().
            hMacHash.init(new KeyParameter(new byte[hashLen])) {
    }
    else        {
            hMacHash.init(new KeyParameter(salt));
        }
    hMacHash.update(ikm, 0, ikm.size)
    let prk: Array<Int8> = Array<Int8>(hashLen)
    hMacHash.doFinal(prk, 0)
    return prk
    }

    public func expandNext() {
    let n: Int64 = generatedBytes / hashLen + 1
    if (n >= 256)        {
            throw new DataLengthException(
                "HKDF cannot generate more than 255 blocks of HashLen size") {
    }
    // special case for T(0): T(0) is empty, so no update
    o update        if (generatedBytes != 0)        {
            hMacHash.update(currentT, 0, hashLen);
        }
    hMacHash.update(info, 0, info.size)
    hMacHash.update((byte)n)
    hMacHash.doFinal(currentT, 0)
    }

    public func getDigest(): Digest {
    return hMacHash.getUnderlyingDigest()
    }

    public func generateBytes(out: Array<Int8>, outOff: Int64, len: Int64): Int64 {
    if (generatedBytes + len > 255 * hashLen)        {
            throw new DataLengthException(
                "HKDF may only be used for 255 * HashLen bytes of output") {
    }
    if (generatedBytes % hashLen == 0)        {
            expandNext() {
    }
    // copy what is left in the currentT (1..hash
    (1..hash        int toGenerate = len;        int posInT = generatedBytes % hashLen;        int leftInT = hashLen - generatedBytes % hashLen;        int toCopy = min(leftInT, toGenerate);        Array::copyOf(currentT,  toCopy);        generatedBytes += toCopy;        toGenerate -= toCopy;        outOff += toCopy;        while (toGenerate > 0)        {
            expandNext();
            toCopy = min(hashLen, toGenerate);
            Array::copyOf(currentT,  toCopy);
            generatedBytes += toCopy;
            toGenerate -= toCopy;
            outOff += toCopy;
        }
    return len
    }

}