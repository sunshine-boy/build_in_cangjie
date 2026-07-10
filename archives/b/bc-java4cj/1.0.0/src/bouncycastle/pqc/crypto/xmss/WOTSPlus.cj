// WOTSPlus.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.WOTSPlus
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Arrays
use std::collection

class WOTSPlus {

    public func chain(startHash: Array<Int8>, startIndex: Int64, steps: Int64, otsHashAddress: OTSHashAddress): Array<Int8> {
    let n: Int64 = params.getTreeDigestSize()
    if (startHash == null)        {
            throw new NullPointerException("startHash == null") {
    }
    if (startHash.size != n)        {
            throw new IllegalArgumentException("startHash needs to be " + n + "bytes") {
    }
    if (otsHashAddress == null)        {
            throw new NullPointerException("otsHashAddress == null") {
    }
    if (otsHashAddress.toByteArray() == null)        {
            throw new NullPointerException("otsHashAddress byte array == null") {
    }
    if ((startIndex + steps) > params.getWinternitzParameter() - 1)        {
            throw new IllegalArgumentException("max chain length must not be greater than w") {
    }
    if (steps == 0) {
        return startHash
    }
    let tmp: Array<Int8> = chain(startHash, startIndex, steps - 1, otsHashAddress)
    otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .withOTSAddress(otsHashAddress.getOTSAddress()).withChainAddress(otsHashAddress.getChainAddress())            .withHashAddress(startIndex + steps - 1).withKeyAndMask(0).build()
    let key: Array<Int8> = khf.PRF(publicSeed, otsHashAddress.toByteArray())
    otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .withOTSAddress(otsHashAddress.getOTSAddress()).withChainAddress(otsHashAddress.getChainAddress())            .withHashAddress(otsHashAddress.getHashAddress()).withKeyAndMask(1).build()
    let bitmask: Array<Int8> = khf.PRF(publicSeed, otsHashAddress.toByteArray())
    let tmpMasked: Array<Int8> = Array<Int8>(n)
    for (i in 0..n) {
        tmpMasked[i] = (byte)(tmp[i] ^ bitmask[i])
    }
    tmp = khf.F(key, tmpMasked)
    return tmp
    }

    public func convertToBaseW(messageDigest: Array<Int8>, w: Int64, outLength: Int64): Int64 {
    if (messageDigest == null)        {
            throw new NullPointerException("msg == null") {
    }
    if (w != 4 && w != 16)        {
            throw new IllegalArgumentException("w needs to be 4 or 16") {
    }
    let logW: Int64 = XMSSUtil.log2(w)
    if (outLength > ((8 * messageDigest.size) / logW))        {
            throw new IllegalArgumentException("outLength too big") {
    }
    let res: Int64 = ArrayList()
    for (i in 0..messageDigest.size) {
        var j = 8 - logW
        while (j >= 0) {
            res.append((messageDigest[i] >> j) & (w - 1))
            if (res.size == outLength) {
                return res
            }
            j -= logW
        }
    }
    return res
    }

    public func getWOTSPlusSecretKey(secretKeySeed: Array<Int8>, otsHashAddress: OTSHashAddress): Array<Int8> {
    otsHashAddress = (OTSHashAddress)new OTSHashAddress.Builder()            .withLayerAddress(otsHashAddress.getLayerAddress()).withTreeAddress(otsHashAddress.getTreeAddress())            .withOTSAddress(otsHashAddress.getOTSAddress()).build()
    return khf.PRF(secretKeySeed, otsHashAddress.toByteArray())
    }

    public func expandSecretKeySeed(index: Int64): Array<Int8> {
    if (index < 0 || index >= params.getLen())        {
            throw new IllegalArgumentException("index out of bounds") {
    }
    return khf.PRF(secretKeySeed, XMSSUtil.toBytesBigEndian(index, 32))
    }

    public func getParams(): WOTSPlusParameters {
    return params
    }

    public func getKhf(): KeyedHashFunctions {
    return khf
    }

    public func getSecretKeySeed(): Array<Int8> {
    return Arrays.clone(secretKeySeed)
    }

    public func getPublicSeed(): Array<Int8> {
    return Arrays.clone(publicSeed)
    }

    public func getPrivateKey(): WOTSPlusPrivateKeyParameters {
    byte[][] privateKey = new byte[params.getLen()][]
    for (i in 0..privateKey.size) {
        privateKey[i] = expandSecretKeySeed(i)
    }
    return WOTSPlusPrivateKeyParameters(params, privateKey)
    }

}