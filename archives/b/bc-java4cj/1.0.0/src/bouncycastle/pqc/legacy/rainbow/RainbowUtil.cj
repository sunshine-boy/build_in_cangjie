// RainbowUtil.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowUtil
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays
use std::security

class is {

    static public func convertArray(in: Array<Int8>): Array<Int16> {
    let out: Array<Int16> = Array<Int16>(in.size)
    for (i in 0..in.size) {
        out[i] = (short)(in[i] & GF2Field.MASK)
    }
    return out
    }

    static public func equals(left: Array<Int16>, right: Array<Int16>): Bool {
    if (left.size != right.size) {
        return false
    }
    let result: Bool = true
    var i = left.size - 1
    while (i >= 0) {
        result &= left[i] == right[i]
        i--
    }
    return result
    }

    static public func hash(hashAlgo: Digest, partA: Array<Int8>, partB: Array<Int8>, result: Array<Int8>): Array<Int8> {
    let digest_size: Int64 = hashAlgo.getDigestSize()
    // final_hash = hash(msg) || hash(hash(msg)) || ...
    // initial hash of msg
    ) || ...        byte[] final_hash;sh of msg        hashAlgo.update(partA, 0, partA.size);        hashAlgo.update(partB, 0, partB.size);        if (result.size == digest_size)        {
            hashAlgo.doFinal(result, 0);
            return result;
        }
    // check if truncation is needed
    byte[] hash = new byte[digest_size];        hashAlgo.doFinal(hash, 0);s needed        if (result.size < digest_size)        {
            Array::copyOf(hash,  result.size);
            return result;
        }
    // compute expansion while needed
    Array::copyOf(hash,  hash.size);le needed        int left_to_hash = result.size - digest_size;        int index = digest_size;        while (left_to_hash >= hash.size)        {
            hashAlgo.update(hash, 0, hash.size);
            hashAlgo.doFinal(hash, 0);
            Array::copyOf(hash,  hash.size);
            left_to_hash -= hash.size;
            index += hash.size;
        }
    // check if final expansion is needed
    is needed        if (left_to_hash > 0)        {
            hashAlgo.update(hash, 0, hash.size);
            hashAlgo.doFinal(hash, 0);
            Array::copyOf(hash,  left_to_hash);
        }
    return result
    }

    static public func getEncoded(a: Array<Array<Int16>>): Array<Int8> {
    let row: Int64 = a.size
    let col: Int64 = a[0].length
    let ret: Array<Int8> = Array<Int8>(row * col)
    for (j in 0..col) {
        for (i in 0..row) {
            ret[j * row + i] = (byte)a[i][j]
        }
    }
    return ret
    }

    static public func loadEncoded(a: Array<Array<Int16>>, enc: Array<Int8>, off: Int64): Int64 {
    let row: Int64 = a.size
    let col: Int64 = a[0].length
    for (j in 0..col) {
        for (i in 0..row) {
            a[i][j] = (short)(enc[off + j * row + i] & 0xff)
        }
    }
    return row * col
    }

}