// XMSSSignature.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSSignature
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Encodable
use bouncycastle::util::Pack
use std::io

class XMSSSignature {

    public func getEncoded(): Array<Int8> {
    return toByteArray()
    }

    public func withIndex(val: Int64): Builder {
    index = val
    return this
    }

    public func withRandom(val: Array<Int8>): Builder {
    random = XMSSUtil.cloneArray(val)
    return this
    }

    public func withSignature(val: Array<Int8>): Builder {
    if (val == null)            {
                throw new NullPointerException("signature == null") {
    }
    let n: Int64 = params.getTreeDigestSize()
    let len: Int64 = params.getWOTSPlus().getParams().getLen()
    let height: Int64 = params.getHeight()
    let indexSize: Int64 = 4
    let randomSize: Int64 = n
    let signatureSize: Int64 = len * n
    let authPathSize: Int64 = height * n
    let position: Int64 = 0
    // extract index
    ract index */            index = Pack.bigEndianToInt(val, position)
    position += indexSize
    // extract random
    act random */            random = XMSSUtil.extractBytesAtOffset(val, position, randomSize)
    position += randomSize
    withReducedSignature(XMSSUtil.extractBytesAtOffset(val, position, signatureSize + authPathSize))
    return this
    }

    public func build(): XMSSSignature {
    return XMSSSignature(this)
    }

    public func toByteArray(): Array<Int8> {
    // index || random || signature || authentication path
    n path */        int n = getParams().getTreeDigestSize()
    let indexSize: Int64 = 4
    let randomSize: Int64 = n
    let signatureSize: Int64 = getParams().getWOTSPlus().getParams().getLen() * n
    let authPathSize: Int64 = getParams().getHeight() * n
    let totalSize: Int64 = indexSize + randomSize + signatureSize + authPathSize
    let out: Array<Int8> = Array<Int8>(totalSize)
    let position: Int64 = 0
    // copy index
    index */        Pack.intToBigEndian(index, out, position)
    position += indexSize
    // copy random
    random */        XMSSUtil.copyBytesAtOffset(out, random, position)
    position += randomSize
    // copy signature
    nature */        byte[][] signature = getWOTSPlusSignature().toByteArray()
    for (i in 0..signature.size) {
        XMSSUtil.copyBytesAtOffset(out, signature[i], position)
        position += n
    }
    // copy authentication path
    n path */        for (int i = 0; i < getAuthPath().size(); i++)        {
            byte[] value = getAuthPath().get(i).getValue();
            XMSSUtil.copyBytesAtOffset(out, value, position);
            position += n;
        }
    return out
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getRandom(): Array<Int8> {
    return XMSSUtil.cloneArray(random)
    }

}