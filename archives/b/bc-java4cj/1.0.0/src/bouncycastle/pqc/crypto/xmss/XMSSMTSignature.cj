// XMSSMTSignature.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMTSignature
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use std::collection
use std::io

class XMSSMTSignature {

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

    public func withReducedSignatures(val: XMSSReducedSignature): Builder {
    reducedSignatures = val
    return this
    }

    public func withSignature(val: Array<Int8>): Builder {
    signature = Arrays.clone(val)
    return this
    }

    public func build(): XMSSMTSignature {
    return XMSSMTSignature(this)
    }

    public func toByteArray(): Array<Int8> {
    // index || random || reduced signatures
    atures */        int n = params.getTreeDigestSize()
    let len: Int64 = params.getWOTSPlus().getParams().getLen()
    let indexSize: Int64 = ceil(params.getHeight() / 8.0).toInt64()
    let randomSize: Int64 = n
    let reducedSignatureSizeSingle: Int64 = ((params.getHeight() / params.getLayers()) + len) * n
    let reducedSignaturesSizeTotal: Int64 = reducedSignatureSizeSingle * params.getLayers()
    let totalSize: Int64 = indexSize + randomSize + reducedSignaturesSizeTotal
    let out: Array<Int8> = Array<Int8>(totalSize)
    let position: Int64 = 0
    // copy index
    index */        byte[] indexBytes = XMSSUtil.toBytesBigEndian(index, indexSize)
    XMSSUtil.copyBytesAtOffset(out, indexBytes, position)
    position += indexSize
    // copy random
    random */        XMSSUtil.copyBytesAtOffset(out, random, position)
    position += randomSize
    // copy reduced signatures
    atures */        for (XMSSReducedSignature reducedSignature : reducedSignatures)        {
            byte[] signature = reducedSignature.toByteArray();
            XMSSUtil.copyBytesAtOffset(out, signature, position);
            position += reducedSignatureSizeSingle;
        }
    return out
    }

    public func getIndex(): Int64 {
    return index
    }

    public func getRandom(): Array<Int8> {
    return XMSSUtil.cloneArray(random)
    }

    public func getReducedSignatures(): XMSSReducedSignature {
    return reducedSignatures
    }

}