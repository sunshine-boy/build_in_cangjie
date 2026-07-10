// XMSSMTPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xmss.XMSSMTPublicKeyParameters
// 模块: bouncycastle::pqc::crypto::xmss

use bouncycastle::util::Encodable
use bouncycastle::util::Pack
use std::io

class XMSSMTPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    return toByteArray()
    }

    public func withRoot(val: Array<Int8>): Builder {
    root = XMSSUtil.cloneArray(val)
    return this
    }

    public func withPublicSeed(val: Array<Int8>): Builder {
    publicSeed = XMSSUtil.cloneArray(val)
    return this
    }

    public func withPublicKey(val: Array<Int8>): Builder {
    publicKey = XMSSUtil.cloneArray(val)
    return this
    }

    public func build(): XMSSMTPublicKeyParameters {
    return XMSSMTPublicKeyParameters(this)
    }

    public func toByteArray(): Array<Int8> {
    // oid || root || seed
    | seed */        int n = params.getTreeDigestSize()
    let oidSize: Int64 = 4
    let rootSize: Int64 = n
    let publicSeedSize: Int64 = n
    var out: Array<Int8>
    let position: Int64 = 0
    // copy oid
    py oid */        if (oid != 0)        {
            out = new byte[oidSize + rootSize + publicSeedSize];
            Pack.intToBigEndian(oid, out, position);
            position += oidSize;
        }
    else        {
            out = new byte[rootSize + publicSeedSize];
        }
    // copy root
    y root */        XMSSUtil.copyBytesAtOffset(out, root, position)
    position += rootSize
    // copy public seed
    c seed */        XMSSUtil.copyBytesAtOffset(out, publicSeed, position)
    return out
    }

    public func getRoot(): Array<Int8> {
    return XMSSUtil.cloneArray(root)
    }

    public func getPublicSeed(): Array<Int8> {
    return XMSSUtil.cloneArray(publicSeed)
    }

    public func getParameters(): XMSSMTParameters {
    return params
    }

}