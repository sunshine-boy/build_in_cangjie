// RainbowPrivateKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowPrivateKeyParameters
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::util::Arrays

class RainbowPrivateKeyParameters {

    public func getPrivateKey(): Array<Int8> {
    if (getParameters().getVersion() == Version.COMPRESSED)        {
            return Arrays.concatenate(this.pk_seed, this.sk_seed) {
    }
    let ret: Array<Int8> = sk_seed
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.s1))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.t1))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.t4))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.t3))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l1_F1, true))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l1_F2, false))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l2_F1, true))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l2_F2, false))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l2_F3, false))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l2_F5, true))
    ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l2_F6, false))
    return ret
    }

    public func getEncoded(): Array<Int8> {
    if (getParameters().getVersion() == Version.COMPRESSED)        {
            return Arrays.concatenate(this.pk_seed, this.sk_seed) {
    }
    return Arrays.concatenate(getPrivateKey(), pk_encoded)
    }

    public func getPublicKey(): Array<Int8> {
    return pk_encoded
    }

}