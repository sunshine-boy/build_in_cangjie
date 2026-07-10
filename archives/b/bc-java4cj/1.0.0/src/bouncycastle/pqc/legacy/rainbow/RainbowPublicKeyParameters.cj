// RainbowPublicKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.rainbow.RainbowPublicKeyParameters
// 模块: bouncycastle::pqc::legacy::rainbow

use bouncycastle::util::Arrays

class RainbowPublicKeyParameters {

    public func getEncoded(): Array<Int8> {
    if (getParameters().getVersion() != Version.CLASSIC)        {
            byte[] ret = pk_seed;
            ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l1_Q3, false));
            ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l1_Q5, true));
            ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l1_Q6, false));
            ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l1_Q9, true));
            ret = Arrays.concatenate(ret, RainbowUtil.getEncoded(this.l2_Q9, true)) {
        ;
            return ret
    }
    return RainbowUtil.getEncoded(pk, true)
    }

}