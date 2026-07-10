// DHParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::CipherParameters
use bouncycastle::util::Properties
use std::math

class DHParameters {

    static public func getDefaultMParam(lParam: Int64): Int64 {
    if (lParam == 0) {
        return DEFAULT_MINIMUM_LENGTH
    }
    return (if(lParam < DEFAULT_MINIMUM_LENGTH) { lParam } else { DEFAULT_MINIMUM_LENGTH })
    }

    public func getP(): BigInt {
    return p
    }

    public func getG(): BigInt {
    return g
    }

    public func getQ(): BigInt {
    return q
    }

    public func getJ(): BigInt {
    return j
    }

    public func getM(): Int64 {
    return m
    }

    public func getL(): Int64 {
    return l
    }

    public func getValidationParameters(): DHValidationParameters {
    return validation
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof DHParameters)) {
        return false
    }
    let pm: DHParameters = (obj as DHParameters)
    if (this.getQ() != null)        {
            if (!this.getQ().equals(pm.getQ())) {
        return false;
            }
    }
    else        {
            if (pm.getQ() != null)
            {
                return false;
            }
        }
    return pm.getP().equals(p) && pm.getG().equals(g)
    }

    public func hashCode(): Int64 {
    return (if(getP().hashCode() ^ getG().hashCode() ^ (getQ() != null) { getQ().hashCode() } else { 0) })
    }

}