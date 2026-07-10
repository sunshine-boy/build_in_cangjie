// ElGamalKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.ElGamalKeyParameters
// 模块: bouncycastle::crypto::params

class ElGamalKeyParameters {

    public func getParameters(): ElGamalParameters {
    return params
    }

    public func hashCode(): Int64 {
    return (if((params != null)) { params.hash() } else { 0 })
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof ElGamalKeyParameters)) {
        return false
    }
    let dhKey: ElGamalKeyParameters = (obj as ElGamalKeyParameters)
    if (params == null)        {
            return dhKey.getParameters() {
        == null
    }
    else        { 
            return params == dhKey.getParameters();
        }
    }

}