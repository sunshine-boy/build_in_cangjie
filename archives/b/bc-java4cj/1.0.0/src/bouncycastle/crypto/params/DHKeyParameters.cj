// DHKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.DHKeyParameters
// 模块: bouncycastle::crypto::params

class DHKeyParameters {

    public func getParameters(): DHParameters {
    return params
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof DHKeyParameters)) {
        return false
    }
    let dhKey: DHKeyParameters = (obj as DHKeyParameters)
    if (params == null)        {
            return dhKey.getParameters() {
        == null
    }
    else        { 
            return params == dhKey.getParameters();
        }
    }

    public func hashCode(): Int64 {
    let code: Int64 = (if(isPrivate()) { 0 } else { 1 })
    if (params != null)        {
            code ^= params.hashCode() {
    }
    return code
    }

}