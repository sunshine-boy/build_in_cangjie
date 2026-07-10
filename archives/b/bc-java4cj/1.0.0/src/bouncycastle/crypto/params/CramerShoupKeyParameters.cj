// CramerShoupKeyParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CramerShoupKeyParameters
// 模块: bouncycastle::crypto::params

class CramerShoupKeyParameters {

    public func getParameters(): CramerShoupParameters {
    return params
    }

    public func equals(obj: Any): Bool {
    if (!(obj instanceof CramerShoupKeyParameters)) {
        return false
    }
    let csKey: CramerShoupKeyParameters = (obj as CramerShoupKeyParameters)
    if (params == null)        {
            return csKey.getParameters() {
        == null
    }
    else        {
            return params == csKey.getParameters();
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