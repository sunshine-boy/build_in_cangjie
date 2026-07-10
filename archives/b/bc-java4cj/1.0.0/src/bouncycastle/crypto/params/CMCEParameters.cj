// CMCEParameters.cj — 自动翻译
// 源: org.bouncycastle.crypto.params.CMCEParameters
// 模块: bouncycastle::crypto::params

use bouncycastle::crypto::KEMParameters
use bouncycastle::crypto::kems::cmce::CMCEEngine
use bouncycastle::util::Arrays

class CMCEParameters {

    public func getName(): String {
    return name
    }

    public func getM(): Int64 {
    return m
    }

    public func getN(): Int64 {
    return n
    }

    public func getT(): Int64 {
    return t
    }

    public func getPoly(): Array<Int64> {
    return Arrays.clone(poly)
    }

    public func isUsePivots(): Bool {
    return usePivots
    }

    public func isPc(): Bool {
    return pc
    }

    public func getSessionKeySize(): Int64 {
    return defaultKeySize
    }

    public func getEncapsulationLength(): Int64 {
    return CMCEEngine.getInstance(this).getCipherTextSize()
    }

}