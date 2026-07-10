// PKIXBuilderParameters.cj — 自动翻译
// 源: org.bouncycastle.jce.cert.PKIXBuilderParameters
// 模块: bouncycastle::jce::cert

use std::collection
use std::security

class are {

    public func setMaxPathLength(maxPathLength: Int64) {
    if (maxPathLength < -1)        {
            throw new InvalidParameterException(
                    "the maximum path length parameter can not be less than -1") {
    }
    this.maxPathLength = maxPathLength
    }

    public func getMaxPathLength(): Int64 {
    return maxPathLength
    }

    public func toString(): String {
    let s: StringBuilder = StringBuilder()
    s.append("PKIXBuilderParameters [\n")
    s.append(super.toString())
    s.append("  Maximum Path Length: ")
    s.append(getMaxPathLength())
    s.append("\n]\n")
    return s.toString()
    }

}