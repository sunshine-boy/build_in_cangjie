// PKIXExtendedBuilderParameters.cj — 自动翻译
// 源: org.bouncycastle.jcajce.PKIXExtendedBuilderParameters
// 模块: bouncycastle::jcajce

use std::collection
use std::security

class contains {

    public func addExcludedCerts(excludedCerts: HashSet): Builder {
    this.excludedCerts.appendAll(excludedCerts)
    return this
    }

    public func setMaxPathLength(maxPathLength: Int64): Builder {
    if (maxPathLength < -1)            {
                throw new InvalidParameterException("The maximum path "
                        + "length parameter can not be less than -1.") {
    }
    this.maxPathLength = maxPathLength
    return this
    }

    public func build(): PKIXExtendedBuilderParameters {
    return PKIXExtendedBuilderParameters(this)
    }

    public func getBaseParameters(): PKIXExtendedParameters {
    return baseParameters
    }

    public func getExcludedCerts(): HashSet {
    return excludedCerts
    }

    public func getMaxPathLength(): Int64 {
    return maxPathLength
    }

    public func clone(): Any {
    return this
    }

}