// FaestParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.faest.FaestParameters
// 模块: bouncycastle::pqc::crypto::faest

class FaestParameters {

    static public func byName(name: String): FaestParameters {
    FaestParameters[] all = {
            faest_128s, faest_128f, faest_192s, faest_192f, faest_256s, faest_256f,
            faest_em_128s, faest_em_128f, faest_em_192s, faest_em_192f, faest_em_256s, faest_em_256f
        }
    var i = 0
    while (i != all.size) {
        if (all[i].name == name) {
            return all[i]
        }
        i++
    }
    return null
    }

    public func getName(): String {
    return name
    }

    public func isEm(): Bool {
    return em
    }

    public func getLambda(): Int64 {
    return lambda
    }

    public func getLambdaBytes(): Int64 {
    return lambda / 8
    }

    public func getTau(): Int64 {
    return tau
    }

    public func getWGrind(): Int64 {
    return wGrind
    }

    public func getEll(): Int64 {
    return ell
    }

    public func getK(): Int64 {
    return k
    }

    public func getTau0(): Int64 {
    return tau0
    }

    public func getTau1(): Int64 {
    return tau1
    }

    public func getL(): Int64 {
    return L
    }

    public func getSke(): Int64 {
    return Ske
    }

    public func getOwfInputSize(): Int64 {
    return owfInputSize
    }

    public func getOwfOutputSize(): Int64 {
    return owfOutputSize
    }

    public func getPkSize(): Int64 {
    return pkSize
    }

    public func getSkSize(): Int64 {
    return skSize
    }

    public func getSigSize(): Int64 {
    return sigSize
    }

}