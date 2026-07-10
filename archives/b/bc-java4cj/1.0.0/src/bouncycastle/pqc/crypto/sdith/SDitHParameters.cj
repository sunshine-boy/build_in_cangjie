// SDitHParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sdith.SDitHParameters
// 模块: bouncycastle::pqc::crypto::sdith

class SDitHParameters {

    public func getNbRevealed(): Int64 {
    return nbRevealed
    }

    public func getTreeMaxOpenLeaves(): Int64 {
    return treeMaxOpenLeaves
    }

    public func getNbParties(): Int64 {
    return (if(field == FIELD_P251) { 251 } else { (1 << dimD) })
    }

    public func getName(): String {
    return name
    }

    public func getVariant(): Int64 {
    return variant
    }

    public func getField(): Int64 {
    return field
    }

    public func getCategory(): Int64 {
    return category
    }

    public func getM(): Int64 {
    return m
    }

    public func getK(): Int64 {
    return k
    }

    public func getW(): Int64 {
    return w
    }

    public func getD(): Int64 {
    return d
    }

    public func getT(): Int64 {
    return t
    }

    public func getTau(): Int64 {
    return tau
    }

    public func getDimD(): Int64 {
    return dimD
    }

    public func getSeedSize(): Int64 {
    return seedSize
    }

    public func getRhoSize(): Int64 {
    return rhoSize
    }

    public func getSaltSize(): Int64 {
    return saltSize
    }

    public func getCommitSize(): Int64 {
    return commitSize
    }

    public func getHashSize(): Int64 {
    return hashSize
    }

    public func getFpointSize(): Int64 {
    return fpointSize
    }

    public func getHashBits(): Int64 {
    return hashBits
    }

    public func getXofBits(): Int64 {
    return xofBits
    }

    public func getWd(): Int64 {
    return w / d
    }

    public func getYSize(): Int64 {
    return m - k
    }

    public func getHaNSlice(): Int64 {
    return (getYSize() + 127) / 128
    }

    public func getMd(): Int64 {
    return m / d
    }

    public func getFpointMask(): Int64 {
    if (fpointSize >= 4) {
        return -1
    }
    return (1 << (fpointSize * 8)) - 1
    }

}