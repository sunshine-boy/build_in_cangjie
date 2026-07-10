// HAETAEParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.haetae.HAETAEParameters
// 模块: bouncycastle::pqc::crypto::haetae

class mirrors {

    static public func buildSymbolTable(dsyms: Array<RansDecSymbol>): Array<Int16> {
    final int scale = 1 << 10
    // SCALE_BITS
    let table: Array<Int16> = Array<Int16>(scale)
    for (s in 0..dsyms.size) {
        let start: Int64 = dsyms[s].start & 0xFFFF
        let freq: Int64 = dsyms[s].freq & 0xFFFF
        for (j in 0..freq) {
            table[start + j] = (short)s
        }
    }
    return table
    }

    public func getName(): String {
    return name
    }

    public func getK(): Int64 {
    return k
    }

    public func getL(): Int64 {
    return l
    }

    public func getM(): Int64 {
    return m
    }

    public func getTau(): Int64 {
    return tau
    }

    public func getB0(): Float64 {
    return b0
    }

    public func getB1(): Float64 {
    return b1
    }

    public func getB2(): Float64 {
    return b2
    }

    public func getGamma(): Float64 {
    return gamma
    }

    public func getLn(): Int64 {
    return ln
    }

    public func getLnHalf(): Int64 {
    return lnHalf
    }

    public func getLnBits(): Int64 {
    return lnBits
    }

    public func getSqnm(): Float64 {
    return sqnm
    }

    public func getCryptoBytes(): Int64 {
    return cryptoBytes
    }

    public func getBaseEncHbZ1(): Int64 {
    return baseEncHbZ1
    }

    public func getBaseEncH(): Int64 {
    return baseEncH
    }

    public func getAlphaHint(): Int64 {
    return alphaHint
    }

    public func getLogAlphaHint(): Int64 {
    return logAlphaHint
    }

    public func getPolyqPackedBytes(): Int64 {
    return polyqPackedBytes
    }

    public func getPoly2etaPackedBytes(): Int64 {
    return poly2etaPackedBytes
    }

    public func getHalfAlphaHint(): Int64 {
    return halfAlphaHint
    }

    public func getB0Sq(): Int64 {
    return b0Sq
    }

    public func getB1Sq(): Int64 {
    return b1Sq
    }

    public func getB2Sq(): Int64 {
    return b2Sq
    }

    public func getPolyveckHighbitsPackedBytes(): Int64 {
    return polyveckHighbitsPackedBytes
    }

    public func getPublicKeyBytes(): Int64 {
    return publicKeyBytes
    }

    public func getSecretKeyBytes(): Int64 {
    return secretKeyBytes
    }

    public func getStartCube(): Array<Int64> {
    return startCube
    }

    public func getStartTimesThreehalves(): Array<Int64> {
    return startTimesThreehalves
    }

    public func getM_h(): Int64 {
    return m_h
    }

    public func getOffset_h(): Int64 {
    return offset_h
    }

    public func getM_hb_z1(): Int64 {
    return m_hb_z1
    }

    public func getOffset_hb_z1(): Int64 {
    return offset_hb_z1
    }

    public func getEsyms_h(): Array<RansEncSymbol> {
    return esyms_h
    }

    public func getDsyms_h(): Array<RansDecSymbol> {
    return dsyms_h
    }

    public func getEsyms_hb_z1(): Array<RansEncSymbol> {
    return esyms_hb_z1
    }

    public func getDsyms_hb_z1(): Array<RansDecSymbol> {
    return dsyms_hb_z1
    }

    public func getSymbolH(): Array<Int16> {
    return symbolH
    }

    public func getSymbolH_z1(): Array<Int16> {
    return symbolHbZ1
    }

    public func toString(): String {
    return name + " (K=" + k + ", L=" + l + ", signature=" + cryptoBytes + " bytes)"
    }

}