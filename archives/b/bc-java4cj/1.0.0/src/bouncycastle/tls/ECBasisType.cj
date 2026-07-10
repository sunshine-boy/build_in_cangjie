// ECBasisType.cj — 自动翻译
// 源: org.bouncycastle.tls.ECBasisType
// 模块: bouncycastle::tls

class ECBasisType {

    static public func isValid(ecBasisType: Int16): Bool {
    return ecBasisType >= ec_basis_trinomial && ecBasisType <= ec_basis_pentanomial
    }

}