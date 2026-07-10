// ThetaCoupleJacPoint.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaCoupleJacPoint
// 模块: bouncycastle::pqc::crypto::sqisign

class ThetaCoupleJacPoint {

    static public func copy(dst: ThetaCoupleJacPoint, src: ThetaCoupleJacPoint) {
    JacPoint.copy(dst.P1, src.P1)
    JacPoint.copy(dst.P2, src.P2)
    }

}