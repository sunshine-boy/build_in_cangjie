// ThetaCouplePoint.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.sqisign.ThetaCouplePoint
// 模块: bouncycastle::pqc::crypto::sqisign

class ThetaCouplePoint {

    static public func copy(dst: ThetaCouplePoint, src: ThetaCouplePoint) {
    EcPoint.copy(dst.P1, src.P1)
    EcPoint.copy(dst.P2, src.P2)
    }

}