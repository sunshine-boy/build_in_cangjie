// MQOMBLC.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.mqom.MQOMBLC
// 模块: bouncycastle::pqc::crypto::mqom

use bouncycastle::crypto::digests::SHAKEDigest

class MQOMBLC {

    static public func zero(b: Array<Int8>) {
    for (i in 0..b.size) {
        b[i] = 0
    }
    }

    public func addBaseScaledIntoExt(coef: Int64, packed: Array<Int8>, off: Int64, target: Array<Int8>, tmp: Array<Int8>) {
    if (extLog2 == 8)        {
            MQOMField.extBaseConstantVectMult_gf256(baseLog2, coef, packed, off, tmp, 0, mqN) {
    }
    else        {
            MQOMField.extBaseConstantVectMult_gf256to2(baseLog2, coef, packed, off, tmp, 0, mqN);
        }
    for (i in 0..nExtBytes) {
        target[i] = (byte)((target[i] ^ tmp[i]) & 0xFF)
    }
    }

    public func addExtScaledIntoExt(coef: Int64, extPacked: Array<Int8>, off: Int64, target: Array<Int8>, tmp: Array<Int8>) {
    if (extLog2 == 8)        {
            MQOMField.gf256ConstantVectMult(coef, extPacked, off, tmp, 0, eta) {
    }
    else        {
            MQOMField.gf256to2ConstantVectMult(coef, extPacked, off, tmp, 0, eta);
        }
    for (i in 0..etaExtBytes) {
        target[i] = (byte)((target[i] ^ tmp[i]) & 0xFF)
    }
    }

    static public func xorIntoExt(target: Array<Int8>, add: Array<Int8>) {
    for (i in 0..target.size) {
        target[i] = (byte)((target[i] ^ add[i]) & 0xFF)
    }
    }

    public func extBaseConstantVectMult(r: Int64, base: Array<Int8>, baseOff: Int64, out: Array<Int8>, outOff: Int64, n: Int64) {
    if (extLog2 == 8)        {
            MQOMField.extBaseConstantVectMult_gf256(baseLog2, r, base, baseOff, out, outOff, n) {
    }
    else        {
            MQOMField.extBaseConstantVectMult_gf256to2(baseLog2, r, base, baseOff, out, outOff, n);
        }
    }

    public func extConstantExtVectMult(r: Int64, extPacked: Array<Int8>, off: Int64, out: Array<Int8>, outOff: Int64, n: Int64) {
    if (extLog2 == 8)        {
            MQOMField.gf256ConstantVectMult(r, extPacked, off, out, outOff, n) {
    }
    else        {
            MQOMField.gf256to2ConstantVectMult(r, extPacked, off, out, outOff, n);
        }
    }

}