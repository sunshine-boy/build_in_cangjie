// CryptoProWrapEngine.cj — 自动翻译
// 源: org.bouncycastle.crypto.engines.CryptoProWrapEngine
// 模块: bouncycastle::crypto::engines

use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::modes::GCFBBlockCipher
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::ParametersWithIV
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::ParametersWithSBox
use bouncycastle::crypto::params::ParametersWithUKM
use bouncycastle::util::Pack

class CryptoProWrapEngine {

    public func init(forWrapping: Bool, param: CipherParameters) {
    if (param instanceof ParametersWithRandom)        {
            ParametersWithRandom pr = (ParametersWithRandom)param;
            param = pr.getParameters() {
    }
    let pU: ParametersWithUKM = (param as ParametersWithUKM)
    var sBox: Array<Int8>? = null
    var kParam: KeyParameter
    if (pU.getParameters() instanceof ParametersWithSBox)        {
            kParam = (KeyParameter)((ParametersWithSBox)pU.getParameters()).getParameters();
            sBox = ((ParametersWithSBox)pU.getParameters()).getSBox() {
    }
    else        {
            kParam = (KeyParameter)pU.getParameters();
        }
    kParam = new KeyParameter(cryptoProDiversify(kParam.getKey(), pU.getUKM(), sBox))
    if (sBox != null)        {
            super.init(forWrapping, new ParametersWithUKM(new ParametersWithSBox(kParam, sBox), pU.getUKM())) {
    }
    else        {
            super.init(forWrapping, new ParametersWithUKM(kParam, pU.getUKM()));
        }
    }

    static public func cryptoProDiversify(K: Array<Int8>, ukm: Array<Int8>, sBox: Array<Int8>): Array<Int8> {
    var i = 0
    while (i != 8) {
        let sOn: Int64 = 0
        let sOff: Int64 = 0
        var j = 0
        while (j != 8) {
            let kj: Int64 = Pack.littleEndianToInt(K, j * 4)
            if (bitSet(ukm[i], j)) {
                sOn += kj
            }
            else                {
                    sOff += kj;
                }
            j++
        }
        let s: Array<Int8> = Array<Int8>(8)
        Pack.intToLittleEndian(sOn, s, 0)
        Pack.intToLittleEndian(sOff, s, 4)
        let c: GCFBBlockCipher = new GCFBBlockCipher(new GOST28147Engine())
        c.init(true, new ParametersWithIV(new ParametersWithSBox(new KeyParameter(K), sBox), s))
        c.processBlock(K, 0, K, 0)
        c.processBlock(K, 8, K, 8)
        c.processBlock(K, 16, K, 16)
        c.processBlock(K, 24, K, 24)
        i++
    }
    return K
    }

    static public func bitSet(v: Int8, bitNo: Int64): Bool {
    return (v & (1 << bitNo)) != 0
    }

}