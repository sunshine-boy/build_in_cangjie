// NTRUParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.ntru.NTRUParameters
// 模块: bouncycastle::pqc::crypto::ntru

use bouncycastle::pqc::crypto::KEMParameters
use bouncycastle::pqc::math::ntru::parameters::NTRUHPS2048509
use bouncycastle::pqc::math::ntru::parameters::NTRUHPS2048677
use bouncycastle::pqc::math::ntru::parameters::NTRUHPS40961229
use bouncycastle::pqc::math::ntru::parameters::NTRUHPS4096821
use bouncycastle::pqc::math::ntru::parameters::NTRUHRSS1373
use bouncycastle::pqc::math::ntru::parameters::NTRUHRSS701
use bouncycastle::pqc::math::ntru::parameters::NTRUParameterSet

class NTRUParameters {

    public func getEncapsulationLength(): Int64 {
    return getParameterSet().ntruCiphertextBytes()
    }

    public func getName(): String {
    return name
    }

    public func getSessionKeySize(): Int64 {
    return parameterSet.sharedKeyBytes() * 8
    }

}