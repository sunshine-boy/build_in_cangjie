// SPHINCSPlusParameters.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusParameters
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::util::Integers
use bouncycastle::util::Pack
use std::collection

class SPHINCSPlusParameters {

    public func getID(): Int64 {
    return id
    }

    public func getName(): String {
    return name
    }

    static public func getParams(id: Int64): SPHINCSPlusParameters {
    return (ID_TO_PARAMS[id] as SPHINCSPlusParameters)
    }

    public func getEncoded(): Array<Int8> {
    return Pack.intToBigEndian(getID().intValue())
    }

    public func getN(): Int64 {
    return n
    }

    public func get(): SPHINCSPlusEngine {
    return new SPHINCSPlusEngine.Sha2Engine(robust, n, w, d, a, k, h)
    }

}