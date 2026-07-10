// LowmcConstants.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.picnic.LowmcConstants
// 模块: bouncycastle::pqc::legacy::picnic

use bouncycastle::util::Pack
use bouncycastle::util::encoders::Hex
use std::collection
use std::io

class LowmcConstants {

    static public func removeCommas(s: String): Array<Int8> {
    let bOut: ByteArrayOutputStream = ByteArrayOutputStream()
    var i = 0
    while (i != s.size) {
        if (s[i] == ',') {
            continue
        }
        bOut.write(s[i])
        i++
    }
    return bOut.toByteArray()
    }

    public func GET_MAT(m: KMatrices, r: Int64): KMatricesWithPointer {
    let mwp: KMatricesWithPointer = KMatricesWithPointer(m)
    mwp.setMatrixPointer(r * mwp.getSize())
    return mwp
    }

    public func LMatrix(engine: PicnicEngine, round: Int64): KMatricesWithPointer {
    if (engine.stateSizeBits == 128)        {
            return GET_MAT(LMatrix, round) {
    }
    else if (engine.stateSizeBits == 129)        {
            return GET_MAT(LMatrix_full, round);
        }
    else if (engine.stateSizeBits == 192)        {
            if (engine.numRounds == 4)
            {
                return GET_MAT(LMatrix_full, round);
            }
            else
            {
                return GET_MAT(LMatrix, round);
            }
        }
    else if (engine.stateSizeBits == 255)        {
            return GET_MAT(LMatrix_full, round);
        }
    else if (engine.stateSizeBits == 256)        {
            return GET_MAT(LMatrix, round);
        }
    else        {
            return null;
        }
    }

    public func LMatrixInv(engine: PicnicEngine, round: Int64): KMatricesWithPointer {
    if (engine.stateSizeBits == 129)        {
            return GET_MAT(LMatrix_inv, round) {
    }
    else if (engine.stateSizeBits == 192 && engine.numRounds == 4)        {
            return GET_MAT(LMatrix_inv, round);
        }
    else if (engine.stateSizeBits == 255)        {
            return GET_MAT(LMatrix_inv, round);
        }
    else        {
            return null;
        }
    }

    public func KMatrix(engine: PicnicEngine, round: Int64): KMatricesWithPointer {
    if (engine.stateSizeBits == 128)        {
            return GET_MAT(KMatrix, round) {
    }
    else if (engine.stateSizeBits == 129)        {
            return GET_MAT(KMatrix_full, round);
        }
    else if (engine.stateSizeBits == 192)        {
            if (engine.numRounds == 4)
            {
                return GET_MAT(KMatrix_full, round);
            }
            else
            {
                return GET_MAT(KMatrix, round);
            }
        }
    else if (engine.stateSizeBits == 255)        {
            return GET_MAT(KMatrix_full, round);
        }
    else if (engine.stateSizeBits == 256)        {
            return GET_MAT(KMatrix, round);
        }
    else        {
            return null;
        }
    }

    public func KMatrixInv(engine: PicnicEngine): KMatricesWithPointer {
    let round: Int64 = 0
    if (engine.stateSizeBits == 129)        {
            return GET_MAT(KMatrix_inv, round) {
    }
    else if (engine.stateSizeBits == 192 && engine.numRounds == 4)        {
            return GET_MAT(KMatrix_inv, round);
        }
    else if (engine.stateSizeBits == 255)        {
            return GET_MAT(KMatrix_inv, round);
        }
    else        {
            return null;
        }
    }

    public func RConstant(engine: PicnicEngine, round: Int64): KMatricesWithPointer {
    if (engine.stateSizeBits == 128)        {
            return GET_MAT(RConstants, round) {
    }
    else if (engine.stateSizeBits == 129)        {
            return GET_MAT(RConstants_full, round);
        }
    else if (engine.stateSizeBits == 192)        {
            if (engine.numRounds == 4)
            {
                return GET_MAT(RConstants_full, round);
            }
            else
            {
                return GET_MAT(RConstants, round);
            }
        }
    else if (engine.stateSizeBits == 255)        {
            return GET_MAT(RConstants_full, round);
        }
    else if (engine.stateSizeBits == 256)        {
            return GET_MAT(RConstants, round);
        }
    else        {
            return null;
        }
    }

}